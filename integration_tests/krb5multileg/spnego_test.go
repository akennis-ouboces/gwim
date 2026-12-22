// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package krb5multileg drives a gwim server through a Kerberos login that
// takes more than one HTTP round trip, from a Linux (or any non-Windows)
// client. It is a separate Go module so that its Kerberos library, gokrb5,
// is a development-only dependency: the gwim module itself never requires it.
//
// This file holds the SPNEGO, channel-binding and GSS-API helpers, and unit
// tests for them that run anywhere without a domain. The live test is in
// multileg_test.go, behind the "integration" build tag.
package krb5multileg

import (
	"bytes"
	"crypto"
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

var (
	oidSPNEGO = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}
	oidKRB5   = asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}
	// Microsoft's legacy Kerberos OID, which Windows may name in its reply.
	oidMSKRB5 = asn1.ObjectIdentifier{1, 2, 840, 48018, 1, 2, 2}
	// oidDecoy is a mechanism no acceptor implements: an arc under IANA's
	// documentation enterprise number (RFC 5612). Listing it first makes
	// Kerberos a non-preferred choice, which SPNEGO then protects with a
	// mechListMIC exchange.
	oidDecoy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}
)

// SPNEGO negState values (RFC 4178 section 4.2.2).
const (
	negAcceptCompleted  = 0
	negAcceptIncomplete = 1
	negReject           = 2
	negRequestMIC       = 3
)

// GSS-API token IDs inside a Kerberos mechanism token (RFC 1964, RFC 4121).
var (
	tokAPReq    = []byte{0x01, 0x00}
	tokAPRep    = []byte{0x02, 0x00}
	tokKRBError = []byte{0x03, 0x00}
)

// explicit wraps DER bytes in a context-specific constructed tag.
func explicit(tag int, inner []byte) []byte {
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner})
	return b
}

func sequence(parts ...[]byte) []byte {
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(parts, nil)})
	return b
}

func octets(b []byte) []byte {
	out, _ := asn1.Marshal(b)
	return out
}

// mechTypeList is the DER MechTypeList: the exact bytes both sides' mechListMIC
// is computed over.
func mechTypeList(mechs []asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(mechs)
	if err != nil {
		panic(err)
	}
	return b
}

// negTokenInit builds the initial context token: the SPNEGO OID and a
// NegTokenInit listing mechs. With mechToken nil no optimistic token is sent,
// so the acceptor must answer with its choice and wait for another leg.
func negTokenInit(mechs []asn1.ObjectIdentifier, mechToken []byte) []byte {
	parts := [][]byte{explicit(0, mechTypeList(mechs))}
	if mechToken != nil {
		parts = append(parts, explicit(2, octets(mechToken)))
	}
	body := explicit(0, sequence(parts...))
	oid, _ := asn1.Marshal(oidSPNEGO)
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 0, IsCompound: true, Bytes: append(oid, body...)})
	return b
}

// negTokenResp builds a NegTokenResp as an initiator sends it: negState and
// supportedMech left out, as RFC 4178 has the initiator do.
func negTokenResp(responseToken, mechListMIC []byte) []byte {
	var parts [][]byte
	if responseToken != nil {
		parts = append(parts, explicit(2, octets(responseToken)))
	}
	if mechListMIC != nil {
		parts = append(parts, explicit(3, octets(mechListMIC)))
	}
	return explicit(1, sequence(parts...))
}

// acceptorResp is a parsed NegTokenResp from the server. Fields it left out
// are nil / -1.
type acceptorResp struct {
	negState      int
	supportedMech asn1.ObjectIdentifier
	responseToken []byte
	mechListMIC   []byte
}

func parseNegTokenResp(b []byte) (*acceptorResp, error) {
	var outer asn1.RawValue
	if rest, err := asn1.Unmarshal(b, &outer); err != nil || len(rest) > 0 {
		return nil, fmt.Errorf("not a DER value: %v", err)
	}
	if outer.Class != asn1.ClassContextSpecific || outer.Tag != 1 {
		return nil, fmt.Errorf("not a NegTokenResp (class %d tag %d)", outer.Class, outer.Tag)
	}
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(outer.Bytes, &seq); err != nil || seq.Tag != asn1.TagSequence {
		return nil, fmt.Errorf("NegTokenResp is not a SEQUENCE: %v", err)
	}
	r := &acceptorResp{negState: -1}
	for rest := seq.Bytes; len(rest) > 0; {
		var field asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &field); err != nil {
			return nil, err
		}
		if field.Class != asn1.ClassContextSpecific {
			return nil, fmt.Errorf("unexpected field class %d", field.Class)
		}
		switch field.Tag {
		case 0:
			var e asn1.Enumerated
			if _, err := asn1.Unmarshal(field.Bytes, &e); err != nil {
				return nil, fmt.Errorf("negState: %v", err)
			}
			r.negState = int(e)
		case 1:
			if _, err := asn1.Unmarshal(field.Bytes, &r.supportedMech); err != nil {
				return nil, fmt.Errorf("supportedMech: %v", err)
			}
		case 2:
			if _, err := asn1.Unmarshal(field.Bytes, &r.responseToken); err != nil {
				return nil, fmt.Errorf("responseToken: %v", err)
			}
		case 3:
			if _, err := asn1.Unmarshal(field.Bytes, &r.mechListMIC); err != nil {
				return nil, fmt.Errorf("mechListMIC: %v", err)
			}
		}
	}
	return r, nil
}

// krb5MechToken frames a Kerberos message as a GSS-API mechanism token:
// [APPLICATION 0] { krb5 OID, token ID, message }.
func krb5MechToken(tokID, msg []byte) []byte {
	oid, _ := asn1.Marshal(oidKRB5)
	inner := append(append(oid, tokID...), msg...)
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 0, IsCompound: true, Bytes: inner})
	return b
}

// parseKRB5MechToken undoes krb5MechToken, accepting either Kerberos OID.
func parseKRB5MechToken(b []byte) (tokID, msg []byte, err error) {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(b, &outer); err != nil {
		return nil, nil, err
	}
	if outer.Class != asn1.ClassApplication || outer.Tag != 0 {
		return nil, nil, errors.New("not a GSS-API initial context token")
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(outer.Bytes, &oid)
	if err != nil {
		return nil, nil, err
	}
	if !oid.Equal(oidKRB5) && !oid.Equal(oidMSKRB5) {
		return nil, nil, fmt.Errorf("mechanism token is for %v, not Kerberos", oid)
	}
	if len(rest) < 2 {
		return nil, nil, errors.New("mechanism token too short")
	}
	return rest[:2], rest[2:], nil
}

// tlsServerEndPoint is the RFC 5929 tls-server-end-point channel binding
// data for cert: its DER hashed with its signature hash, SHA-256 standing in
// for MD5 and SHA-1.
func tlsServerEndPoint(cert *x509.Certificate) ([]byte, error) {
	var h crypto.Hash
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1,
		x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256, x509.DSAWithSHA256:
		h = crypto.SHA256
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		h = crypto.SHA384
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		h = crypto.SHA512
	default:
		return nil, fmt.Errorf("no tls-server-end-point hash for signature algorithm %v", cert.SignatureAlgorithm)
	}
	d := h.New()
	d.Write(cert.Raw)
	return append([]byte("tls-server-end-point:"), d.Sum(nil)...), nil
}

// channelBindingHash is the 16-byte Bnd field of the Kerberos GSS-API
// authenticator checksum (RFC 4121 section 4.1.1.2): MD5 over a
// gss_channel_bindings_struct with no addresses and appData as application
// data.
func channelBindingHash(appData []byte) []byte {
	var b bytes.Buffer
	le := func(v uint32) { binary.Write(&b, binary.LittleEndian, v) }
	le(0) // initiator address type
	le(0) // initiator address length
	le(0) // acceptor address type
	le(0) // acceptor address length
	le(uint32(len(appData)))
	b.Write(appData)
	sum := md5.Sum(b.Bytes())
	return sum[:]
}

// gssChecksum is the authenticator checksum of a Kerberos GSS-API AP-REQ
// (checksum type 0x8003): Lgth, Bnd and Flags. bnd is nil for no bindings.
func gssChecksum(bnd []byte, flags uint32) []byte {
	c := make([]byte, 24)
	binary.LittleEndian.PutUint32(c[0:4], 16)
	copy(c[4:20], bnd)
	binary.LittleEndian.PutUint32(c[20:24], flags)
	return c
}

// --- Unit tests: no domain needed. ---

// The tokens built here must parse with an independent SPNEGO decoder.
func TestNegTokenInit_ParsesWithGokrb5(t *testing.T) {
	mechs := []asn1.ObjectIdentifier{oidDecoy, oidKRB5}
	for name, tok := range map[string][]byte{"NoToken": nil, "WithToken": {1, 2, 3}} {
		t.Run(name, func(t *testing.T) {
			var s spnego.SPNEGOToken
			if err := s.Unmarshal(negTokenInit(mechs, tok)); err != nil {
				t.Fatal(err)
			}
			if !s.Init || len(s.NegTokenInit.MechTypes) != 2 || s.NegTokenInit.MechTypes[1].String() != oidKRB5.String() {
				t.Errorf("parsed %+v", s.NegTokenInit)
			}
			if !bytes.Equal(s.NegTokenInit.MechTokenBytes, tok) {
				t.Errorf("mechToken = %x, want %x", s.NegTokenInit.MechTokenBytes, tok)
			}
		})
	}
}

func TestNegTokenResp_RoundTrip(t *testing.T) {
	r, err := parseNegTokenResp(negTokenResp([]byte("ap-req"), []byte("mic")))
	if err != nil {
		t.Fatal(err)
	}
	if r.negState != -1 || r.supportedMech != nil || string(r.responseToken) != "ap-req" || string(r.mechListMIC) != "mic" {
		t.Errorf("parsed %+v", r)
	}
	// A server-style token, with negState and supportedMech, as gokrb5 writes it.
	srv := spnego.NegTokenResp{NegState: negAcceptIncomplete, SupportedMech: gssapi.OIDKRB5.OID()}
	b, err := srv.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if r, err = parseNegTokenResp(b); err != nil {
		t.Fatal(err)
	}
	if r.negState != negAcceptIncomplete || !r.supportedMech.Equal(oidKRB5) || r.responseToken != nil {
		t.Errorf("parsed %+v", r)
	}
}

func TestKRB5MechToken_RoundTrip(t *testing.T) {
	id, msg, err := parseKRB5MechToken(krb5MechToken(tokAPRep, []byte("body")))
	if err != nil || !bytes.Equal(id, tokAPRep) || string(msg) != "body" {
		t.Errorf("id %x msg %q err %v", id, msg, err)
	}
	// gokrb5 frames an AP-REQ the same way.
	var k spnego.KRB5Token
	if err := k.Unmarshal(krb5MechToken(tokAPReq, mustMarshalAPReq(t))); err != nil {
		t.Errorf("gokrb5 cannot parse the framing: %v", err)
	}
}

func mustMarshalAPReq(t *testing.T) []byte {
	t.Helper()
	// A structurally valid AP-REQ; its contents do not matter here.
	a := messages.APReq{PVNO: 5, MsgType: 14}
	a.Ticket.TktVNO = 5
	a.Ticket.Realm = "EXAMPLE.COM"
	a.Ticket.SName.NameString = []string{"HTTP", "host.example.com"}
	b, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestChannelBindingHash(t *testing.T) {
	app := []byte("tls-server-end-point:abc")
	var want bytes.Buffer
	want.Write(make([]byte, 16))
	want.Write([]byte{byte(len(app)), 0, 0, 0})
	want.Write(app)
	sum := md5.Sum(want.Bytes())
	if got := channelBindingHash(app); !bytes.Equal(got, sum[:]) {
		t.Errorf("hash %x, want %x", got, sum)
	}
	c := gssChecksum(sum[:], gssapi.ContextFlagMutual)
	if len(c) != 24 || binary.LittleEndian.Uint32(c[0:4]) != 16 || !bytes.Equal(c[4:20], sum[:]) || binary.LittleEndian.Uint32(c[20:24]) != gssapi.ContextFlagMutual {
		t.Errorf("checksum %x", c)
	}
}

func TestTLSServerEndPoint_UsesSHA256ForSHA1(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("der"), SignatureAlgorithm: x509.SHA1WithRSA}
	got, err := tlsServerEndPoint(cert)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("der"))
	if want := append([]byte("tls-server-end-point:"), sum[:]...); !bytes.Equal(got, want) {
		t.Errorf("got %x", got)
	}
}
