// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package krb5multileg

// The client's half of a Kerberos GSS-API context: building the AP-REQ,
// checking the AP-REP, and the mechListMIC tokens. Untagged, so the offline
// tests below exercise it against a simulated acceptor.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"testing"

	goasn1 "github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/client"
	krbcrypto "github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// gssFlags are the GSS-API context flags requested, as Windows clients do.
const gssFlags = gssapi.ContextFlagMutual | gssapi.ContextFlagSequence | gssapi.ContextFlagReplay |
	gssapi.ContextFlagInteg | gssapi.ContextFlagConf

// RFC 4121 MIC token flag: the acceptor's subkey is in use.
const micFlagAcceptorSubkey = 0x04

// kerberos is the client's half of one Kerberos GSS-API context.
type kerberos struct {
	cl         *client.Client
	crealm     string
	cname      types.PrincipalName
	spn        string
	tkt        messages.Ticket
	sessionKey types.EncryptionKey
	auth       types.Authenticator // the authenticator last sent

	// Set once the server's AP-REP has been checked (mutual authentication).
	mutual      bool
	acceptorKey *types.EncryptionKey // the acceptor subkey, if the server asserted one
	acceptorSeq uint64
}

// binding is what an AP-REQ asserts about the TLS channel it is sent on.
type binding struct {
	// appData is the channel binding application data; nil sends no
	// bindings (an all-zero hash), as a client that predates them does.
	appData []byte
	// claimCBT asserts KERB_AP_OPTIONS_CBT: "this client supports channel
	// binding". Windows treats a client that claims it but sends no
	// bindings differently from one that predates them.
	claimCBT bool
}

// correctBinding binds to the certificate the server presented.
func correctBinding(t *testing.T, cert *x509.Certificate) binding {
	t.Helper()
	app, err := tlsServerEndPoint(cert)
	if err != nil {
		t.Fatal(err)
	}
	return binding{appData: app}
}

// wrongBinding binds to a certificate this server does not have, as a login
// captured by another server and relayed here would be.
func wrongBinding() binding {
	sum := sha256.Sum256([]byte("a certificate this server does not have"))
	return binding{appData: append([]byte("tls-server-end-point:"), sum[:]...)}
}

// MS-KILE 2.2.11: AD-AUTH-DATA-AP-OPTIONS carries KERB_AP_OPTIONS_CBT.
const (
	adAuthDataAPOptions = 143
	kerbAPOptionsCBT    = 0x4000
)

// cbtAuthorizationData is the authenticator authorization data with which a
// client claims channel binding support: AD-IF-RELEVANT wrapping
// AD-AUTH-DATA-AP-OPTIONS = KERB_AP_OPTIONS_CBT.
func cbtAuthorizationData() (types.AuthorizationData, error) {
	opt := make([]byte, 4)
	binary.LittleEndian.PutUint32(opt, kerbAPOptionsCBT)
	inner, err := goasn1.Marshal(types.AuthorizationData{{ADType: adAuthDataAPOptions, ADData: opt}})
	if err != nil {
		return nil, err
	}
	return types.AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: inner}}, nil
}

// apReq builds a GSS-API Kerberos AP-REQ with mutual authentication
// requested, asserting b about the channel.
func (k *kerberos) apReq(t *testing.T, b binding) []byte {
	t.Helper()
	auth, err := types.NewAuthenticator(k.crealm, k.cname)
	if err != nil {
		t.Fatal(err)
	}
	var bnd []byte
	if b.appData != nil {
		bnd = channelBindingHash(b.appData)
	}
	if b.claimCBT {
		if auth.AuthorizationData, err = cbtAuthorizationData(); err != nil {
			t.Fatal(err)
		}
	}
	auth.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: gssChecksum(bnd, gssFlags)}
	req, err := messages.NewAPReq(k.tkt, k.sessionKey, auth)
	if err != nil {
		t.Fatal(err)
	}
	types.SetFlag(&req.APOptions, flags.APOptionMutualRequired)
	out, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	k.auth = auth
	return krb5MechToken(tokAPReq, out)
}

// krbError is a KRB-ERROR the server sent in place of an AP-REP: Kerberos'
// way of refusing an AP-REQ. Windows may carry it in a SPNEGO accept-incomplete
// reply, leaving the client a leg in which to retry.
type krbError struct {
	code int32
	text string
}

// Error codes from RFC 4120 section 7.5.9 that these tests meet.
var krbErrorNames = map[int32]string{
	31: "KRB_AP_ERR_BAD_INTEGRITY",
	32: "KRB_AP_ERR_TKT_EXPIRED",
	34: "KRB_AP_ERR_REPEAT",
	35: "KRB_AP_ERR_NOT_US",
	37: "KRB_AP_ERR_SKEW",
	41: "KRB_AP_ERR_MODIFIED",
}

func (e *krbError) Error() string {
	name := krbErrorNames[e.code]
	if name == "" {
		name = "unknown"
	}
	s := fmt.Sprintf("KRB-ERROR %d (%s)", e.code, name)
	if e.text != "" {
		s += ": " + e.text
	}
	return s
}

// acceptResponse processes the Kerberos token the server returned: an AP-REP
// is decrypted and checked against the authenticator that was sent, which is
// what proves the server holds the service key.
func (k *kerberos) acceptResponse(tok []byte) error {
	id, msg, err := parseKRB5MechToken(tok)
	if err != nil {
		return err
	}
	switch string(id) {
	case string(tokKRBError):
		var e messages.KRBError
		if err := e.Unmarshal(msg); err != nil {
			return fmt.Errorf("server sent a KRB-ERROR that does not parse: %v", err)
		}
		return &krbError{code: e.ErrorCode, text: e.EText}
	case string(tokAPRep):
	default:
		return fmt.Errorf("unexpected Kerberos token ID %x", id)
	}
	var rep messages.APRep
	if err := rep.Unmarshal(msg); err != nil {
		return fmt.Errorf("AP-REP: %v", err)
	}
	plain, err := krbcrypto.DecryptEncPart(rep.EncPart, k.sessionKey, keyusage.AP_REP_ENCPART)
	if err != nil {
		return fmt.Errorf("AP-REP does not decrypt with the session key: %v", err)
	}
	var enc messages.EncAPRepPart
	if err := enc.Unmarshal(plain); err != nil {
		return fmt.Errorf("AP-REP encrypted part: %v", err)
	}
	// KerberosTime carries whole seconds; the microseconds travel in cusec.
	// The authenticator's CTime still holds the local clock's full
	// precision, so compare it to the second.
	if enc.CTime.Unix() != k.auth.CTime.Unix() || enc.Cusec != k.auth.Cusec {
		return fmt.Errorf("AP-REP time %v/%d does not match the authenticator's %v/%d", enc.CTime, enc.Cusec, k.auth.CTime, k.auth.Cusec)
	}
	if len(enc.Subkey.KeyValue) > 0 {
		sub := enc.Subkey
		k.acceptorKey = &sub
	}
	k.acceptorSeq = uint64(enc.SequenceNumber)
	k.mutual = true
	return nil
}

// micKey returns the key and MIC token flags RFC 4121 section 2 prescribes:
// the acceptor subkey when the server asserted one, else the session key
// (this client sends no initiator subkey).
func (k *kerberos) micKey() (types.EncryptionKey, byte) {
	if k.acceptorKey != nil {
		return *k.acceptorKey, micFlagAcceptorSubkey
	}
	return k.sessionKey, 0
}

// initiatorMIC is this side's mechListMIC over the DER mechTypes.
func (k *kerberos) initiatorMIC(t *testing.T, mechTypes []byte) []byte {
	t.Helper()
	key, fl := k.micKey()
	mt := gssapi.MICToken{Flags: fl, SndSeqNum: uint64(k.auth.SeqNumber), Payload: mechTypes}
	if err := mt.SetChecksum(key, keyusage.GSSAPI_INITIATOR_SIGN); err != nil {
		t.Fatal(err)
	}
	b, err := mt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// verifyAcceptorMIC checks the server's mechListMIC over the DER mechTypes,
// which proves the mechanism list the server saw is the one sent.
func (k *kerberos) verifyAcceptorMIC(mic, mechTypes []byte) error {
	var mt gssapi.MICToken
	if err := mt.Unmarshal(mic, true); err != nil {
		return err
	}
	if mt.SndSeqNum != k.acceptorSeq {
		return fmt.Errorf("acceptor MIC sequence number %d, want %d from the AP-REP", mt.SndSeqNum, k.acceptorSeq)
	}
	mt.Payload = mechTypes
	key, _ := k.micKey()
	_, err := mt.Verify(key, keyusage.GSSAPI_ACCEPTOR_SIGN)
	return err
}

// --- Offline tests against a simulated acceptor. ---

func randomKey(t *testing.T) types.EncryptionKey {
	t.Helper()
	k := types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}
	if _, err := rand.Read(k.KeyValue); err != nil {
		t.Fatal(err)
	}
	return k
}

// simulatedAPRep is the GSS-API AP-REP an acceptor would send for auth.
func simulatedAPRep(t *testing.T, sessionKey types.EncryptionKey, auth types.Authenticator, subkey *types.EncryptionKey, seq int64) []byte {
	t.Helper()
	enc := messages.EncAPRepPart{CTime: auth.CTime, Cusec: auth.Cusec, SequenceNumber: seq}
	if subkey != nil {
		enc.Subkey = *subkey
	}
	b, err := goasn1.Marshal(enc)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := krbcrypto.GetEncryptedData(asn1tools.AddASNAppTag(b, asnAppTag.EncAPRepPart), sessionKey, keyusage.AP_REP_ENCPART, 0)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := goasn1.Marshal(messages.APRep{PVNO: 5, MsgType: msgtype.KRB_AP_REP, EncPart: ed})
	if err != nil {
		t.Fatal(err)
	}
	return krb5MechToken(tokAPRep, asn1tools.AddASNAppTag(rep, asnAppTag.APREP))
}

func newSimulatedContext(t *testing.T) *kerberos {
	t.Helper()
	auth, err := types.NewAuthenticator("EXAMPLE.COM", types.NewPrincipalName(1, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	// CTime keeps its sub-second precision, as in a real AP-REQ: only whole
	// seconds survive the trip through the AP-REP.
	return &kerberos{sessionKey: randomKey(t), auth: auth}
}

func TestAcceptResponse_ChecksAPRep(t *testing.T) {
	for name, withSubkey := range map[string]bool{"AcceptorSubkey": true, "SessionKeyOnly": false} {
		t.Run(name, func(t *testing.T) {
			k := newSimulatedContext(t)
			var sub *types.EncryptionKey
			if withSubkey {
				s := randomKey(t)
				sub = &s
			}
			if err := k.acceptResponse(simulatedAPRep(t, k.sessionKey, k.auth, sub, 4242)); err != nil {
				t.Fatal(err)
			}
			if !k.mutual || k.acceptorSeq != 4242 || (k.acceptorKey != nil) != withSubkey {
				t.Errorf("mutual %v seq %d acceptor key %v", k.mutual, k.acceptorSeq, k.acceptorKey != nil)
			}
		})
	}
}

func TestAcceptResponse_RefusesForgedAPRep(t *testing.T) {
	k := newSimulatedContext(t)
	// Encrypted under a key the server would not have without the ticket.
	if err := k.acceptResponse(simulatedAPRep(t, randomKey(t), k.auth, nil, 1)); err == nil {
		t.Error("an AP-REP under the wrong key was accepted")
	}
	// Right key, but answering a different authenticator.
	other := k.auth
	other.Cusec = (other.Cusec + 1) % 1000000
	if err := k.acceptResponse(simulatedAPRep(t, k.sessionKey, other, nil, 1)); err == nil {
		t.Error("an AP-REP for another authenticator was accepted")
	}
}

// The MICs both sides exchange: the client's verifies as the acceptor would
// check it, and an acceptor's verifies here - with the acceptor subkey when
// one was asserted.
func TestMechListMIC_BothDirections(t *testing.T) {
	mechTypes := mechTypeList([]asn1.ObjectIdentifier{oidDecoy, oidKRB5})
	for name, withSubkey := range map[string]bool{"AcceptorSubkey": true, "SessionKeyOnly": false} {
		t.Run(name, func(t *testing.T) {
			k := newSimulatedContext(t)
			var sub *types.EncryptionKey
			if withSubkey {
				s := randomKey(t)
				sub = &s
			}
			if err := k.acceptResponse(simulatedAPRep(t, k.sessionKey, k.auth, sub, 77)); err != nil {
				t.Fatal(err)
			}
			key, fl := k.micKey()

			// Client to server.
			var got gssapi.MICToken
			if err := got.Unmarshal(k.initiatorMIC(t, mechTypes), false); err != nil {
				t.Fatal(err)
			}
			got.Payload = mechTypes
			if ok, err := got.Verify(key, keyusage.GSSAPI_INITIATOR_SIGN); !ok {
				t.Errorf("initiator MIC does not verify: %v", err)
			}
			if got.Flags != fl || got.SndSeqNum != uint64(k.auth.SeqNumber) {
				t.Errorf("initiator MIC flags %x seq %d", got.Flags, got.SndSeqNum)
			}

			// Server to client.
			srv := gssapi.MICToken{Flags: gssapi.MICTokenFlagSentByAcceptor | fl, SndSeqNum: 77, Payload: mechTypes}
			if err := srv.SetChecksum(key, keyusage.GSSAPI_ACCEPTOR_SIGN); err != nil {
				t.Fatal(err)
			}
			b, _ := srv.Marshal()
			if err := k.verifyAcceptorMIC(b, mechTypes); err != nil {
				t.Errorf("acceptor MIC does not verify: %v", err)
			}
			// Over a different list it must not.
			if err := k.verifyAcceptorMIC(b, mechTypeList([]asn1.ObjectIdentifier{oidKRB5})); err == nil {
				t.Error("acceptor MIC verified over a different mechanism list")
			}
		})
	}
}

// The authenticator carries exactly the binding asked for: the checksum's
// Bnd field, and the CBT claim in its authorization data.
func TestAPReq_AssertsBinding(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("der"), SignatureAlgorithm: x509.SHA256WithRSA}
	k := newSimulatedContext(t)
	k.crealm, k.cname = "EXAMPLE.COM", types.NewPrincipalName(1, "alice")
	k.tkt = messages.Ticket{TktVNO: 5, Realm: "EXAMPLE.COM", SName: types.NewPrincipalName(2, "HTTP/host.example.com")}
	k.tkt.EncPart.EType = k.sessionKey.KeyType

	right := correctBinding(t, cert)
	for name, tt := range map[string]struct {
		b       binding
		wantBnd []byte
		wantCBT bool
	}{
		"Correct":        {right, channelBindingHash(right.appData), false},
		"Wrong":          {wrongBinding(), channelBindingHash(wrongBinding().appData), false},
		"Missing":        {binding{}, make([]byte, 16), false},
		"MissingClaimed": {binding{claimCBT: true}, make([]byte, 16), true},
	} {
		t.Run(name, func(t *testing.T) {
			_, msg, err := parseKRB5MechToken(k.apReq(t, tt.b))
			if err != nil {
				t.Fatal(err)
			}
			var req messages.APReq
			if err := req.Unmarshal(msg); err != nil {
				t.Fatal(err)
			}
			plain, err := krbcrypto.DecryptEncPart(req.EncryptedAuthenticator, k.sessionKey, keyusage.AP_REQ_AUTHENTICATOR)
			if err != nil {
				t.Fatal(err)
			}
			var a types.Authenticator
			if err := a.Unmarshal(plain); err != nil {
				t.Fatal(err)
			}
			if got := a.Cksum.Checksum[4:20]; !bytes.Equal(got, tt.wantBnd) {
				t.Errorf("Bnd = %x, want %x", got, tt.wantBnd)
			}
			if right := channelBindingHash(right.appData); name == "Wrong" && bytes.Equal(a.Cksum.Checksum[4:20], right) {
				t.Error("the wrong binding equals the right one")
			}
			gotCBT := false
			for _, e := range a.AuthorizationData {
				if e.ADType != adtype.ADIfRelevant {
					continue
				}
				var inner types.AuthorizationData
				if _, err := goasn1.Unmarshal(e.ADData, &inner); err != nil {
					t.Fatal(err)
				}
				for _, ie := range inner {
					if ie.ADType == adAuthDataAPOptions && len(ie.ADData) == 4 && binary.LittleEndian.Uint32(ie.ADData)&kerbAPOptionsCBT != 0 {
						gotCBT = true
					}
				}
			}
			if gotCBT != tt.wantCBT {
				t.Errorf("CBT claimed = %v, want %v", gotCBT, tt.wantCBT)
			}
		})
	}
}
