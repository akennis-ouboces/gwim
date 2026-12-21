// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build integration

package krb5multileg

// Live tests of logins an attacker could attempt with material it captured
// or obtained legitimately elsewhere: replaying a login the server already
// accepted, and presenting a ticket issued for a different service.

import (
	"encoding/asn1"
	"encoding/base64"
	"flag"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	krbconfig "github.com/jcmturner/gokrb5/v8/config"
)

var otherSPN = flag.String("other-spn", "", "a service principal other than the server's, for TestWrongService (default HOST/<first KDC in krb5.conf>)")

func requireServer(t *testing.T) *url.URL {
	t.Helper()
	if *serverURL == "" {
		t.Skip("no -server-url given")
	}
	u, err := url.Parse(*serverURL)
	if err != nil || u.Scheme != "https" {
		t.Fatalf("-server-url %q must be an https URL (err %v)", *serverURL, err)
	}
	return u
}

// sendNegotiate sends one request carrying token and returns the status and
// the server's NegTokenResp, if it sent one.
func sendNegotiate(t *testing.T, c *http.Client, u string, token []byte) (int, *acceptorResp) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(token))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	tok, ok := negotiateToken(resp)
	if !ok {
		return resp.StatusCode, nil
	}
	r, err := parseNegTokenResp(tok)
	if err != nil {
		t.Fatalf("server's Negotiate token: %v", err)
	}
	return resp.StatusCode, r
}

// A login the server accepted, captured and sent again, must be refused -
// on the connection it was first sent on and on a new one. Channel binding
// does not stop this: the replay is sent to the same server, so it presents
// the same certificate and its binding is correct. Only the Kerberos replay
// check (the authenticator was already seen) can.
func TestReplay_CapturedLoginRefused(t *testing.T) {
	u := requireServer(t)
	cl, _ := newKrbClient(t)
	spn := firstNonEmpty(*spnFlag, "HTTP/"+u.Hostname())

	for _, newConn := range []bool{false, true} {
		name := "SameConnection"
		if newConn {
			name = "NewConnection"
		}
		t.Run(name, func(t *testing.T) {
			k := newKerberosFor(t, cl, spn)
			c := newHTTPClient(t)
			cert := probeCertificate(t, c, u.String())
			captured := negTokenInit([]asn1.ObjectIdentifier{oidKRB5}, k.apReq(t, flagBinding(t, cert)))

			status, r := sendNegotiate(t, c, u.String(), captured)
			if status != http.StatusOK {
				t.Fatalf("the original login was refused with %d; fix the setup before reading this test", status)
			}
			if r == nil || r.responseToken == nil {
				t.Fatal("the original login got no AP-REP")
			}
			if err := k.acceptResponse(r.responseToken); err != nil {
				t.Fatalf("the original login's AP-REP: %v", err)
			}
			t.Log("original login accepted")

			if newConn {
				c = newHTTPClient(t)
			}
			status, r = sendNegotiate(t, c, u.String(), captured)
			if status == http.StatusOK {
				t.Fatalf("the replayed login was accepted (server mode %s): a captured Negotiate header logs its owner in again until the authenticator expires", *serverBinding)
			}
			if r != nil && r.responseToken != nil {
				t.Error("the server sent a Kerberos token in answer to a replay")
			}
			t.Logf("replay refused with %d", status)
		})
	}
}

// A valid ticket for some other service, presented to this server, must be
// refused: the server cannot decrypt it. Checked in a one-leg login and in a
// multi-leg one, where the AP-REQ arrives on the continuation leg.
func TestWrongService_TicketForAnotherServiceRefused(t *testing.T) {
	u := requireServer(t)
	cl, cfg := newKrbClient(t)
	own := firstNonEmpty(*spnFlag, "HTTP/"+u.Hostname())
	other := firstNonEmpty(*otherSPN, defaultOtherSPN(cfg, cl.Credentials.Domain(), u.Hostname()))
	if other == "" {
		t.Skip("no other service to get a ticket for: pass -other-spn (for example HOST/<another machine>)")
	}
	if strings.EqualFold(other, own) {
		t.Fatalf("-other-spn %s is the server's own SPN", other)
	}

	// Control: the server's own ticket gets in.
	if o := login(t, nil, []asn1.ObjectIdentifier{oidKRB5}, true, flagBinding); !o.ok {
		t.Fatalf("control login with the server's own ticket was refused (%s); fix the setup before reading this test", o.refusal)
	}

	for _, f := range []struct {
		name       string
		optimistic bool
		apReqLeg   int
	}{{"OneLeg", true, 1}, {"MultiLeg", false, 2}} {
		t.Run(f.name, func(t *testing.T) {
			k := newKerberosFor(t, cl, other)
			o := login(t, k, []asn1.ObjectIdentifier{oidKRB5}, f.optimistic, flagBinding)
			if o.ok {
				t.Fatalf("a ticket for %s was accepted by the server for %s", other, own)
			}
			if o.refusedAt != f.apReqLeg {
				t.Errorf("refused at leg %d, want the AP-REQ's leg %d", o.refusedAt, f.apReqLeg)
			}
			if o.k.mutual {
				t.Error("the server sent an AP-REP for a ticket it should not be able to read")
			}
			// Kerberos reports a ticket the server cannot decrypt as
			// KRB_AP_ERR_MODIFIED. A plain refusal, with no KRB-ERROR, is
			// also a refusal.
			if o.krbError != nil && o.krbError.code != 41 {
				t.Errorf("refused with %v, want KRB_AP_ERR_MODIFIED (41)", o.krbError)
			}
		})
	}
}

// defaultOtherSPN names a service that always exists in the realm: the host
// service of its first configured KDC - unless that KDC is the server itself.
func defaultOtherSPN(cfg *krbconfig.Config, realm, serverHost string) string {
	for _, r := range cfg.Realms {
		if !strings.EqualFold(r.Realm, realm) || len(r.KDC) == 0 {
			continue
		}
		host := r.KDC[0]
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if strings.EqualFold(host, serverHost) {
			return ""
		}
		return "HOST/" + host
	}
	return ""
}
