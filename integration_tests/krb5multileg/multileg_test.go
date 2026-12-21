// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build integration

package krb5multileg

// Live tests: a Kerberos login against a running gwim server, from a client
// that is not Windows, steered into taking more than one HTTP round trip.
//
//	kinit alice@CORP.EXAMPLE.COM          # file ccache: KRB5CCNAME=FILE:/tmp/krb5cc_$(id -u)
//	go test -tags integration -v -count=1 . -args \
//	    -server-url https://websrv.corp.example.com:8443/ \
//	    -ca-file /path/to/issuing-ca.pem
//
// See README.md in this directory for the setup and what each test shows.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
)

var (
	serverURL      = flag.String("server-url", "", "https URL of a running gwim server in Kerberos mode (required; the tests skip without it)")
	spnFlag        = flag.String("spn", "", "service principal to get a ticket for (default HTTP/<host of -server-url>)")
	krb5Conf       = flag.String("krb5-conf", "", "krb5.conf path (default $KRB5_CONFIG, then /etc/krb5.conf)")
	ccachePath     = flag.String("ccache", "", "file credential cache from kinit (default $KRB5CCNAME, then /tmp/krb5cc_<uid>)")
	caFile         = flag.String("ca-file", "", "PEM file of CA certificates that issued the server's certificate (default: system roots)")
	insecure       = flag.Bool("insecure", false, "skip TLS certificate verification (test servers only)")
	channelBinding = flag.Bool("channel-binding", true, "send TLS channel bindings (needed when the server runs with -channel-binding required)")
	serverBinding  = flag.String("server-channel-binding", "required", "the -channel-binding mode the server runs with (off, when-supported or required); sets what the channel binding tests expect")
)

func newKerberos(t *testing.T, u *url.URL) *kerberos {
	t.Helper()
	cl, _ := newKrbClient(t)
	return newKerberosFor(t, cl, firstNonEmpty(*spnFlag, "HTTP/"+u.Hostname()))
}

// newKrbClient loads krb5.conf and the credential cache.
func newKrbClient(t *testing.T) (*client.Client, *krbconfig.Config) {
	t.Helper()
	confPath := firstNonEmpty(*krb5Conf, os.Getenv("KRB5_CONFIG"), defaultKrb5Conf())
	cfg, err := krbconfig.Load(confPath)
	if err != nil {
		t.Fatalf("loading %s: %v", confPath, err)
	}
	cc := firstNonEmpty(*ccachePath, os.Getenv("KRB5CCNAME"), defaultCCache())
	if cc == "" {
		t.Fatal("no credential cache: pass -ccache or set KRB5CCNAME to the file kinit wrote")
	}
	path, err := fileCCachePath(cc)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := credentials.LoadCCache(path)
	if err != nil {
		t.Fatalf("loading credential cache %s (run kinit first): %v", cc, err)
	}
	cl, err := client.NewFromCCache(cache, cfg, client.DisablePAFXFAST(true))
	if err != nil {
		t.Fatalf("creating Kerberos client from %s: %v", cc, err)
	}
	return cl, cfg
}

// newKerberosFor starts a context with a service ticket for spn.
func newKerberosFor(t *testing.T, cl *client.Client, spn string) *kerberos {
	t.Helper()
	tkt, key, err := cl.GetServiceTicket(spn)
	if err != nil {
		t.Fatalf("getting a service ticket for %s: %v", spn, err)
	}
	t.Logf("service ticket for %s, session key type %d, as %s@%s", spn, key.KeyType, cl.Credentials.UserName(), cl.Credentials.Domain())
	return &kerberos{cl: cl, crealm: cl.Credentials.Domain(), cname: cl.Credentials.CName(), spn: spn, tkt: tkt, sessionKey: key}
}

// leg is one HTTP round trip of the login, as recorded for the log.
type leg struct {
	sent     string // what the request's Negotiate token carried
	status   int
	negState int
	got      string // what the response's Negotiate token carried
	conn     string // local address of the connection used
}

// outcome is how a login ended.
type outcome struct {
	legs []leg
	k    *kerberos
	body string
	ok   bool // the server answered 200
	// When the server refused: the leg it refused on and what it said.
	refusedAt int
	refusal   string
	// krbError is set when the refusal was a KRB-ERROR from the server.
	krbError *krbError
}

// bindFunc chooses the binding an AP-REQ asserts, given the certificate the
// server presented on the connection.
type bindFunc func(t *testing.T, cert *x509.Certificate) binding

// flagBinding is the binding the positive tests send: the correct one,
// unless -channel-binding=false.
func flagBinding(t *testing.T, cert *x509.Certificate) binding {
	if !*channelBinding {
		return binding{}
	}
	return correctBinding(t, cert)
}

// login runs the HTTP Negotiate exchange. mechs is the mechanism list
// offered; with optimistic, the first request already carries the Kerberos
// AP-REQ (the usual one-leg login), otherwise it carries none and the server
// has to ask for it. bind chooses what the AP-REQ asserts about the channel.
// k is the Kerberos context to log in with; nil gets a ticket for the
// server's own SPN.
//
// A refusal is returned in the outcome; a reply that breaks the protocol
// fails the test.
func login(t *testing.T, k *kerberos, mechs []asn1.ObjectIdentifier, optimistic bool, bind bindFunc) outcome {
	t.Helper()
	if *serverURL == "" {
		t.Skip("no -server-url given")
	}
	u, err := url.Parse(*serverURL)
	if err != nil || u.Scheme != "https" {
		t.Fatalf("-server-url %q must be an https URL (err %v)", *serverURL, err)
	}
	if k == nil {
		k = newKerberos(t, u)
	}
	o := outcome{k: k}
	httpc := newHTTPClient(t)
	mechTypes := mechTypeList(mechs)

	var cert *x509.Certificate
	var sentAPReq, sentMIC, micNeeded bool
	micNeeded = !mechs[0].Equal(oidKRB5)

	var token []byte
	if optimistic {
		// The connection is not open yet, so its certificate is not known:
		// fetch it with an unauthenticated request on the same connection.
		cert = probeCertificate(t, httpc, u.String())
		token = negTokenInit(mechs, k.apReq(t, bind(t, cert)))
		sentAPReq = true
	} else {
		token = negTokenInit(mechs, nil)
	}
	sent := describeInit(mechs, optimistic)

	for i := 0; i < 5; i++ {
		var l leg
		l.sent = sent
		req, _ := http.NewRequest(http.MethodGet, u.String(), nil)
		req.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(token))
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			GotConn: func(ci httptrace.GotConnInfo) { l.conn = ci.Conn.LocalAddr().String() },
		}))
		resp, err := httpc.Do(req)
		if err != nil {
			t.Fatalf("leg %d: %v", i+1, err)
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		l.status = resp.StatusCode
		l.negState = -1
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			cert = resp.TLS.PeerCertificates[0]
		}

		srvTok, hasTok := negotiateToken(resp)
		var r *acceptorResp
		if hasTok {
			if r, err = parseNegTokenResp(srvTok); err != nil {
				t.Fatalf("leg %d: server's Negotiate token: %v", i+1, err)
			}
			l.negState = r.negState
			l.got = describeResp(r)
			if r.responseToken != nil {
				if err := k.acceptResponse(r.responseToken); err != nil {
					o.legs = append(o.legs, l)
					logLegs(t, o.legs)
					var ke *krbError
					if !errors.As(err, &ke) {
						t.Fatalf("leg %d: %v", i+1, err)
					}
					// Kerberos refused the AP-REQ. However the SPNEGO state
					// reads, nothing was authenticated.
					if resp.StatusCode == http.StatusOK {
						t.Fatalf("leg %d: the server answered 200 together with %v", i+1, ke)
					}
					o.refusedAt, o.krbError = i+1, ke
					o.refusal = fmt.Sprintf("%d with %v", resp.StatusCode, ke)
					t.Logf("refused at leg %d: %s", o.refusedAt, o.refusal)
					return o
				}
			}
			if r.mechListMIC != nil {
				if !k.mutual {
					t.Fatalf("leg %d: server sent a mechListMIC before the Kerberos context was established", i+1)
				}
				if err := k.verifyAcceptorMIC(r.mechListMIC, mechTypes); err != nil {
					t.Fatalf("leg %d: server's mechListMIC does not verify: %v", i+1, err)
				}
				micNeeded = true
			}
			if r.negState == negRequestMIC {
				micNeeded = true
			}
		}
		o.legs = append(o.legs, l)

		if resp.StatusCode == http.StatusOK {
			logLegs(t, o.legs)
			o.ok, o.body = true, string(b)
			return o
		}
		if resp.StatusCode != http.StatusUnauthorized || !hasTok || (r != nil && r.negState == negReject) {
			logLegs(t, o.legs)
			o.refusedAt = i + 1
			o.refusal = fmt.Sprintf("%d %q, body %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"), strings.TrimSpace(string(b)))
			t.Logf("refused at leg %d: %s", o.refusedAt, o.refusal)
			return o
		}

		// The server wants another leg. Send what SPNEGO calls for next.
		switch {
		case !sentAPReq:
			if r.supportedMech != nil && !r.supportedMech.Equal(oidKRB5) && !r.supportedMech.Equal(oidMSKRB5) {
				t.Fatalf("leg %d: server chose mechanism %v, not Kerberos", i+1, r.supportedMech)
			}
			token = negTokenResp(k.apReq(t, bind(t, cert)), nil)
			sentAPReq = true
			sent = "AP-REQ"
		case k.mutual && micNeeded && !sentMIC:
			token = negTokenResp(nil, k.initiatorMIC(t, mechTypes))
			sentMIC = true
			sent = "mechListMIC"
		default:
			logLegs(t, o.legs)
			t.Fatalf("leg %d: server asked for another leg, but the client has nothing more to send", i+1)
		}
	}
	logLegs(t, o.legs)
	t.Fatal("no answer after 5 legs")
	return o
}

// The usual login: the AP-REQ goes in the first request. One leg. This is
// the baseline that shows the ticket, SPN, TLS and channel binding are set up
// right before the multi-leg tests are read.
func TestBaseline_OptimisticSingleLeg(t *testing.T) {
	checkLogin(t, login(t, nil, []asn1.ObjectIdentifier{oidKRB5}, true, flagBinding), 1)
}

// No optimistic token: the first request only offers Kerberos, the server
// answers 401 with its choice and no Kerberos token, and the AP-REQ follows
// on the same connection. At least two legs, through the server's
// continuation path.
func TestMultiLeg_NoOptimisticToken(t *testing.T) {
	checkLogin(t, login(t, nil, []asn1.ObjectIdentifier{oidKRB5}, false, flagBinding), 2)
}

// A mechanism the server does not implement is offered first, so Kerberos
// is not the client's preferred choice and SPNEGO requires both sides to
// exchange a mechListMIC once Kerberos is established. Typically three legs:
// mechanism list; AP-REQ; client MIC.
func TestMultiLeg_DecoyMechanismFirst(t *testing.T) {
	o := login(t, nil, []asn1.ObjectIdentifier{oidDecoy, oidKRB5}, false, flagBinding)
	checkLogin(t, o, 2)
	if o.ok && len(o.legs) < 3 {
		t.Logf("note: %d legs; the server completed without waiting for the client's mechListMIC", len(o.legs))
	}
}

// Bindings the server must refuse, depending on the mode it runs with
// (-server-channel-binding). Each runs as a one-leg login and as a
// multi-leg one, where the AP-REQ arrives on the continuation leg.
//
//	client sends                          off     when-supported  required
//	no bindings (pre-binding client)      accept  accept          refuse
//	no bindings, but claims support       accept  refuse          refuse
//	bindings for another certificate      accept  refuse          refuse
func TestChannelBinding_Enforcement(t *testing.T) {
	mode := *serverBinding
	if mode != "off" && mode != "when-supported" && mode != "required" {
		t.Fatalf("-server-channel-binding %q: use off, when-supported or required", mode)
	}
	if *serverURL == "" {
		t.Skip("no -server-url given")
	}
	// Control: the correct binding gets in. Without this, a broken setup
	// would pass every "must refuse" case below.
	if o := login(t, nil, []asn1.ObjectIdentifier{oidKRB5}, true, correctBinding); !o.ok {
		t.Fatalf("control login with the correct binding was refused (%s); fix the setup before reading these results", o.refusal)
	}

	cases := []struct {
		name         string
		bind         bindFunc
		refusedUnder map[string]bool
	}{
		{"Missing", func(*testing.T, *x509.Certificate) binding { return binding{} },
			map[string]bool{"required": true}},
		{"MissingFromCapableClient", func(*testing.T, *x509.Certificate) binding { return binding{claimCBT: true} },
			map[string]bool{"when-supported": true, "required": true}},
		{"WrongCertificate", func(*testing.T, *x509.Certificate) binding { return wrongBinding() },
			map[string]bool{"when-supported": true, "required": true}},
	}
	flows := []struct {
		name       string
		optimistic bool
		apReqLeg   int // the leg that carries the AP-REQ
	}{{"OneLeg", true, 1}, {"MultiLeg", false, 2}}

	for _, c := range cases {
		for _, f := range flows {
			t.Run(c.name+"/"+f.name, func(t *testing.T) {
				o := login(t, nil, []asn1.ObjectIdentifier{oidKRB5}, f.optimistic, c.bind)
				if !c.refusedUnder[mode] {
					if !o.ok {
						t.Fatalf("refused under %s, want accepted: %s", mode, o.refusal)
					}
					return
				}
				if o.ok {
					t.Fatalf("accepted under %s, want refused; body %q", mode, strings.TrimSpace(o.body))
				}
				if o.refusedAt != f.apReqLeg {
					t.Errorf("refused at leg %d, want the AP-REQ's leg %d", o.refusedAt, f.apReqLeg)
				}
				if o.k.mutual {
					t.Error("the server sent an AP-REP for a login it refused")
				}
			})
		}
	}
}

func checkLogin(t *testing.T, o outcome, minLegs int) {
	t.Helper()
	if !o.ok {
		t.Fatalf("refused at leg %d: %s", o.refusedAt, o.refusal)
	}
	if len(o.legs) < minLegs {
		t.Errorf("%d legs, want at least %d", len(o.legs), minLegs)
	}
	for i, l := range o.legs[1:] {
		if l.conn != o.legs[0].conn {
			t.Errorf("leg %d used connection %s, leg 1 used %s; a multi-leg login must stay on one connection", i+2, l.conn, o.legs[0].conn)
		}
	}
	if !o.k.mutual {
		t.Error("the server never returned an AP-REP, so it was not authenticated to the client")
	}
	t.Logf("authenticated; response body: %q", strings.TrimSpace(o.body))
}

// --- plumbing ---

func newHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	cfg := &tls.Config{NextProtos: []string{"http/1.1"}, InsecureSkipVerify: *insecure} //nolint:gosec // test flag
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			t.Fatalf("no certificates in %s", *caFile)
		}
		cfg.RootCAs = pool
	}
	// HTTP/1.1 and a single connection: the server ties a multi-leg login
	// to the connection it began on.
	tr := &http.Transport{
		TLSClientConfig:     cfg,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// probeCertificate makes an unauthenticated request to learn the server's
// certificate, leaving the connection open for the next request.
func probeCertificate(t *testing.T, c *http.Client, u string) *x509.Certificate {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("no TLS server certificate")
	}
	return resp.TLS.PeerCertificates[0]
}

// negotiateToken returns the token of the response's Negotiate challenge, if
// it has one.
func negotiateToken(resp *http.Response) ([]byte, bool) {
	for _, h := range resp.Header.Values("WWW-Authenticate") {
		if strings.HasPrefix(h, "Negotiate ") {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len("Negotiate "):]))
			return b, err == nil && len(b) > 0
		}
	}
	return nil, false
}

func describeInit(mechs []asn1.ObjectIdentifier, optimistic bool) string {
	names := make([]string, len(mechs))
	for i, m := range mechs {
		names[i] = mechName(m)
	}
	s := "NegTokenInit[" + strings.Join(names, ",") + "]"
	if optimistic {
		return s + "+AP-REQ"
	}
	return s + " (no token)"
}

func describeResp(r *acceptorResp) string {
	var parts []string
	if r.supportedMech != nil {
		parts = append(parts, "chose "+mechName(r.supportedMech))
	}
	if r.responseToken != nil {
		parts = append(parts, "Kerberos token")
	}
	if r.mechListMIC != nil {
		parts = append(parts, "mechListMIC")
	}
	if len(parts) == 0 {
		return "(empty)"
	}
	return strings.Join(parts, ", ")
}

func mechName(m asn1.ObjectIdentifier) string {
	switch {
	case m.Equal(oidKRB5):
		return "krb5"
	case m.Equal(oidMSKRB5):
		return "ms-krb5"
	case m.Equal(oidDecoy):
		return "decoy"
	}
	return m.String()
}

func logLegs(t *testing.T, legs []leg) {
	t.Helper()
	states := map[int]string{-1: "-", negAcceptCompleted: "accept-completed", negAcceptIncomplete: "accept-incomplete", negReject: "reject", negRequestMIC: "request-mic"}
	for i, l := range legs {
		t.Logf("leg %d on %s: sent %s -> %d, negState %s, got %s", i+1, l.conn, l.sent, l.status, states[l.negState], firstNonEmpty(l.got, "(no token)"))
	}
}

// defaultKrb5Conf is where MIT Kerberos keeps its configuration.
func defaultKrb5Conf() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "MIT", "Kerberos5", "krb5.ini")
	}
	return "/etc/krb5.conf"
}

// defaultCCache is MIT's default file credential cache on Unix. Windows has
// no file cache by default (tickets live in LSA, out of gokrb5's reach), so
// there it must be named.
func defaultCCache() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	return fmt.Sprintf("/tmp/krb5cc_%d", os.Getuid())
}

// fileCCachePath turns a credential cache name into a file path. A bare path
// - including a Windows one such as C:\temp\krb5cc - is a file cache; so is
// FILE:<path>. Any other TYPE: prefix names a cache gokrb5 cannot read.
func fileCCachePath(name string) (string, error) {
	if rest, ok := strings.CutPrefix(name, "FILE:"); ok {
		return rest, nil
	}
	if i := strings.Index(name, ":"); i > 1 { // i == 1 is a drive letter
		return "", fmt.Errorf("credential cache %q is a %s cache; gokrb5 reads only file caches. Set KRB5CCNAME=FILE:<path> before kinit", name, name[:i])
	}
	return name, nil
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
