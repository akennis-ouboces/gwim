// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/alexbrainman/sspi"
	spnego "github.com/alexbrainman/sspi/negotiate"
)

// boundMockProvider is a mockSecurityProvider that can also start a bound
// handshake. Each bound handshake gets its own context and a token naming its
// order, and the bindings it was given are recorded.
type boundMockProvider struct {
	mockSecurityProvider
	mu       sync.Mutex
	cbts     [][]byte
	contexts []*mockSecurityContext
	boundErr error
	// unbound holds the contexts of the unbound first tokens, which every
	// bound first leg starts with before its connection is known.
	unbound []*mockSecurityContext
}

func (p *boundMockProvider) NewContext() (clientSecurityContext, []byte, error) {
	p.starts.Add(1)
	if p.err != nil {
		return nil, nil, p.err
	}
	c := &mockSecurityContext{}
	p.mu.Lock()
	p.unbound = append(p.unbound, c)
	p.mu.Unlock()
	return c, []byte("unbound"), nil
}

func (p *boundMockProvider) setBoundErr(err error) {
	p.mu.Lock()
	p.boundErr = err
	p.mu.Unlock()
}

func (p *boundMockProvider) NewBoundContext(cbt []byte) (clientSecurityContext, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cbts = append(p.cbts, cbt)
	if p.boundErr != nil {
		return nil, nil, p.boundErr
	}
	c := &mockSecurityContext{}
	p.contexts = append(p.contexts, c)
	return c, []byte(fmt.Sprintf("bound-%d", len(p.contexts))), nil
}

func boundGet(t *testing.T, ct *ClientTransport, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ct.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// The first token must be built for the connection it travels on, carry that
// connection's certificate as its binding, and reach the server.
func TestClientTransport_BindsFirstTokenToItsConnection(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "HTTP1"
		if h2 {
			name = "HTTP2"
		}
		t.Run(name, func(t *testing.T) {
			var gotAuth atomic.Value
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth.Store(r.Header.Get(authorization) + " over " + r.Proto)
			}))
			server.EnableHTTP2 = h2
			server.StartTLS()
			defer server.Close()

			provider := &boundMockProvider{}
			ct := &ClientTransport{base: server.Client().Transport, provider: provider, target: "HTTP/test", bindConn: true}
			if resp := boundGet(t, ct, server.URL); resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}

			proto := "HTTP/1.1"
			if h2 {
				proto = "HTTP/2.0"
			}
			if want := schemeHeader(negotiate, "bound-1") + " over " + proto; gotAuth.Load() != want {
				t.Errorf("server saw %q, want %q", gotAuth.Load(), want)
			}
			want, err := createChannelBindings(server.Certificate())
			if err != nil {
				t.Fatal(err)
			}
			if len(provider.cbts) != 1 || !bytes.Equal(provider.cbts[0], want) {
				t.Errorf("provider was given %d sets of bindings, want one for the server's certificate", len(provider.cbts))
			}
			// The unbound token the request started with was replaced, and
			// its context released, once the connection was known.
			if n := len(provider.unbound); n != 1 || !provider.unbound[0].released {
				t.Errorf("unbound contexts = %d, want 1, released", n)
			}
			if !provider.contexts[0].released {
				t.Error("the security context was not released")
			}
		})
	}
}

// Two connections presenting different certificates: each token is bound to
// the certificate of its own connection, never to the earlier one.
func TestClientTransport_BindsEachConnectionToItsOwnCertificate(t *testing.T) {
	certs := []tls.Certificate{testCert(t, x509.ECDSAWithSHA256), testCert(t, x509.ECDSAWithSHA256)}
	var handshakes atomic.Int32
	// Not httptest's server, which injects a certificate of its own.
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		TLSConfig: &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &certs[(handshakes.Add(1)-1)%2], nil
		}},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.ServeTLS(ln, "", "")
	defer server.Close()
	url := "https://" + ln.Addr().String()

	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	provider := &boundMockProvider{}
	ct := &ClientTransport{base: tr, provider: provider, target: "HTTP/test", bindConn: true}

	for i := range certs {
		resp := boundGet(t, ct, url)
		tr.CloseIdleConnections()
		want, err := createChannelBindings(resp.TLS.PeerCertificates[0])
		if err != nil {
			t.Fatal(err)
		}
		if !resp.TLS.PeerCertificates[0].Equal(certs[i].Leaf) {
			t.Fatalf("request %d: the server did not present certificate %d", i, i)
		}
		if len(provider.cbts) != i+1 || !bytes.Equal(provider.cbts[i], want) {
			t.Errorf("request %d: token was not bound to the certificate of its own connection", i)
		}
	}
}

// Plain http has no certificate to bind to: the token is built unbound.
func TestClientTransport_BoundFirstLegWithoutTLS(t *testing.T) {
	var gotAuth atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get(authorization))
	}))
	defer server.Close()

	provider := &boundMockProvider{}
	ct := &ClientTransport{base: server.Client().Transport, provider: provider, target: "HTTP/test", bindConn: true}
	boundGet(t, ct, server.URL)

	if want := schemeHeader(negotiate, "bound-1"); gotAuth.Load() != want {
		t.Errorf("server saw %q, want %q", gotAuth.Load(), want)
	}
	if len(provider.cbts) != 1 || len(provider.cbts[0]) != 0 {
		t.Errorf("bindings = %v, want one empty set", provider.cbts)
	}
}

// The handshake carries on from a bound first leg exactly as from an unbound
// one: the server's challenge goes to the context that leg created.
func TestClientTransport_BoundFirstLegContinues(t *testing.T) {
	var auths, bodies []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get(authorization))
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if len(auths) == 1 {
			w.Header().Set(wwwAuthenticate, schemeHeader(negotiate, "challenge"))
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer server.Close()

	provider := &boundMockProvider{}
	ct := &ClientTransport{base: server.Client().Transport, provider: provider, target: "HTTP/test", bindConn: true}
	req, err := http.NewRequest(http.MethodPost, server.URL, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	// The mock context has no scripted step, so the handshake ends in an
	// error once the challenge has been handed to it - which is the point.
	if resp, err := ct.RoundTrip(req); err == nil {
		resp.Body.Close()
		t.Fatal("expected the unscripted continuation to fail")
	}

	if len(provider.contexts) != 1 {
		t.Fatalf("%d contexts were started, want 1", len(provider.contexts))
	}
	c := provider.contexts[0]
	if len(c.updates) != 1 || string(c.updates[0]) != "challenge" {
		t.Errorf("context updates = %q, want the server's challenge", c.updates)
	}
	if !c.released {
		t.Error("the security context was not released")
	}
	if len(auths) != 1 || auths[0] != schemeHeader(negotiate, "bound-1") || bodies[0] != "payload" {
		t.Errorf("first leg: auths = %q, bodies = %q", auths, bodies)
	}
}

// A handshake that cannot be started is an error, not a silently
// unauthenticated request handed back to the caller - and the request must not
// have reached the server, so that the caller can retry it without the server
// acting on it twice.
func TestClientTransport_BoundFirstLegContextError(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "HTTP1"
		if h2 {
			name = "HTTP2"
		}
		t.Run(name, func(t *testing.T) {
			var delivered atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				delivered.Add(1)
			}))
			server.EnableHTTP2 = h2
			server.StartTLS()
			defer server.Close()

			provider := &boundMockProvider{boundErr: errors.New("no credentials")}
			ct := &ClientTransport{base: server.Client().Transport, provider: provider, target: "HTTP/test", bindConn: true}
			req, _ := http.NewRequest(http.MethodPost, server.URL, strings.NewReader("payload"))
			resp, err := ct.RoundTrip(req)
			if err == nil {
				resp.Body.Close()
				t.Fatal("expected an error")
			}
			if !errors.Is(err, provider.boundErr) {
				t.Errorf("error = %v, want it to wrap the provider's", err)
			}
			if n := delivered.Load(); n != 0 {
				t.Errorf("the server received the request %d times, want 0", n)
			}
			if len(provider.unbound) != 1 || !provider.unbound[0].released {
				t.Error("the unbound context was not released")
			}
		})
	}
}

// The same on a pooled HTTP/1 connection, which the transport would retry on a
// fresh connection if the write failed: the request must not get through there
// either.
func TestClientTransport_BoundFirstLegContextErrorOnReusedConn(t *testing.T) {
	var delivered atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delivered.Add(1)
	}))
	defer server.Close()

	provider := &boundMockProvider{}
	ct := &ClientTransport{base: server.Client().Transport, provider: provider, target: "HTTP/test", bindConn: true}
	boundGet(t, ct, server.URL)

	provider.setBoundErr(errors.New("ticket expired"))
	req, _ := http.NewRequest(http.MethodGet, server.URL, nil)
	if resp, err := ct.RoundTrip(req); err == nil {
		resp.Body.Close()
		t.Fatal("expected an error")
	}
	if n := delivered.Load(); n != 1 {
		t.Errorf("the server received %d requests, want only the first", n)
	}

	// The transport recovers once tokens can be made again.
	provider.setBoundErr(nil)
	if resp := boundGet(t, ct, server.URL); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// A base transport that never reports its connection sends the request once,
// with the unbound token it started with - never bare, and never twice.
func TestClientTransport_BoundFirstLegUnreportedConnection(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var auths, bodies []string
			base := captureRoundTripper(func(r *http.Request) (*http.Response, error) {
				auths = append(auths, r.Header.Get(authorization))
				body, _ := io.ReadAll(r.Body)
				bodies = append(bodies, string(body))
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
			})
			provider := &boundMockProvider{}
			ct := &ClientTransport{base: base, provider: provider, target: "HTTP/test", bindConn: true}

			// A body that cannot be replayed: a second send could only fail.
			req, _ := http.NewRequest(http.MethodPost, "https://api.example.local/", io.NopCloser(strings.NewReader("payload")))
			resp, err := ct.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != status {
				t.Errorf("status = %d, want %d", resp.StatusCode, status)
			}
			if len(auths) != 1 || auths[0] != schemeHeader(negotiate, "unbound") || bodies[0] != "payload" {
				t.Errorf("requests: auths = %q, bodies = %q; want one, with the unbound token", auths, bodies)
			}
			if len(provider.cbts) != 0 || provider.starts.Load() != 1 {
				t.Errorf("bound starts = %d, unbound starts = %d; want 0 and 1", len(provider.cbts), provider.starts.Load())
			}
			if !provider.unbound[0].released {
				t.Error("the unbound context was not released")
			}
		})
	}
}

// The bound context is held to the negotiate package's rules: a step that
// leaves the handshake open must produce a token.
func TestCheckNegotiateStep(t *testing.T) {
	tests := []struct {
		name    string
		done    bool
		n       int
		first   bool
		wantErr bool
	}{
		{"FirstWithToken", false, 10, true, false},
		{"FirstEmpty", false, 0, true, true},
		{"FirstAlreadyComplete", true, 10, true, true},
		{"ContinueWithToken", false, 10, false, false},
		{"ContinueEmpty", false, 0, false, true},
		{"CompleteEmpty", true, 0, false, false},
		{"CompleteWithToken", true, 10, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := checkNegotiateStep(tt.done, tt.n, tt.first); (err != nil) != tt.wantErr {
				t.Errorf("checkNegotiateStep(%v, %d, %v) = %v, wantErr %v", tt.done, tt.n, tt.first, err, tt.wantErr)
			}
		})
	}
}

// Without bindConn the provider's ordinary, unbound path is used untouched.
func TestClientTransport_NoBindingWithoutBindConn(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	provider := &boundMockProvider{}
	provider.context = &mockSecurityContext{}
	provider.token = []byte("unbound")
	ct := &ClientTransport{base: server.Client().Transport, provider: provider, target: "HTTP/test"}
	boundGet(t, ct, server.URL)
	if len(provider.cbts) != 0 || provider.starts.Load() != 1 {
		t.Errorf("bound starts = %d, unbound starts = %d; want 0 and 1", len(provider.cbts), provider.starts.Load())
	}
}

// negotiateTestHandler is a multi-leg Negotiate acceptor: unlike the Kerberos
// middleware it carries a handshake across requests on one connection, which
// the NTLM that Negotiate falls back to on a loopback needs.
func negotiateTestHandler(creds *sspi.Credentials, mode ChannelBindingMode, authenticated *atomic.Bool) http.Handler {
	var sessions sync.Map // connection ID -> *sspi.Context
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connID := r.Context().Value(ContextKeyConnID)
		header := r.Header.Get(authorization)
		if !strings.HasPrefix(header, negotiateSpc) {
			w.Header().Set(wwwAuthenticate, negotiate)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		token, err := base64.StdEncoding.DecodeString(header[len(negotiateSpc):])
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cbt, err := requestChannelBindings(r, mode)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var c *sspi.Context
		if v, ok := sessions.LoadAndDelete(connID); ok {
			c = v.(*sspi.Context)
		} else {
			c = sspi.NewServerContext(creds, mode.acceptFlags())
		}
		pkg, err := spnego.GetPackageInfo()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		out := make([]byte, pkg.MaxToken)
		var outBuf [1]sspi.SecBuffer
		outBuf[0].Set(sspi.SECBUFFER_TOKEN, out)
		outDesc := &sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: 1, Buffers: &outBuf[0]}
		ret := c.Update(nil, outDesc, tokenInput(token, cbt))
		reply := negotiate
		if n := outBuf[0].BufferSize; n > 0 && (ret == sspi.SEC_E_OK || ret == sspi.SEC_I_CONTINUE_NEEDED) {
			reply += " " + base64.StdEncoding.EncodeToString(out[:n])
		}
		switch ret {
		case sspi.SEC_E_OK:
			_ = c.Release()
			authenticated.Store(true)
			w.Header().Set(wwwAuthenticate, reply)
		case sspi.SEC_I_CONTINUE_NEEDED:
			sessions.Store(connID, c)
			w.Header().Set(wwwAuthenticate, reply)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			_ = c.Release()
			w.Header().Set(wwwAuthenticate, negotiate)
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
}

// rebindingProvider replaces the bindings the transport worked out, so a
// client that binds wrongly, or not at all, can be put in front of the server.
type rebindingProvider struct {
	*spnegoProvider
	rebind func(cbt []byte) []byte
	bound  atomic.Int32
}

func (p *rebindingProvider) NewBoundContext(cbt []byte) (clientSecurityContext, []byte, error) {
	if len(cbt) > 0 {
		p.bound.Add(1)
	}
	return p.spnegoProvider.NewBoundContext(p.rebind(cbt))
}

// End to end against real SSPI: the transport's own Negotiate handshake for
// the current user, over real TLS, against a server that enforces channel
// binding. On a loopback Negotiate normally settles on NTLM; the binding
// travels the same way whichever mechanism it picks.
func TestChannelBinding_RealNegotiateClientOverTLS(t *testing.T) {
	serverCreds, err := sspi.AcquireCredentials("", "Negotiate", sspi.SECPKG_CRED_INBOUND, nil)
	if err != nil {
		t.Skipf("cannot acquire server credentials: %v", err)
	}
	defer serverCreds.Release()
	clientCreds, err := spnego.AcquireCurrentUserCredentials()
	if err != nil {
		t.Skipf("cannot acquire client credentials: %v", err)
	}
	defer clientCreds.Release()

	serverCert := testCert(t, x509.ECDSAWithSHA256)
	otherCBT, err := createChannelBindings(testCert(t, x509.ECDSAWithSHA256).Leaf)
	if err != nil {
		t.Fatal(err)
	}
	asIs := func(cbt []byte) []byte { return cbt }
	wrong := func([]byte) []byte { return otherCBT }
	none := func([]byte) []byte { return nil }

	// run performs one authenticated GET and reports the status, whether the
	// server completed an authentication, and whether the transport handed
	// the provider bindings for the connection.
	run := func(t *testing.T, mode ChannelBindingMode, rebind func([]byte) []byte) (int, bool, bool) {
		t.Helper()
		var authenticated atomic.Bool
		url, tr := bindingServer(t, serverCert, true, true, negotiateTestHandler(serverCreds, mode, &authenticated))
		provider := &rebindingProvider{spnegoProvider: &spnegoProvider{creds: clientCreds, spn: "HTTP/127.0.0.1"}, rebind: rebind}
		ct := &ClientTransport{base: tr, provider: provider, target: "HTTP/127.0.0.1", verifyMutual: true, bindConn: true}
		resp, err := (&http.Client{Transport: ct}).Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, authenticated.Load(), provider.bound.Load() > 0
	}

	// Baseline: if an unbound Negotiate loopback does not work here, nothing
	// below can.
	if status, ok, _ := run(t, ChannelBindingOff, none); status != http.StatusOK || !ok {
		t.Skipf("Negotiate loopback is not available here (status %d, authenticated %v)", status, ok)
	}

	tests := []struct {
		name   string
		mode   ChannelBindingMode
		rebind func([]byte) []byte
		wantOK bool
	}{
		{"Off_TransportBinding", ChannelBindingOff, asIs, true},
		{"Required_TransportBinding", ChannelBindingRequired, asIs, true},
		{"Required_WrongBinding", ChannelBindingRequired, wrong, false},
		{"Required_NoBinding", ChannelBindingRequired, none, false},
		{"WhenSupported_TransportBinding", ChannelBindingWhenSupported, asIs, true},
		{"WhenSupported_WrongBinding", ChannelBindingWhenSupported, wrong, false},
		{"WhenSupported_NoBindingFromCapableClient", ChannelBindingWhenSupported, none, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, ok, bound := run(t, tt.mode, tt.rebind)
			if !bound {
				t.Error("the transport gave the provider no bindings for the connection")
			}
			if tt.wantOK {
				if status != http.StatusOK || !ok {
					t.Errorf("status = %d, authenticated = %v; want 200 and true", status, ok)
				}
				return
			}
			if status != http.StatusUnauthorized || ok {
				t.Errorf("status = %d, authenticated = %v; want 401 and false", status, ok)
			}
		})
	}
}
