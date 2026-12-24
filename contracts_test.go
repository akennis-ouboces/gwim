// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package gwim

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// panicsWith reports whether f panics with a message containing want.
func panicsWith(t *testing.T, want string, f func()) {
	t.Helper()
	defer func() {
		t.Helper()
		p := recover()
		if p == nil {
			t.Errorf("did not panic, want %q", want)
			return
		}
		if msg, _ := p.(string); !strings.Contains(msg, want) {
			t.Errorf("panicked with %v, want %q", p, want)
		}
	}()
	f()
}

func TestNilOptionsAreErrors(t *testing.T) {
	if _, err := NewSSPIProvider(WithNTLM(), nil); err == nil {
		t.Error("NewSSPIProvider accepted a nil option")
	}
	if _, err := NewLDAPProvider(nil); err == nil {
		t.Error("NewLDAPProvider accepted a nil option")
	}
	if _, _, err := NewNegotiateTransport("HTTP/api.example.local", nil); err == nil {
		t.Error("NewNegotiateTransport accepted a nil option")
	}
}

func TestNewSSPIProvider_UnknownChannelBindingMode(t *testing.T) {
	if p, err := NewSSPIProvider(WithChannelBinding(ChannelBindingMode(42))); err == nil {
		p.Close()
		t.Error("an unknown channel binding mode was accepted")
	}
}

// Configuration that can never work is refused before the directory is
// contacted.
func TestNewLDAPProvider_RejectsNegativeTTL(t *testing.T) {
	_, err := NewLDAPProvider(
		WithLDAPAddress("dc01.invalid:636"),
		WithLDAPUsersDN("OU=Users,DC=corp,DC=local"),
		WithLDAPServiceAccountSPN("ldap/dc01.invalid"),
		WithLDAPConnectionTTL(-time.Minute),
	)
	if err == nil || !strings.Contains(err.Error(), "TTL") {
		t.Errorf("err = %v, want the TTL refused", err)
	}
}

func TestZeroValueProviders(t *testing.T) {
	next := http.NotFoundHandler()
	panicsWith(t, "NewSSPIProvider", func() { (&SSPIProvider{}).Middleware(next) })
	panicsWith(t, "NewLDAPProvider", func() { (&LDAPProvider{}).Middleware(next) })
	if err := (&SSPIProvider{}).Close(); err != nil {
		t.Errorf("SSPIProvider{}.Close() = %v", err)
	}
	if err := (&LDAPProvider{}).Close(); err != nil {
		t.Errorf("LDAPProvider{}.Close() = %v", err)
	}
	if _, err := (&LDAPProvider{}).Groups(context.Background(), "alice"); !errors.Is(err, ErrLDAPConnection) {
		t.Errorf("LDAPProvider{}.Groups err = %v, want ErrLDAPConnection", err)
	}
}

func TestConfigureServerNeedsAServerAndAProvider(t *testing.T) {
	p, err := NewSSPIProvider()
	if err != nil {
		t.Fatalf("NewSSPIProvider: %v", err)
	}
	defer p.Close()
	if err := ConfigureServer(nil, p); err == nil {
		t.Error("ConfigureServer(nil, p) succeeded")
	}
	if err := ConfigureServer(&http.Server{}, nil); err == nil {
		t.Error("ConfigureServer(srv, nil) succeeded")
	}
	if err := ConfigureServer(&http.Server{}, &SSPIProvider{}); err == nil {
		t.Error("ConfigureServer accepted a zero-value SSPIProvider")
	}
}

// Channel binding needs a TLS config to capture certificates from; asking
// for it without one is a startup error, not a runtime surprise.
func TestConfigureServer_ChannelBindingNeedsTLSConfig(t *testing.T) {
	p, err := NewSSPIProvider(WithChannelBinding(ChannelBindingRequired))
	if err != nil {
		t.Fatalf("NewSSPIProvider: %v", err)
	}
	defer p.Close()
	if err := ConfigureServer(&http.Server{}, p); err == nil {
		t.Error("ConfigureServer enabled channel binding on a server with no TLSConfig")
	}
}

// Forgetting ConfigureServer refuses every request - the very first
// challenge included - through OnServerNotConfigured.
func TestMiddlewareRefusesUnconfiguredServer(t *testing.T) {
	for _, ntlm := range []bool{false, true} {
		var opts []SSPIOption
		if ntlm {
			opts = append(opts, WithNTLM())
		}
		var got error
		opts = append(opts, WithSSPIErrorHandlers(AuthErrorHandlers{
			OnServerNotConfigured: func(w http.ResponseWriter, r *http.Request, err error) {
				got = err
				http.Error(w, "not configured", http.StatusInternalServerError)
			},
		}))
		p, err := NewSSPIProvider(opts...)
		if err != nil {
			t.Fatalf("NewSSPIProvider: %v", err)
		}
		reached := false
		h := p.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
		rr := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.TLS = &tls.ConnectionState{}
		h.ServeHTTP(rr, req)
		p.Close()
		if reached || rr.Code != http.StatusInternalServerError || !errors.Is(got, ErrServerNotConfigured) {
			t.Errorf("ntlm=%v: reached=%v code=%d err=%v; want refused with ErrServerNotConfigured", ntlm, reached, rr.Code, got)
		}
	}
}

// On a configured TLS server the middleware, with its default options,
// gets past the TLS and configuration checks and challenges an anonymous
// client as usual.
func TestMiddlewareChallengesOnConfiguredServer(t *testing.T) {
	p, err := NewSSPIProvider()
	if err != nil {
		t.Fatalf("NewSSPIProvider: %v", err)
	}
	defer p.Close()
	cert, pool := loopbackCert(t)
	srv := &http.Server{Handler: p.Middleware(http.NotFoundHandler()), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	if err := ConfigureServer(srv, p); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := c.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != "Negotiate" {
		t.Errorf("status %d, WWW-Authenticate %q; want a 401 Negotiate challenge", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

func TestContextHelpersNeedARequest(t *testing.T) {
	for name, f := range map[string]func(){
		"User":              func() { User(nil) },
		"SetUser":           func() { SetUser(nil, "alice") },
		"UserDomain":        func() { UserDomain(nil) },
		"SetUserDomain":     func() { SetUserDomain(nil, "corp") },
		"UserGroups":        func() { UserGroups(nil) },
		"SetUserGroups":     func() { SetUserGroups(nil, nil) },
		"UserAttributes":    func() { UserAttributes(nil) },
		"SetUserAttributes": func() { SetUserAttributes(nil, nil) },
	} {
		panicsWith(t, name, f)
	}
	// The helpers still work on a real request.
	if u, ok := User(SetUser(httptest.NewRequest("GET", "/", nil), `CORP\Alice`)); !ok || u != "alice" {
		t.Errorf("User = %q, %v", u, ok)
	}
}

// OnInternalError receives a violation callers can recognise through the
// re-exported type.
func TestContractViolationIsRecognisable(t *testing.T) {
	var got error
	h := AuthErrorHandlers{OnInternalError: func(w http.ResponseWriter, r *http.Request, err error) { got = err }}
	h.GetOnInternalError()(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), &ContractViolation{Kind: "invariant", Message: "x"})
	var v *ContractViolation
	if !errors.As(got, &v) || v.Message != "x" {
		t.Errorf("got %v, want a *ContractViolation", got)
	}
}
