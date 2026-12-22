// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexbrainman/sspi"
	"github.com/patrickmn/go-cache"
)

// continuingKerberosContext always asks for another leg, and reports its
// release on a channel, so a test can see it from another goroutine.
type continuingKerberosContext struct {
	released chan struct{}
}

func (c *continuingKerberosContext) Update(_, _ []byte) (bool, []byte, error) {
	return false, []byte("challenge"), nil
}
func (c *continuingKerberosContext) GetUsername() (string, error) { return "", errors.New("not done") }
func (c *continuingKerberosContext) PackageName() (string, error) { return "", errors.New("not done") }
func (c *continuingKerberosContext) Release() error {
	close(c.released)
	return nil
}

// continuingKerberosProvider starts a fresh continuingKerberosContext each
// time and keeps them all.
type continuingKerberosProvider struct {
	starts atomic.Int32
	ctxs   chan *continuingKerberosContext
}

func newContinuingKerberosProvider() *continuingKerberosProvider {
	return &continuingKerberosProvider{ctxs: make(chan *continuingKerberosContext, 100)}
}

func (p *continuingKerberosProvider) NewServerContext(*sspi.Credentials, uint32) kerberosServerContext {
	p.starts.Add(1)
	c := &continuingKerberosContext{released: make(chan struct{})}
	p.ctxs <- c
	return c
}

// recordAuthFailed returns handlers whose OnAuthFailed stores its error in
// *got.
func recordAuthFailed(got *error) AuthErrorHandlers {
	h := DefaultAuthErrorHandlers()
	inner := h.OnAuthFailed
	h.OnAuthFailed = func(w http.ResponseWriter, r *http.Request, err error) {
		*got = err
		inner(w, r, err)
	}
	return h
}

// In Kerberos mode a raw NTLM message is refused before SSPI sees it, so it
// cannot leave a half-finished NTLM context behind.
func TestKerberosAuthn_RefusesRawNTLMToken(t *testing.T) {
	kp := newContinuingKerberosProvider()
	var failed error
	h := testKerberosAuthn(kp, recordAuthFailed(&failed), ServerAuthOptions{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a raw NTLM token got through")
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, negotiateRequest("NTLMSSP\x00\x01\x00\x00\x00", 1))
	if rr.Code != http.StatusUnauthorized || failed == nil {
		t.Fatalf("status %d, OnAuthFailed error %v; want 401 through OnAuthFailed", rr.Code, failed)
	}
	if n := kp.starts.Load(); n != 0 {
		t.Errorf("%d SSPI contexts started for a raw NTLM token, want 0", n)
	}
}

// Once MaxPendingHandshakes handshakes are kept, a new one that needs a
// second leg is refused and its context released; one already kept can
// still go on.
func TestKerberosAuthn_CapsPendingHandshakes(t *testing.T) {
	kp := newContinuingKerberosProvider()
	var failed error
	sessions := cache.New(time.Minute, time.Minute)
	h := kerberosAuthn(nil, kp, sessions, kerberosPackage, recordAuthFailed(&failed), ServerAuthOptions{MaxPendingHandshakes: 2})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	for id := uint64(1); id <= 2; id++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, negotiateRequest("first", id))
		if rr.Code != http.StatusUnauthorized || rr.Header().Get(wwwAuthenticate) == negotiate || failed != nil {
			t.Fatalf("conn %d: status %d, challenge %q, error %v; want a continuation", id, rr.Code, rr.Header().Get(wwwAuthenticate), failed)
		}
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, negotiateRequest("first", 3))
	if !errors.Is(failed, ErrTooManyHandshakes) || rr.Header().Get(wwwAuthenticate) != "" {
		t.Fatalf("third handshake: error %v, %s %q; want ErrTooManyHandshakes with no challenge", failed, wwwAuthenticate, rr.Header().Get(wwwAuthenticate))
	}
	if sessions.ItemCount() != 2 {
		t.Errorf("%d handshakes kept, want 2", sessions.ItemCount())
	}
	// The refused handshake's context is the third one started.
	<-kp.ctxs
	<-kp.ctxs
	select {
	case <-(<-kp.ctxs).released:
	default:
		t.Error("the refused handshake's context was not released")
	}

	// A handshake already kept is not counted again.
	failed = nil
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, negotiateRequest("second", 1))
	if failed != nil || rr.Code != http.StatusUnauthorized {
		t.Errorf("continuing a kept handshake: status %d, error %v; want another continuation", rr.Code, failed)
	}
}

func TestNtlmAuthn_CapsPendingHandshakes(t *testing.T) {
	refused := &mockNtlmServerContext{updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED}}
	np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{
		{updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED}},
		refused,
	}}
	var failed error
	authCache := cache.New(time.Minute, time.Minute)
	h := ntlmAuthn(nil, np, authCache, recordAuthFailed(&failed), ServerAuthOptions{MaxPendingHandshakes: 1})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, ntlmRequest(1, "negotiate"))
	if failed != nil || rr.Header().Get(wwwAuthenticate) == ntlmScheme {
		t.Fatalf("first handshake: error %v, %s %q; want a challenge", failed, wwwAuthenticate, rr.Header().Get(wwwAuthenticate))
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, ntlmRequest(2, "negotiate"))
	if !errors.Is(failed, ErrTooManyHandshakes) {
		t.Fatalf("second handshake: error %v, want ErrTooManyHandshakes", failed)
	}
	if refused.releases != 1 {
		t.Errorf("refused handshake's context released %d times, want 1", refused.releases)
	}
	if authCache.ItemCount() != 1 {
		t.Errorf("%d handshakes kept, want 1", authCache.ItemCount())
	}
}

// A handshake left half finished is released as soon as its connection
// closes, not only when the cache expires it.
func TestKerberosAuthn_ReleasesHandshakeOnConnectionClose(t *testing.T) {
	kp := newContinuingKerberosProvider()
	// Long expiry: only the connection closing can release the context in
	// time.
	sessions := cache.New(time.Hour, time.Hour)
	mw := kerberosAuthn(nil, kp, sessions, kerberosPackage, DefaultAuthErrorHandlers(), ServerAuthOptions{})
	srv := httptest.NewUnstartedServer(mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
	if err := ConfigureServer(srv.Config, ChannelBindingOff); err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()

	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.Header.Set(authorization, negotiateSpc+base64.StdEncoding.EncodeToString([]byte("first")))
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || sessions.ItemCount() != 1 {
		t.Fatalf("status %d with %d handshakes kept; want 401 with one kept", resp.StatusCode, sessions.ItemCount())
	}
	ctx := <-kp.ctxs
	select {
	case <-ctx.released:
		t.Fatal("the context was released while its connection was still open")
	default:
	}

	tr.CloseIdleConnections()
	select {
	case <-ctx.released:
	case <-time.After(5 * time.Second):
		t.Fatal("the context was not released after its connection closed")
	}
	if n := sessions.ItemCount(); n != 0 {
		t.Errorf("%d handshakes still kept after the connection closed", n)
	}
}

// ConfigureServer keeps a ConnState callback already set.
func TestConfigureServer_KeepsConnState(t *testing.T) {
	var states []http.ConnState
	srv := &http.Server{ConnState: func(_ net.Conn, s http.ConnState) { states = append(states, s) }}
	if err := ConfigureServer(srv, ChannelBindingOff); err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	srv.ConnContext(context.Background(), c1)
	srv.ConnState(c1, http.StateNew)
	srv.ConnState(c1, http.StateClosed)
	if len(states) != 2 || states[0] != http.StateNew || states[1] != http.StateClosed {
		t.Errorf("existing ConnState saw %v, want [new closed]", states)
	}
}

func TestConnCloser(t *testing.T) {
	var c connCloser
	var ran []string
	c.onClose("a", func() { ran = append(ran, "a1") })
	c.onClose("a", func() { ran = append(ran, "a2") }) // replaces a1
	c.onClose("b", func() { ran = append(ran, "b") })
	c.close()
	if len(ran) != 2 || !(ran[0] == "a2" || ran[1] == "a2") {
		t.Fatalf("close ran %v, want a2 and b once each", ran)
	}
	c.close()
	if len(ran) != 2 {
		t.Fatalf("a second close ran cleanups again: %v", ran)
	}
	c.onClose("c", func() { ran = append(ran, "c") })
	if len(ran) != 3 || ran[2] != "c" {
		t.Errorf("a cleanup registered after close did not run at once: %v", ran)
	}
}

func TestServerAuthOptions_ValidateMaxPendingHandshakes(t *testing.T) {
	if err := (ServerAuthOptions{MaxPendingHandshakes: -1}).Validate(); err == nil {
		t.Error("a negative cap was accepted")
	}
	if got := (ServerAuthOptions{}).maxPendingHandshakes(); got != DefaultMaxPendingHandshakes {
		t.Errorf("zero cap means %d, want DefaultMaxPendingHandshakes", got)
	}
}
