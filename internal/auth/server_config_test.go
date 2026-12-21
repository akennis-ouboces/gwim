// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/patrickmn/go-cache"
)

// onConn returns r as it would arrive on connection id of a server that
// ConfigureServer prepared with channel binding off.
func onConn(r *http.Request, id uint64) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ContextKeyConnID, id))
}

// onUnboundConn returns r as it would arrive on a server ConfigureServer
// prepared with channel binding on, over a connection that recorded no
// certificate - plain HTTP, say.
func onUnboundConn(r *http.Request) *http.Request {
	return onConn(r.WithContext(context.WithValue(r.Context(), ContextKeyServerCert, &ServerCertHolder{})), 1)
}

func TestConfigureServer_RefusesBadArguments(t *testing.T) {
	if err := ConfigureServer(nil, ChannelBindingOff); err == nil {
		t.Error("ConfigureServer(nil) succeeded")
	}
	if err := ConfigureServer(&http.Server{}, ChannelBindingMode(42)); err == nil {
		t.Error("an unknown channel binding mode was accepted")
	}
	// Channel binding needs a TLS config to capture certificates from.
	if err := ConfigureServer(&http.Server{}, ChannelBindingRequired); err == nil {
		t.Error("channel binding was configured on a server with no TLSConfig")
	}
}

// Every connection gets its own non-zero ID, and a ConnContext already on the
// server keeps running.
func TestConfigureServer_AssignsConnectionIDs(t *testing.T) {
	type key struct{}
	srv := &http.Server{ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, key{}, "kept")
	}}
	if err := ConfigureServer(srv, ChannelBindingOff); err != nil {
		t.Fatal(err)
	}
	if srv.TLSConfig != nil {
		t.Error("ConfigureServer touched TLS with channel binding off")
	}
	seen := map[uint64]bool{}
	for i := 0; i < 3; i++ {
		ctx := srv.ConnContext(context.Background(), nil)
		id, _ := ctx.Value(ContextKeyConnID).(uint64)
		if id == 0 || seen[id] {
			t.Fatalf("connection %d got ID %d (seen: %v)", i, id, seen)
		}
		seen[id] = true
		if ctx.Value(key{}) != "kept" {
			t.Error("the existing ConnContext was dropped")
		}
	}
}

func TestConfigureServer_ChannelBindingCapturesCertificates(t *testing.T) {
	cert := testCert(t, x509.ECDSAWithSHA256)
	srv := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	if err := ConfigureServer(srv, ChannelBindingWhenSupported); err != nil {
		t.Fatal(err)
	}
	cfg := srv.TLSConfig
	if cfg.GetCertificate == nil || len(cfg.Certificates) != 0 || !cfg.SessionTicketsDisabled {
		t.Errorf("TLS config not prepared for capture: GetCertificate set %v, %d static certificates, tickets disabled %v",
			cfg.GetCertificate != nil, len(cfg.Certificates), cfg.SessionTicketsDisabled)
	}
	ctx := srv.ConnContext(context.Background(), nil)
	if id, _ := ctx.Value(ContextKeyConnID).(uint64); id == 0 {
		t.Error("no connection ID")
	}
	if h, _ := ctx.Value(ContextKeyServerCert).(*ServerCertHolder); h == nil {
		t.Error("no certificate holder")
	}
}

func TestServerConnection(t *testing.T) {
	bare := httptest.NewRequest("GET", "/", nil)
	for _, tt := range []struct {
		name string
		r    *http.Request
		mode ChannelBindingMode
		ok   bool
	}{
		{"NotConfigured", bare, ChannelBindingOff, false},
		{"ZeroID", onConn(bare, 0), ChannelBindingOff, false},
		{"Configured", onConn(bare, 9), ChannelBindingOff, true},
		{"BindingWithoutCapture", onConn(bare, 9), ChannelBindingRequired, false},
		{"BindingWithCapture", onUnboundConn(bare), ChannelBindingRequired, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			id, err := serverConnection(tt.r, tt.mode)
			if tt.ok {
				if err != nil || id == 0 {
					t.Errorf("id %d, err %v; want an ID", id, err)
				}
				return
			}
			if !errors.Is(err, ErrServerNotConfigured) || id != 0 {
				t.Errorf("id %d, err %v; want ErrServerNotConfigured", id, err)
			}
		})
	}
}

// On a server ConfigureServer did not prepare, both middlewares refuse every
// request through OnServerNotConfigured before touching SSPI - including a
// request with a restored identity and one with no credentials at all.
func TestMiddlewares_RefuseUnconfiguredServer(t *testing.T) {
	token := base64.StdEncoding.EncodeToString([]byte("token"))
	type mw struct {
		name   string
		build  func(AuthErrorHandlers) func(http.Handler) http.Handler
		header string
		calls  func() int
	}
	kp := &mockKerberosProvider{context: &mockKerberosServerContext{username: "alice@CORP"}, authDone: true}
	np := &mockNtlmProvider{}
	mws := []mw{
		{"Kerberos", func(h AuthErrorHandlers) func(http.Handler) http.Handler {
			return testKerberosAuthn(kp, h, ServerAuthOptions{})
		}, "Negotiate " + token, func() int { return kp.calls }},
		{"NTLM", func(h AuthErrorHandlers) func(http.Handler) http.Handler {
			return ntlmAuthn(nil, np, cache.New(time.Minute, time.Minute), h, ServerAuthOptions{})
		}, "NTLM " + token, func() int { return np.index }},
	}
	requests := map[string]func(header string) *http.Request{
		"WithToken": func(header string) *http.Request {
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set(authorization, header)
			return r
		},
		"Anonymous": func(string) *http.Request { return httptest.NewRequest("GET", "/", nil) },
		"RestoredIdentity": func(string) *http.Request {
			r := httptest.NewRequest("GET", "/", nil)
			return r.WithContext(withIdentity(r.Context(), "alice", "corp"))
		},
	}
	for _, m := range mws {
		for name, newReq := range requests {
			t.Run(m.name+"/"+name, func(t *testing.T) {
				var got error
				h := AuthErrorHandlers{OnServerNotConfigured: func(w http.ResponseWriter, r *http.Request, err error) {
					got = err
					w.WriteHeader(http.StatusServiceUnavailable)
				}}
				rr := httptest.NewRecorder()
				m.build(h)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("next handler reached")
				})).ServeHTTP(rr, newReq(m.header))
				if rr.Code != http.StatusServiceUnavailable || !errors.Is(got, ErrServerNotConfigured) {
					t.Errorf("status %d, err %v; want OnServerNotConfigured with ErrServerNotConfigured", rr.Code, got)
				}
				if n := m.calls(); n != 0 {
					t.Errorf("SSPI reached %d times", n)
				}
			})
		}
	}
}

// Without a specific handler the refusal falls back to OnGeneralError, and
// with no handlers at all to the default 500.
func TestOnServerNotConfigured_Fallbacks(t *testing.T) {
	general := AuthErrorHandlers{OnGeneralError: func(w http.ResponseWriter, r *http.Request, err error) {
		w.WriteHeader(http.StatusTeapot)
	}}
	general.ApplyGeneralError()
	for name, tt := range map[string]struct {
		h    AuthErrorHandlers
		want int
	}{
		"General": {general, http.StatusTeapot},
		"Default": {AuthErrorHandlers{}, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			kp := &mockKerberosProvider{}
			rr := httptest.NewRecorder()
			testKerberosAuthn(kp, tt.h, ServerAuthOptions{})(http.NotFoundHandler()).ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
			if rr.Code != tt.want {
				t.Errorf("status %d, want %d", rr.Code, tt.want)
			}
		})
	}
}
