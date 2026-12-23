// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package gwim

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"testing"
)

// A provider binds to the TLS channel unless told not to.
func TestNewSSPIProvider_ChannelBindingDefault(t *testing.T) {
	for name, tt := range map[string]struct {
		opts []SSPIOption
		want ChannelBindingMode
	}{
		"Default":  {nil, ChannelBindingWhenSupported},
		"OptedOut": {[]SSPIOption{WithChannelBinding(ChannelBindingOff)}, ChannelBindingOff},
		"Required": {[]SSPIOption{WithChannelBinding(ChannelBindingRequired)}, ChannelBindingRequired},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := NewSSPIProvider(tt.opts...)
			if err != nil {
				t.Fatalf("NewSSPIProvider: %v", err)
			}
			defer p.Close()
			if p.channelBinding != tt.want {
				t.Errorf("channel binding mode %d, want %d", p.channelBinding, tt.want)
			}
		})
	}
	// With binding on by default, a server with no TLSConfig cannot be
	// prepared for it; with binding off it can.
	p, err := NewSSPIProvider()
	if err != nil {
		t.Fatalf("NewSSPIProvider: %v", err)
	}
	defer p.Close()
	if err := ConfigureServer(&http.Server{}, p); err == nil {
		t.Error("the default provider was configured on a server with no TLSConfig")
	}
	off, err := NewSSPIProvider(WithChannelBinding(ChannelBindingOff))
	if err != nil {
		t.Fatalf("NewSSPIProvider: %v", err)
	}
	defer off.Close()
	if err := ConfigureServer(&http.Server{}, off); err != nil {
		t.Errorf("ConfigureServer with binding off: %v", err)
	}
}

// A request over plain HTTP is refused - before any challenge, so no client
// is asked for a token in the clear - for both packages and every binding
// mode, on a server ConfigureServer prepared.
func TestMiddlewareRefusesPlainHTTP(t *testing.T) {
	for _, ntlm := range []bool{false, true} {
		for _, mode := range []ChannelBindingMode{ChannelBindingOff, ChannelBindingWhenSupported, ChannelBindingRequired} {
			var got error
			opts := []SSPIOption{WithChannelBinding(mode), WithSSPIErrorHandlers(AuthErrorHandlers{
				OnTLSRequired: func(w http.ResponseWriter, r *http.Request, err error) {
					got = err
					http.Error(w, "https only", http.StatusForbidden)
				},
			})}
			if ntlm {
				opts = append(opts, WithNTLM())
			}
			p, err := NewSSPIProvider(opts...)
			if err != nil {
				t.Fatalf("NewSSPIProvider: %v", err)
			}
			reached := false
			srv := &http.Server{Handler: p.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))}
			if mode != ChannelBindingOff {
				cert, _ := loopbackCert(t)
				srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
			}
			if err := ConfigureServer(srv, p); err != nil {
				t.Fatalf("ConfigureServer: %v", err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			// Served without TLS, as a mistaken ListenAndServe would.
			go srv.Serve(ln)
			req, _ := http.NewRequest("GET", "http://"+ln.Addr().String(), nil)
			// Even a client that volunteers a token is not answered with a
			// challenge.
			req.Header.Set("Authorization", "Negotiate YQ==")
			resp, err := http.DefaultClient.Do(req)
			srv.Close()
			p.Close()
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if reached || resp.StatusCode != http.StatusForbidden || !errors.Is(got, ErrTLSRequired) {
				t.Errorf("ntlm=%v mode=%d: reached=%v status=%d err=%v; want refused with ErrTLSRequired", ntlm, mode, reached, resp.StatusCode, got)
			}
			if h := resp.Header.Values("WWW-Authenticate"); len(h) != 0 {
				t.Errorf("ntlm=%v mode=%d: plain-HTTP refusal carried a challenge %q", ntlm, mode, h)
			}
		}
	}
}

// The default refusal answers 403 with no challenge, and OnGeneralError
// stands in for an unset OnTLSRequired.
func TestOnTLSRequired_Defaults(t *testing.T) {
	for name, tt := range map[string]struct {
		h    AuthErrorHandlers
		want int
	}{
		"Default":        {AuthErrorHandlers{}, http.StatusForbidden},
		"OnGeneralError": {AuthErrorHandlers{OnGeneralError: func(w http.ResponseWriter, r *http.Request, err error) { w.WriteHeader(http.StatusTeapot) }}, http.StatusTeapot},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := NewSSPIProvider(WithChannelBinding(ChannelBindingOff), WithSSPIErrorHandlers(tt.h))
			if err != nil {
				t.Fatalf("NewSSPIProvider: %v", err)
			}
			defer p.Close()
			srv := &http.Server{Handler: p.Middleware(http.NotFoundHandler())}
			if err := ConfigureServer(srv, p); err != nil {
				t.Fatalf("ConfigureServer: %v", err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go srv.Serve(ln)
			defer srv.Close()
			resp, err := http.Get("http://" + ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tt.want || resp.Header.Get("WWW-Authenticate") != "" {
				t.Errorf("status %d, WWW-Authenticate %q; want %d and no challenge", resp.StatusCode, resp.Header.Get("WWW-Authenticate"), tt.want)
			}
		})
	}
}
