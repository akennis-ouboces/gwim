// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSpnHost(t *testing.T) {
	tests := []struct{ spn, want string }{
		{"HTTP/api.example.local", "api.example.local"},
		{"HTTP/api.example.local:8443", "api.example.local"},
		{"HTTP/Api.Example.Local/svc", "api.example.local"},
		{"HTTP/api.example.local.", "api.example.local"},
		{"nohost", ""},
		{"svc-account@EXAMPLE.LOCAL", ""},
		{"HTTP/", ""},
	}
	for _, tt := range tests {
		if got := spnHost(tt.spn); got != tt.want {
			t.Errorf("spnHost(%q) = %q, want %q", tt.spn, got, tt.want)
		}
	}
}

func TestMayAuthenticate(t *testing.T) {
	tests := []struct {
		name      string
		hosts     map[string]bool
		allowHTTP bool
		url       string
		want      bool
	}{
		{"https allowed host", map[string]bool{"api.example.local": true}, false, "https://api.example.local/x", true},
		{"host case and port ignored", map[string]bool{"api.example.local": true}, false, "https://API.Example.Local:8443/x", true},
		{"trailing dot ignored", map[string]bool{"api.example.local": true}, false, "https://api.example.local./x", true},
		{"other host", map[string]bool{"api.example.local": true}, false, "https://evil.example.net/x", false},
		{"suffix lookalike", map[string]bool{"api.example.local": true}, false, "https://api.example.local.evil.net/x", false},
		{"http refused by default", map[string]bool{"api.example.local": true}, false, "http://api.example.local/x", false},
		{"http when allowed", map[string]bool{"api.example.local": true}, true, "http://api.example.local/x", true},
		{"http allowed, other host", map[string]bool{"api.example.local": true}, true, "http://evil.example.net/x", false},
		{"other scheme", map[string]bool{"api.example.local": true}, true, "ftp://api.example.local/x", false},
		{"nil hosts is unrestricted", nil, false, "http://anything.example/x", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			ct := &ClientTransport{allowedHosts: tt.hosts, allowHTTP: tt.allowHTTP}
			if got := ct.mayAuthenticate(u); got != tt.want {
				t.Errorf("mayAuthenticate(%s) = %v, want %v", tt.url, got, tt.want)
			}
		})
	}
}

// recordingServer answers 200 and remembers the last Authorization header.
func recordingServer(t *testing.T, tls bool) (*httptest.Server, *atomic.Value) {
	t.Helper()
	var seen atomic.Value
	seen.Store("")
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get(authorization))
	})
	var srv *httptest.Server
	if tls {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	return srv, &seen
}

func hostOf(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}

// A redirect to a host the transport was not set up for must not carry
// credentials, and must not start a second handshake.
func TestClientTransport_RedirectToOtherHostGetsNoCredentials(t *testing.T) {
	other, otherSeen := recordingServer(t, false)
	// httptest listens on 127.0.0.1; reaching it as "localhost" makes it a
	// different host as far as the transport is concerned.
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)

	var targetSeen atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetSeen.Store(r.Header.Get(authorization))
		http.Redirect(w, r, otherURL+"/elsewhere", http.StatusFound)
	}))
	defer target.Close()

	provider := &mockSecurityProvider{context: &mockSecurityContext{}, token: []byte("token")}
	ct := newMockTransport(http.DefaultTransport, provider, false)
	ct.allowedHosts = map[string]bool{hostOf(t, target.URL): true}
	ct.allowHTTP = true

	resp, err := (&http.Client{Transport: ct}).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got, _ := targetSeen.Load().(string); got != schemeHeader(negotiate, "token") {
		t.Errorf("target received Authorization %q, want the Negotiate token", got)
	}
	if got := otherSeen.Load().(string); got != "" {
		t.Errorf("redirect target received Authorization %q, want none", got)
	}
	if n := provider.starts.Load(); n != 1 {
		t.Errorf("handshakes started = %d, want 1", n)
	}
}

func TestClientTransport_PlainHTTPGetsNoCredentialsByDefault(t *testing.T) {
	srv, seen := recordingServer(t, false)
	provider := &mockSecurityProvider{context: &mockSecurityContext{}, token: []byte("token")}
	ct := newMockTransport(http.DefaultTransport, provider, false)
	ct.allowedHosts = map[string]bool{hostOf(t, srv.URL): true}

	resp, err := (&http.Client{Transport: ct}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got := seen.Load().(string); got != "" {
		t.Errorf("server received Authorization %q over http, want none", got)
	}
	if n := provider.starts.Load(); n != 0 {
		t.Errorf("handshakes started = %d, want 0", n)
	}
}

func TestClientTransport_HTTPSAllowedHostIsAuthenticated(t *testing.T) {
	srv, seen := recordingServer(t, true)
	provider := &mockSecurityProvider{context: &mockSecurityContext{}, token: []byte("token")}
	ct := newMockTransport(srv.Client().Transport, provider, false)
	ct.allowedHosts = map[string]bool{hostOf(t, srv.URL): true}

	resp, err := (&http.Client{Transport: ct}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got := seen.Load().(string); got != schemeHeader(negotiate, "token") {
		t.Errorf("server received Authorization %q, want the Negotiate token", got)
	}
}

func TestNewNegotiateTransport_HostRestriction(t *testing.T) {
	t.Run("SPN without host is rejected", func(t *testing.T) {
		ct, err := NewNegotiateTransport("svc-account", ClientConfig{})
		if err == nil {
			ct.Close()
			t.Fatal("expected an error for an SPN with no host and no allowed hosts")
		}
		if !strings.Contains(err.Error(), "WithClientAllowedHosts") {
			t.Errorf("error %q does not point at WithClientAllowedHosts", err)
		}
	})

	// The remaining cases acquire real credentials for the current user.
	build := func(t *testing.T, spn string, cfg ClientConfig) *ClientTransport {
		t.Helper()
		ct, err := NewNegotiateTransport(spn, cfg)
		if err != nil {
			t.Skipf("cannot acquire SSPI credentials here: %v", err)
		}
		t.Cleanup(func() { ct.Close() })
		return ct
	}
	check := func(t *testing.T, ct *ClientTransport, rawURL string, want bool) {
		t.Helper()
		u, _ := url.Parse(rawURL)
		if got := ct.mayAuthenticate(u); got != want {
			t.Errorf("mayAuthenticate(%s) = %v, want %v", rawURL, got, want)
		}
	}

	t.Run("defaults to the SPN host over https", func(t *testing.T) {
		ct := build(t, "HTTP/Api.Example.Local:8443", ClientConfig{})
		check(t, ct, "https://api.example.local/x", true)
		check(t, ct, "http://api.example.local/x", false)
		check(t, ct, "https://other.example.local/x", false)
	})
	t.Run("explicit hosts replace the SPN host", func(t *testing.T) {
		ct := build(t, "HTTP/api.example.local", ClientConfig{AllowedHosts: []string{" Alias.Example.Local ", ""}})
		check(t, ct, "https://alias.example.local/x", true)
		check(t, ct, "https://api.example.local/x", false)
	})
	t.Run("explicit hosts rescue an SPN without host", func(t *testing.T) {
		ct := build(t, "svc-account", ClientConfig{AllowedHosts: []string{"api.example.local"}})
		check(t, ct, "https://api.example.local/x", true)
	})
	t.Run("http only when allowed", func(t *testing.T) {
		ct := build(t, "HTTP/api.example.local", ClientConfig{AllowInsecureHTTP: true})
		check(t, ct, "http://api.example.local/x", true)
		check(t, ct, "http://other.example.local/x", false)
	})
}
