// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
)

type captureRoundTripper func(*http.Request) (*http.Response, error)

func (f captureRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// captureProbeProvider records the certificate the capture holds at the moment
// the fallback handshake starts.
type captureProbeProvider struct {
	mockSecurityProvider
	capture *certCapture
	seen    *x509.Certificate
}

func (p *captureProbeProvider) NewContext() (clientSecurityContext, []byte, error) {
	p.seen = p.capture.load()
	return p.mockSecurityProvider.NewContext()
}

// newCaptureTransport builds a transport the way NewNegotiateTransport does
// with NTLM fallback on. Every https response presents certs[host]; every
// response is a bare 401.
func newCaptureTransport(certs map[string]*x509.Certificate) (*ClientTransport, *captureProbeProvider) {
	plain := captureRoundTripper(func(r *http.Request) (*http.Response, error) {
		resp := &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}, Body: http.NoBody, Request: r}
		if c := certs[r.URL.Hostname()]; c != nil && r.URL.Scheme == "https" {
			resp.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
		}
		return resp, nil
	})
	capture := &certCapture{}
	fallback := &captureProbeProvider{capture: capture}
	fallback.context = &mockSecurityContext{}
	fallback.token = []byte("ntlm")
	return &ClientTransport{
		base:             &certCapturingTransport{base: plain, capture: capture},
		plainBase:        plain,
		capture:          capture,
		provider:         &mockSecurityProvider{context: &mockSecurityContext{}, token: []byte("krb")},
		fallbackProvider: fallback,
		target:           "HTTP/api.example.local",
		serialize:        true,
		allowedHosts:     map[string]bool{"api.example.local": true},
		allowHTTP:        true,
	}, fallback
}

func captureGet(t *testing.T, ct *ClientTransport, url string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ct.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

// A request that is not authenticated must not leave its server's certificate
// where an NTLM fallback to another host would bind to it.
func TestClientTransport_UnauthenticatedRequestDoesNotCapture(t *testing.T) {
	other := &x509.Certificate{Raw: []byte("other")}
	ct, _ := newCaptureTransport(map[string]*x509.Certificate{"other.example.net": other})

	captureGet(t, ct, "https://other.example.net/")
	if got := ct.capture.load(); got != nil {
		t.Errorf("certificate of an unauthenticated request was captured: %q", got.Raw)
	}
}

// The fallback binds to the certificate of the request in hand, never to one
// left over from an earlier request.
func TestClientTransport_CaptureIsPerRequest(t *testing.T) {
	api := &x509.Certificate{Raw: []byte("api")}
	ct, fallback := newCaptureTransport(map[string]*x509.Certificate{"api.example.local": api})

	captureGet(t, ct, "https://api.example.local/")
	if fallback.seen != api {
		t.Fatalf("https fallback saw %v, want the server's certificate", fallback.seen)
	}

	captureGet(t, ct, "http://api.example.local/")
	if fallback.seen != nil {
		t.Errorf("plain http fallback saw a stale certificate %q, want none", fallback.seen.Raw)
	}
}
