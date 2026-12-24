// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package gwim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

// loopbackCert is a self-signed certificate for 127.0.0.1, and a pool that
// trusts it.
func loopbackCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// One server carrying the middleware of two providers - one with channel
// binding, one without. Configured for the provider with binding, as
// ConfigureServer's documentation says, both work. Configured for the other,
// the bound provider has no certificates to check against and refuses every
// request as a configuration mistake, while the unbound one still works.
func TestConfigureServer_TwoProvidersOnOneServer(t *testing.T) {
	plain, err := NewSSPIProvider(WithChannelBinding(ChannelBindingOff))
	if err != nil {
		t.Fatalf("NewSSPIProvider: %v", err)
	}
	defer plain.Close()
	bound, err := NewSSPIProvider(WithChannelBinding(ChannelBindingRequired))
	if err != nil {
		t.Fatalf("NewSSPIProvider: %v", err)
	}
	defer bound.Close()
	cert, pool := loopbackCert(t)

	for name, tt := range map[string]struct {
		configureFor    *SSPIProvider
		wantBoundAnswer int
	}{
		"ConfiguredForBoundProvider": {bound, http.StatusUnauthorized},
		"ConfiguredForPlainProvider": {plain, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("an anonymous request got through") })
			mux := http.NewServeMux()
			mux.Handle("/plain", plain.Middleware(ok))
			mux.Handle("/bound", bound.Middleware(ok))
			srv := &http.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
			if err := ConfigureServer(srv, tt.configureFor); err != nil {
				t.Fatalf("ConfigureServer: %v", err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go srv.ServeTLS(ln, "", "")
			defer srv.Close()
			c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}

			for path, want := range map[string]int{"/plain": http.StatusUnauthorized, "/bound": tt.wantBoundAnswer} {
				resp, err := c.Get("https://" + ln.Addr().String() + path)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != want {
					t.Errorf("%s: status %d, want %d", path, resp.StatusCode, want)
				}
				// An anonymous request to a working provider is challenged.
				if want == http.StatusUnauthorized && resp.Header.Get("WWW-Authenticate") != "Negotiate" {
					t.Errorf("%s: WWW-Authenticate %q, want a Negotiate challenge", path, resp.Header.Get("WWW-Authenticate"))
				}
			}
		})
	}
}
