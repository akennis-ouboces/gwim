// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// The exported client must stay usable with go-ldap's GSSAPIBind.
var _ ldap.GSSAPIClient = (*GSSAPIClient)(nil)

func TestNewGSSAPIClient_RefusesConnectionWithoutCertificate(t *testing.T) {
	if _, err := NewGSSAPIClient(tls.ConnectionState{}); err == nil {
		t.Fatal("a connection state with no server certificate was accepted")
	}
}

func TestNewGSSAPIClient_BindsToServerCertificate(t *testing.T) {
	leaf := testCert(t, x509.ECDSAWithSHA256).Leaf
	c, err := NewGSSAPIClient(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}})
	if err != nil {
		t.Fatal(err)
	}
	want, err := createChannelBindings(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.channelBindings, want) {
		t.Fatal("the client does not carry the channel bindings of the connection's server certificate")
	}
}

func TestGSSAPIClient_SafeBeforeAndAfterUse(t *testing.T) {
	leaf := testCert(t, x509.ECDSAWithSHA256).Leaf
	c, err := NewGSSAPIClient(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.NegotiateSaslAuth(nil, ""); err == nil {
		t.Fatal("NegotiateSaslAuth before InitSecContext did not fail")
	}
	// Nothing was acquired, and releasing twice must not fail.
	for i := 0; i < 2; i++ {
		if err := c.DeleteSecContext(); err != nil {
			t.Fatalf("DeleteSecContext call %d: %v", i+1, err)
		}
	}
}
