// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package gwim

import (
	"net/http/httptest"
	"testing"
	"time"
)

// TestWithLDAPTimeoutNonPositiveIsDefault guards the concurrency cap: it
// relies on every LDAP operation being bounded, so a zero or negative timeout
// must not reach the connector as "no timeout".
func TestWithLDAPTimeoutNonPositiveIsDefault(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second} {
		var c ldapConfig
		WithLDAPTimeout(d)(&c)
		if c.timeout != DefaultLdapTimeout {
			t.Errorf("WithLDAPTimeout(%v) set %v, want %v", d, c.timeout, DefaultLdapTimeout)
		}
	}
	var c ldapConfig
	WithLDAPTimeout(2 * time.Second)(&c)
	if c.timeout != 2*time.Second {
		t.Errorf("WithLDAPTimeout(2s) set %v", c.timeout)
	}
}

func TestSetIdentity(t *testing.T) {
	r := SetIdentity(httptest.NewRequest("GET", "/", nil), `CORP\Alice`, "CORP.Example.com")
	if u, ok := User(r); !ok || u == "" {
		t.Errorf("User = %q, %v", u, ok)
	}
	if d, ok := UserDomain(r); !ok || d != "corp.example.com" {
		t.Errorf("UserDomain = %q, %v, want corp.example.com", d, ok)
	}
}
