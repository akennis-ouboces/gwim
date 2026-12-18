// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// directoryWithDomain answers the two discovery searches for the domain of
// testServerInfo's users DN (dc=example,dc=com, NetBIOS name EXAMPLE) and hands
// every other search to next. discoveries counts the RootDSE reads.
func directoryWithDomain(next func(*ldap.SearchRequest) (*ldap.SearchResult, error), discoveries *atomic.Int32) func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
	return func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		switch {
		case req.BaseDN == "" && req.Scope == ldap.ScopeBaseObject:
			discoveries.Add(1)
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{
				"configurationNamingContext": {"CN=Configuration,DC=example,DC=com"},
			})}}, nil
		case req.BaseDN == "CN=Partitions,CN=Configuration,DC=example,DC=com":
			if !strings.Contains(req.Filter, "(nCName=dc=example,dc=com)") {
				return &ldap.SearchResult{}, nil
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=EXAMPLE,CN=Partitions,CN=Configuration,DC=example,DC=com", map[string][]string{
				"nETBIOSName": {"EXAMPLE"},
				"dnsRoot":     {"example.com"},
			})}}, nil
		}
		return next(req)
	}
}

func TestGroupLookupGroups_Domains(t *testing.T) {
	group := "CN=G1,OU=Groups,DC=example,DC=com"

	t.Run("Discovered", func(t *testing.T) {
		var discoveries atomic.Int32
		withConnector(t, func(LdapServerInfo) (ldapClient, error) {
			return &mockLdapClient{SearchFunc: directoryWithDomain(foundUserSearch(group), &discoveries)}, nil
		})
		g := NewGroupLookup(testServerInfo(), AuthErrorHandlers{})
		defer g.Close()

		for _, name := range []string{`EXAMPLE\testuser`, "testuser@EXAMPLE.COM", "testuser"} {
			groups, err := g.Groups(context.Background(), name)
			if err != nil || len(groups) != 1 {
				t.Errorf("Groups(%q) = %v, %v; want one group", name, groups, err)
			}
		}
		for _, name := range []string{`PARTNER\testuser`, "testuser@partner.example", `WEBSRV01\testuser`} {
			if _, err := g.Groups(context.Background(), name); !errors.Is(err, ErrUserNotFound) {
				t.Errorf("Groups(%q) error = %v, want ErrUserNotFound", name, err)
			}
		}
		if n := discoveries.Load(); n != 1 {
			t.Errorf("domain discovered %d times, want once", n)
		}
	})

	t.Run("Configured", func(t *testing.T) {
		var dials atomic.Int32
		withConnector(t, func(LdapServerInfo) (ldapClient, error) {
			dials.Add(1)
			return &mockLdapClient{SearchFunc: foundUserSearch(group)}, nil
		})
		info := testServerInfo()
		info.Domains = []string{" Corp ", "corp.example.com", ""}
		g := NewGroupLookup(info, AuthErrorHandlers{})
		defer g.Close()

		if groups, err := g.Groups(context.Background(), `CORP\testuser`); err != nil || len(groups) != 1 {
			t.Errorf("own domain: %v, %v; want one group", groups, err)
		}
		dials.Store(0)
		if _, err := g.Groups(context.Background(), `PARTNER\testuser`); !errors.Is(err, ErrUserNotFound) {
			t.Errorf("other domain: error = %v, want ErrUserNotFound", err)
		}
		if n := dials.Load(); n != 0 {
			t.Errorf("a foreign user cost %d connections, want none", n)
		}
	})

	t.Run("DiscoveryFails", func(t *testing.T) {
		withConnector(t, func(LdapServerInfo) (ldapClient, error) {
			// A directory with no crossRef for the domain.
			return &mockLdapClient{SearchFunc: func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
				if req.BaseDN == "" {
					return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{
						"configurationNamingContext": {"CN=Configuration,DC=example,DC=com"},
					})}}, nil
				}
				if strings.HasPrefix(req.BaseDN, "CN=Partitions,") {
					return &ldap.SearchResult{}, nil
				}
				return foundUserSearch(group)(req)
			}}, nil
		})
		g := NewGroupLookup(testServerInfo(), AuthErrorHandlers{})
		defer g.Close()

		_, err := g.Groups(context.Background(), `EXAMPLE\testuser`)
		if !errors.Is(err, ErrLDAPLookup) || errors.Is(err, ErrUserNotFound) {
			t.Errorf("error = %v, want a lookup failure, not a verdict on the user", err)
		}
		// A bare name needs no domain, so it still resolves.
		if groups, err := g.Groups(context.Background(), "testuser"); err != nil || len(groups) != 1 {
			t.Errorf("bare name: %v, %v; want one group", groups, err)
		}
	})
}

func TestGroupLookupMiddleware_Domains(t *testing.T) {
	serve := func(t *testing.T, info LdapServerInfo, domain string) (rr *httptest.ResponseRecorder, reached bool, groups []string) {
		t.Helper()
		var discoveries atomic.Int32
		withConnector(t, func(LdapServerInfo) (ldapClient, error) {
			return &mockLdapClient{SearchFunc: directoryWithDomain(foundUserSearch("CN=G1,OU=Groups,DC=example,DC=com"), &discoveries)}, nil
		})
		g := NewGroupLookup(info, AuthErrorHandlers{})
		defer g.Close()

		req := httptest.NewRequest("GET", "/", nil)
		ctx := context.WithValue(req.Context(), ContextKeyUsername, "testuser")
		if domain != "" {
			ctx = context.WithValue(ctx, ContextKeyUserDomain, domain)
		}
		rr = httptest.NewRecorder()
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			groups, _ = r.Context().Value(ContextKeyUserGroups).([]string)
		})).ServeHTTP(rr, req.WithContext(ctx))
		return rr, reached, groups
	}
	rejecting := testServerInfo()
	rejecting.RejectUnknownUsers = true

	for _, domain := range []string{"example", "example.com"} {
		t.Run("Own_"+domain, func(t *testing.T) {
			rr, reached, groups := serve(t, rejecting, domain)
			if !reached || rr.Code != http.StatusOK || len(groups) != 1 {
				t.Errorf("reached = %v, status = %d, groups = %v; want the user's group", reached, rr.Code, groups)
			}
		})
	}
	// Without a domain the foreign-domain check cannot be made, so the
	// request is refused before any lookup by bare account name.
	t.Run("NoDomain_Refused", func(t *testing.T) {
		rr, reached, _ := serve(t, testServerInfo(), "")
		if reached || rr.Code != http.StatusUnauthorized {
			t.Errorf("reached = %v, status = %d; want 401", reached, rr.Code)
		}
	})
	t.Run("Foreign_PassesWithNoGroups", func(t *testing.T) {
		rr, reached, groups := serve(t, testServerInfo(), "partner")
		if !reached || rr.Code != http.StatusOK || groups == nil || len(groups) != 0 {
			t.Errorf("reached = %v, status = %d, groups = %#v; want passed on with no groups", reached, rr.Code, groups)
		}
	})
	t.Run("Foreign_RejectedWhenAsked", func(t *testing.T) {
		rr, reached, _ := serve(t, rejecting, "partner")
		if reached || rr.Code != http.StatusForbidden {
			t.Errorf("reached = %v, status = %d; want 403", reached, rr.Code)
		}
	})
}

func TestDomainHelpers(t *testing.T) {
	if got := domainRootDN("CN=x, OU=Users , DC=Corp,DC=Example, dc=com"); got != "dc=corp,dc=example,dc=com" {
		t.Errorf("domainRootDN = %q", got)
	}
	if got := domainRootDN("OU=Users,O=Org"); got != "" {
		t.Errorf("domainRootDN without DC parts = %q, want empty", got)
	}
	if got := dnsNameOfRootDN("dc=corp,dc=example,dc=com"); got != "corp.example.com" {
		t.Errorf("dnsNameOfRootDN = %q", got)
	}
	if got := domainSet([]string{" ", ""}); got != nil {
		t.Errorf("domainSet of blanks = %v, want nil", got)
	}
}
