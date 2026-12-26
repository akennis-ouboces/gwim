// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows && integration

// Package directory holds live tests of gwim's LDAP provider against the
// accounts described in integration_tests/azure/directory.json. Run them as one
// of those accounts, on a domain member other than the server; see
// integration_tests/azure/README.md.
package directory

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/user"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/akennis/gwim"
	"github.com/go-ldap/ldap/v3"
)

var (
	fixturePath = flag.String("fixture", "", "path to directory.json")
	dcHost      = flag.String("dc", "", "DNS name of the domain controller")
	serverURL   = flag.String("server-url", "", "https URL of min-win-server with -channel-binding required and LDAP on")
)

type account struct {
	Sam         string
	DisplayName string
	Mail        string
	Expect      struct {
		Found     bool
		Status    int
		MinGroups int
		Groups    []string
		NotGroups []string
	}
}

type fixture struct {
	Domain  string
	NetBIOS string
	UsersOU string
	Users   []account
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	if *fixturePath == "" || *dcHost == "" || *serverURL == "" {
		t.Fatal("-fixture, -dc and -server-url are required")
	}
	raw, err := os.ReadFile(*fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func newProvider(t *testing.T, f fixture, opts ...gwim.LDAPOption) *gwim.LDAPProvider {
	t.Helper()
	usersDN := "OU=" + f.UsersOU + ",DC=" + strings.ReplaceAll(f.Domain, ".", ",DC=")
	p, err := gwim.NewLDAPProvider(append([]gwim.LDAPOption{
		gwim.WithLDAPAddress(*dcHost + ":636"),
		gwim.WithLDAPUsersDN(usersDN),
		gwim.WithLDAPServiceAccountSPN("ldap/" + *dcHost),
	}, opts...)...)
	if err != nil {
		t.Fatalf("NewLDAPProvider: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

// checkGroups compares group DNs with the names an account should, and should
// not, belong to.
func checkGroups(t *testing.T, dns []string, a account) {
	t.Helper()
	have := map[string]bool{}
	for _, s := range dns {
		dn, err := ldap.ParseDN(s)
		if err != nil {
			t.Errorf("group %q is not a DN: %v", s, err)
			continue
		}
		have[dn.RDNs[0].Attributes[0].Value] = true
	}
	for _, g := range a.Expect.Groups {
		if !have[g] {
			t.Errorf("missing group %q in %q", g, dns)
		}
	}
	for _, g := range a.Expect.NotGroups {
		if have[g] {
			t.Errorf("unexpected group %q", g)
		}
	}
	if len(dns) < a.Expect.MinGroups {
		t.Errorf("%d groups, want at least %d", len(dns), a.Expect.MinGroups)
	}
}

// lookupTimeout bounds one direct lookup. It only stops a hang: a lookup in the
// lab takes about 10ms, and each LDAP operation in it already times out after
// gwim.DefaultLdapTimeout.
const lookupTimeout = 30 * time.Second

// lookupContext gives each lookup a deadline of its own, so a hang is reported
// against the lookup that hung rather than the ones after it.
func lookupContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	t.Cleanup(cancel)
	return ctx
}

// TestGroups looks every account up directly, including those that cannot log
// in.
func TestGroups(t *testing.T) {
	f := loadFixture(t)
	p := newProvider(t, f)

	for _, a := range f.Users {
		t.Run(a.Sam, func(t *testing.T) {
			groups, err := p.Groups(lookupContext(t), a.Sam)
			if !a.Expect.Found {
				if !errors.Is(err, gwim.ErrUserNotFound) {
					t.Fatalf("groups %q, error %v; want ErrUserNotFound", groups, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			checkGroups(t, groups, a)
		})
	}

	t.Run("no such account", func(t *testing.T) {
		if _, err := p.Groups(lookupContext(t), "nobody-here"); !errors.Is(err, gwim.ErrUserNotFound) {
			t.Errorf("error %v, want ErrUserNotFound", err)
		}
	})
	t.Run("same name, another domain", func(t *testing.T) {
		if _, err := p.Groups(lookupContext(t), `PARTNER\`+f.Users[0].Sam); !errors.Is(err, gwim.ErrUserNotFound) {
			t.Errorf("error %v, want ErrUserNotFound", err)
		}
	})
}

// TestUserAttributes reads mail and displayName through the middleware.
func TestUserAttributes(t *testing.T) {
	f := loadFixture(t)
	p := newProvider(t, f, gwim.WithLDAPUserAttributes("mail", "displayName"))
	for _, a := range f.Users {
		if !a.Expect.Found {
			continue
		}
		t.Run(a.Sam, func(t *testing.T) {
			var mail, name string
			h := p.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				mail, _ = gwim.UserMail(r)
				name, _ = gwim.UserAttribute(r, "displayName")
			}))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, gwim.SetIdentity(httptest.NewRequest("GET", "/", nil), a.Sam, f.NetBIOS))
			if w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
			if mail != a.Mail || name != a.DisplayName {
				t.Errorf("mail %q, displayName %q; want %q, %q", mail, name, a.Mail, a.DisplayName)
			}
		})
	}
}

var listItem = regexp.MustCompile(`(?s)<li>(.*?)</li>`)

// TestLogin logs in to the server as the account running the test, with gwim's
// own client: Kerberos, mutual authentication, channel binding, then groups.
func TestLogin(t *testing.T) {
	f := loadFixture(t)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	sam := me.Username[strings.LastIndex(me.Username, `\`)+1:]
	var a account
	for _, u := range f.Users {
		if strings.EqualFold(u.Sam, sam) {
			a = u
		}
	}
	if a.Expect.Status == 0 {
		t.Fatalf("%s is not an account in the fixture that can log in", me.Username)
	}

	u, err := url.Parse(*serverURL)
	if err != nil {
		t.Fatal(err)
	}
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.ForceAttemptHTTP2 = false
	base.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	// The clone still offers h2 to the server, which would then speak a
	// protocol this transport no longer handles.
	base.TLSClientConfig = &tls.Config{NextProtos: []string{"http/1.1"}}
	rt, closer, err := gwim.NewNegotiateTransport("HTTP/"+u.Hostname(),
		gwim.WithClientBaseTransport(base),
		gwim.WithClientAllowedHosts(u.Hostname()),
		gwim.WithClientRequireMutualAuth())
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()

	resp, err := (&http.Client{Transport: rt, Timeout: 30 * time.Second}).Get(*serverURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != a.Expect.Status {
		t.Fatalf("status %d, want %d: %s", resp.StatusCode, a.Expect.Status, body)
	}
	if resp.StatusCode != http.StatusOK {
		return
	}
	if !strings.Contains(html.UnescapeString(string(body)), "Hello, "+a.Sam+"!") {
		t.Errorf("the server did not greet %s: %s", a.Sam, body)
	}
	var groups []string
	for _, m := range listItem.FindAllStringSubmatch(string(body), -1) {
		groups = append(groups, html.UnescapeString(m[1]))
	}
	checkGroups(t, groups, a)
}
