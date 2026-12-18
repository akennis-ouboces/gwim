// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// noSuchUserSearch answers every search with no entries: the directory is
// healthy but does not know (or has disabled) the account.
func noSuchUserSearch(*ldap.SearchRequest) (*ldap.SearchResult, error) {
	return &ldap.SearchResult{}, nil
}

func TestGroupLookupMiddleware_RejectUnknownUsers(t *testing.T) {
	serve := func(t *testing.T, info LdapServerInfo, h AuthErrorHandlers, search func(*ldap.SearchRequest) (*ldap.SearchResult, error)) (rr *httptest.ResponseRecorder, reached bool, groups []string, handlerErr error) {
		t.Helper()
		withConnector(t, func(LdapServerInfo) (ldapClient, error) {
			return &mockLdapClient{SearchFunc: search}, nil
		})
		if h.OnUserNotFound != nil {
			inner := h.OnUserNotFound
			h.OnUserNotFound = func(w http.ResponseWriter, r *http.Request, err error) {
				handlerErr = err
				inner(w, r, err)
			}
		}
		// Name the directory's domain so the request's domain is checked
		// without a discovery search the mock does not answer.
		info.Domains = []string{"example"}
		g := NewGroupLookup(info, h)
		defer g.Close()

		req := httptest.NewRequest("GET", "/", nil)
		req = req.WithContext(withIdentity(req.Context(), "testuser", "example"))
		rr = httptest.NewRecorder()
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			groups, _ = r.Context().Value(ContextKeyUserGroups).([]string)
		})).ServeHTTP(rr, req)
		return rr, reached, groups, handlerErr
	}
	rejecting := testServerInfo()
	rejecting.RejectUnknownUsers = true

	t.Run("Default_UnknownUserPassesWithEmptyGroups", func(t *testing.T) {
		rr, reached, groups, _ := serve(t, testServerInfo(), AuthErrorHandlers{}, noSuchUserSearch)
		if !reached || rr.Code != http.StatusOK {
			t.Fatalf("reached = %v, status = %d; want the request passed on", reached, rr.Code)
		}
		if groups == nil || len(groups) != 0 {
			t.Errorf("groups = %#v, want an empty non-nil slice", groups)
		}
	})

	t.Run("Reject_UnknownUserGets403", func(t *testing.T) {
		rr, reached, _, _ := serve(t, rejecting, AuthErrorHandlers{}, noSuchUserSearch)
		if reached || rr.Code != http.StatusForbidden {
			t.Errorf("reached = %v, status = %d; want 403 and next not reached", reached, rr.Code)
		}
	})

	t.Run("Reject_KnownUserStillPasses", func(t *testing.T) {
		rr, reached, groups, _ := serve(t, rejecting, AuthErrorHandlers{}, foundUserSearch("CN=G1,OU=Groups,DC=example,DC=com"))
		if !reached || rr.Code != http.StatusOK || len(groups) != 1 {
			t.Errorf("reached = %v, status = %d, groups = %v; want the request passed on with one group", reached, rr.Code, groups)
		}
	})

	t.Run("Reject_KnownUserWithoutGroupsStillPasses", func(t *testing.T) {
		rr, reached, _, _ := serve(t, rejecting, AuthErrorHandlers{}, foundUserSearch())
		if !reached || rr.Code != http.StatusOK {
			t.Errorf("reached = %v, status = %d; a known user with no groups is not an unknown user", reached, rr.Code)
		}
	})

	t.Run("Reject_CustomHandlerReceivesErrUserNotFound", func(t *testing.T) {
		h := AuthErrorHandlers{OnUserNotFound: func(w http.ResponseWriter, r *http.Request, err error) {
			w.WriteHeader(http.StatusTeapot)
		}}
		rr, reached, _, err := serve(t, rejecting, h, noSuchUserSearch)
		if reached || rr.Code != http.StatusTeapot {
			t.Errorf("reached = %v, status = %d; want the custom handler's 418", reached, rr.Code)
		}
		if !errors.Is(err, ErrUserNotFound) {
			t.Errorf("handler error = %v, want one wrapping ErrUserNotFound", err)
		}
	})

	t.Run("Reject_GeneralHandlerIsTheFallback", func(t *testing.T) {
		h := AuthErrorHandlers{OnGeneralError: func(w http.ResponseWriter, r *http.Request, err error) {
			w.WriteHeader(http.StatusGone)
		}}
		rr, reached, _, _ := serve(t, rejecting, h, noSuchUserSearch)
		if reached || rr.Code != http.StatusGone {
			t.Errorf("reached = %v, status = %d; want the general handler's 410", reached, rr.Code)
		}
	})

	t.Run("Reject_DirectoryFailureIsNotAnUnknownUser", func(t *testing.T) {
		rr, reached, _, _ := serve(t, rejecting, AuthErrorHandlers{}, func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return nil, errors.New("search blew up")
		})
		if reached || rr.Code != http.StatusInternalServerError {
			t.Errorf("reached = %v, status = %d; an outage must stay a 500, not become a 403", reached, rr.Code)
		}
	})

	t.Run("Reject_DoesNotChangeGroups", func(t *testing.T) {
		withConnector(t, func(LdapServerInfo) (ldapClient, error) {
			return &mockLdapClient{SearchFunc: noSuchUserSearch}, nil
		})
		g := NewGroupLookup(rejecting, AuthErrorHandlers{})
		defer g.Close()
		if _, err := g.Groups(context.Background(), "testuser"); !errors.Is(err, ErrUserNotFound) {
			t.Errorf("Groups() error = %v, want ErrUserNotFound", err)
		}
	})
}
