// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// gatedDirectory is a fake directory whose searches block until released, and
// which counts connections dialed and the peak number of searches in flight.
type gatedDirectory struct {
	release  chan struct{}
	dials    atomic.Int32
	inFlight atomic.Int32
	peak     atomic.Int32
}

func newGatedDirectory() *gatedDirectory {
	return &gatedDirectory{release: make(chan struct{})}
}

func (d *gatedDirectory) connect(LdapServerInfo) (ldapClient, error) {
	d.dials.Add(1)
	found := foundUserSearch("CN=G1,OU=Groups,DC=example,DC=com")
	return &mockLdapClient{SearchFunc: func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		n := d.inFlight.Add(1)
		for {
			p := d.peak.Load()
			if n <= p || d.peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-d.release
		d.inFlight.Add(-1)
		return found(req)
	}}, nil
}

// waitFor polls cond for up to two seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestGroupLookup_MaxConcurrentLookups(t *testing.T) {
	const limit = 4
	const callers = 12

	dir := newGatedDirectory()
	withConnector(t, dir.connect)
	info := testServerInfo()
	info.MaxConcurrentLookups = limit
	g := NewGroupLookup(info, AuthErrorHandlers{})
	defer g.Close()

	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := g.Groups(context.Background(), "testuser")
			errs <- err
		}()
	}

	// Exactly `limit` lookups get a slot and dial; the rest wait without
	// touching the directory.
	waitFor(t, "the first lookups to reach the directory", func() bool { return dir.inFlight.Load() == limit })
	time.Sleep(20 * time.Millisecond)
	if n := dir.dials.Load(); n != limit {
		t.Errorf("%d connections dialed while %d callers wait, want %d", n, callers-limit, limit)
	}

	// A waiter whose context ends gives up promptly and never dials.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := g.Groups(ctx, "testuser"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiting lookup with an expired context returned %v, want context.DeadlineExceeded", err)
	}
	if n := dir.dials.Load(); n != limit {
		t.Errorf("the abandoned waiter caused a dial: %d connections, want %d", n, limit)
	}

	// Let everything through: every caller succeeds, and the cap held throughout.
	close(dir.release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("Groups() unexpected error: %v", err)
		}
	}
	if p := dir.peak.Load(); p > limit {
		t.Errorf("peak searches in flight = %d, want at most %d", p, limit)
	}
	if n := dir.dials.Load(); n > limit {
		t.Errorf("%d connections dialed in total, want at most %d (waiters should reuse pooled connections)", n, limit)
	}
}

// The middleware is under the same cap as Groups, and a request whose client
// has gone away while waiting is answered without a directory call.
func TestGroupLookup_MaxConcurrentLookups_Middleware(t *testing.T) {
	dir := newGatedDirectory()
	withConnector(t, dir.connect)
	info := testServerInfo()
	info.MaxConcurrentLookups = 1
	g := NewGroupLookup(info, AuthErrorHandlers{})
	defer g.Close()

	// Occupy the only slot.
	first := make(chan error, 1)
	go func() {
		_, err := g.Groups(context.Background(), "testuser")
		first <- err
	}()
	waitFor(t, "the slot to be taken", func() bool { return dir.inFlight.Load() == 1 })

	ctx, cancel := context.WithCancel(context.Background())
	ctx = context.WithValue(ctx, ContextKeyUsername, "testuser")
	ctx = context.WithValue(ctx, ContextKeyUserDomain, "example")
	cancel()
	rr := httptest.NewRecorder()
	g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler reached without a lookup")
	})).ServeHTTP(rr, httptest.NewRequest("GET", "/", nil).WithContext(ctx))

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500 from the lookup-error handler", rr.Code)
	}
	if n := dir.dials.Load(); n != 1 {
		t.Errorf("%d connections dialed, want 1", n)
	}

	close(dir.release)
	if err := <-first; err != nil {
		t.Errorf("first lookup failed: %v", err)
	}
}

// Without a limit, behaviour is what it always was: every concurrent lookup
// that finds the pool empty dials its own connection.
func TestGroupLookup_NoLimitByDefault(t *testing.T) {
	const callers = 12
	dir := newGatedDirectory()
	withConnector(t, dir.connect)
	g := NewGroupLookup(testServerInfo(), AuthErrorHandlers{})
	defer g.Close()

	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := g.Groups(context.Background(), "testuser"); err != nil {
				t.Errorf("Groups() unexpected error: %v", err)
			}
		}()
	}
	waitFor(t, "all lookups to be in flight at once", func() bool { return dir.inFlight.Load() == callers })
	close(dir.release)
	wg.Wait()
	if n := dir.dials.Load(); n != callers {
		t.Errorf("%d connections dialed, want %d", n, callers)
	}
}
