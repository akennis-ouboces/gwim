// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickmn/go-cache"
)

// These tests check the SSPI contexts themselves, not only the cache.
// MaxPendingHandshakes caps the handshakes kept between legs. It does not cap
// the contexts that requests being served hold while SSPI works on them. What
// the tests prove:
//
//   - a request holds at most one context, and only one that is not kept
//     starts a new one;
//   - once its request returns, a context is released or kept, so when no
//     request is in flight every live context is in the cache;
//   - continuing a kept handshake starts no context and takes no slot;
//   - a login that finishes in one leg is never refused for want of a slot;
//   - every context is released exactly once, however its handshake ends.

// tally counts the contexts the rig has started and those not yet released,
// failing the test if any was released more than once.
func (rg *rig) tally(t *testing.T) (created, live int) {
	t.Helper()
	rg.mu.Lock()
	defer rg.mu.Unlock()
	for i, c := range rg.ctxs {
		switch n := c.releases.Load(); n {
		case 0:
			live++
		case 1:
		default:
			t.Fatalf("context %d was released %d times", i, n)
		}
	}
	return len(rg.ctxs), live
}

// A burst of first legs, all inside SSPI at once, holds one context per
// request, more than the cap. That is the request work the cap does not
// govern. Once the requests return, only the kept handshakes still hold a
// context, and there are exactly MaxPendingHandshakes of them.
func TestHandshakeResources_BurstHoldsContextsOnlyWhileInFlight(t *testing.T) {
	const max, clients = 4, 48
	for _, kind := range rigKinds {
		t.Run(kind.name, func(t *testing.T) {
			rg := newRig(t, kind.kerberos, max)
			var inside sync.WaitGroup
			inside.Add(clients)
			proceed := make(chan struct{})
			rg.onUpdate = func(string) {
				inside.Done()
				<-proceed
			}

			legs := make([]leg, clients)
			var wg sync.WaitGroup
			for i := range legs {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					legs[i] = rg.serve(uint64(i+1), "first", nil)
				}(i)
			}
			inside.Wait()
			// Every request is inside Update: each holds its own context, and
			// none is kept yet.
			if created, live := rg.tally(t); created != clients || live != clients {
				t.Fatalf("mid-burst: %d contexts started, %d live; want %d and %d", created, live, clients, clients)
			}
			if n := rg.sessions.ItemCount(); n != 0 {
				t.Fatalf("mid-burst: %d handshakes kept before any leg finished", n)
			}
			close(proceed)
			wg.Wait()

			var kept, refused int
			for i, l := range legs {
				switch {
				case l.kept():
					kept++
				case errors.Is(l.failed, ErrTooManyHandshakes) && !l.challenge:
					refused++
				default:
					t.Fatalf("conn %d: unexpected outcome %+v", i+1, l)
				}
			}
			created, live := rg.tally(t)
			if kept != max || refused != clients-max {
				t.Fatalf("%d kept, %d refused; want %d and %d", kept, refused, max, clients-max)
			}
			if created != clients || live != max || rg.sessions.ItemCount() != max {
				t.Fatalf("after the burst: %d started, %d live, %d kept; want %d, %d, %d",
					created, live, rg.sessions.ItemCount(), clients, max, max)
			}
		})
	}
}

// With the cap reached, a burst mixes continuations of the kept handshakes,
// new handshakes that need a second leg, and logins that finish in one leg.
// Continuations start no context and are not refused. New multi-leg
// handshakes are refused and their contexts released. One-leg logins all
// succeed: refusing them because half-finished handshakes fill the cache
// would let any client lock out every Kerberos login.
func TestHandshakeResources_FullCapMixedBurst(t *testing.T) {
	const max, fresh, oneLeg = 6, 40, 20
	for _, kind := range rigKinds {
		t.Run(kind.name, func(t *testing.T) {
			rg := newRig(t, kind.kerberos, max)
			for id := uint64(1); id <= max; id++ {
				if l := rg.serve(id, "first", nil); !l.kept() {
					t.Fatalf("filling the cap, conn %d: %+v", id, l)
				}
			}

			conts := make([]leg, max)
			news := make([]leg, fresh)
			ones := make([]leg, oneLeg)
			start := make(chan struct{})
			var wg sync.WaitGroup
			launch := func(out *leg, id uint64, token string) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					*out = rg.serve(id, token, nil)
				}()
			}
			for i := range conts {
				launch(&conts[i], uint64(i+1), "again")
			}
			for i := range news {
				launch(&news[i], uint64(1000+i), "first")
			}
			for i := range ones {
				launch(&ones[i], uint64(2000+i), "done")
			}
			close(start)
			wg.Wait()

			for i, l := range conts {
				if !l.kept() {
					t.Errorf("continuing conn %d: %+v, want kept", i+1, l)
				}
			}
			for i, l := range news {
				if !errors.Is(l.failed, ErrTooManyHandshakes) || l.challenge {
					t.Errorf("new handshake %d: %+v, want ErrTooManyHandshakes", i, l)
				}
			}
			for i, l := range ones {
				if l.status != http.StatusOK {
					t.Errorf("one-leg login %d: %+v, want 200", i, l)
				}
			}
			created, live := rg.tally(t)
			if want := max + fresh + oneLeg; created != want {
				t.Errorf("%d contexts started, want %d: a continuation must reuse its own", created, want)
			}
			for i := 0; i < max; i++ {
				if n := rg.ctx(i).releases.Load(); n != 0 {
					t.Errorf("kept context %d released %d times while still kept", i, n)
				}
			}
			if live != max || rg.sessions.ItemCount() != max {
				t.Errorf("%d contexts live, %d kept; want %d of each", live, rg.sessions.ItemCount(), max)
			}
		})
	}
}

// Handshakes from many connections at once end every way there is:
// completion, failure, connection close and expiry. Some expire while a
// continuation is still inside SSPI. Others expire and, before the janitor
// evicts them, their connection starts over, so the new handshake must evict
// the old one, not overwrite it. The cache never holds more than the
// cap and its slots are reused. With no request in flight, every live
// context is in the cache. Once the cache is emptied, every context ever
// started has been released exactly once.
func TestHandshakeResources_ChurnReleasesEveryContextOnce(t *testing.T) {
	const max, workers, iterations = 4, 24, 150
	const expiry = 2 * time.Millisecond
	for _, kind := range rigKinds {
		t.Run(kind.name, func(t *testing.T) {
			sessions := cache.New(expiry, 0) // the janitor below evicts
			rg := newRigWithCache(t, kind.kerberos, max, sessions)
			// A continuation dwells in SSPI for about the expiry, so the
			// entry it came from often expires and is evicted meanwhile.
			rg.onUpdate = func(token string) {
				if token == "again" {
					time.Sleep(expiry)
				}
			}

			stop := make(chan struct{})
			var bg sync.WaitGroup
			var peak atomic.Int64
			bg.Add(2)
			go func() { // the janitor
				defer bg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					sessions.DeleteExpired()
					// Slower than the expiry, so expired entries linger
					// unevicted, as they do between real janitor runs.
					time.Sleep(5 * expiry)
				}
			}()
			go func() { // the cap watcher
				defer bg.Done()
				for {
					if n := int64(sessions.ItemCount()); n > peak.Load() {
						peak.Store(n)
					}
					select {
					case <-stop:
						return
					default:
					}
				}
			}()

			var kept atomic.Int32
			var abandonedMu sync.Mutex
			var abandoned []*connCloser
			check := func(step string, id uint64, l leg) {
				if l.status == http.StatusInternalServerError {
					t.Errorf("conn %d %s: internal error %+v", id, step, l)
				}
			}
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func(w int) {
					defer wg.Done()
					for i := 0; i < iterations; i++ {
						// Each iteration is a connection of its own,
						// carrying one request at a time, as HTTP/1.1 does.
						id := uint64(w*iterations + i + 1)
						closer := &connCloser{}
						l := rg.serve(id, "first", closer)
						check("first", id, l)
						if !l.kept() {
							if !errors.Is(l.failed, ErrTooManyHandshakes) {
								t.Errorf("conn %d first leg: %+v", id, l)
							}
							closer.close()
							continue
						}
						kept.Add(1)
						switch i % 5 {
						case 0: // continues, then completes
							check("again", id, rg.serve(id, "again", closer))
							check("done", id, rg.serve(id, "done", closer))
						case 1: // continues, then fails
							check("again", id, rg.serve(id, "again", closer))
							check("fail", id, rg.serve(id, "fail", closer))
						case 2: // the connection closes mid-handshake
						case 3: // idle past the expiry, then a new handshake
							time.Sleep(2 * expiry)
							check("restart", id, rg.serve(id, "first", closer))
						case 4: // abandoned on an open connection: expiry drops it
							abandonedMu.Lock()
							abandoned = append(abandoned, closer)
							abandonedMu.Unlock()
							continue
						}
						closer.close()
					}
				}(w)
			}
			wg.Wait()
			close(stop)
			bg.Wait()

			if got := peak.Load(); got > max {
				t.Fatalf("the cache held %d handshakes at once, cap is %d", got, max)
			}
			if kept.Load() <= max {
				t.Fatalf("only %d handshakes kept in all; slots were not reused", kept.Load())
			}
			// No request is in flight. A live context is kept. A kept entry
			// may hold a context already released: one its janitor eviction
			// released after its continuation had put it back.
			created, live := rg.tally(t)
			if n := sessions.ItemCount(); live > n {
				t.Fatalf("%d contexts live but only %d kept: a context outlived its request without a slot", live, n)
			}

			time.Sleep(2 * expiry)
			sessions.DeleteExpired()
			for _, c := range abandoned {
				c.close()
			}
			if n := sessions.ItemCount(); n != 0 {
				t.Fatalf("%d handshakes still kept after expiry and close", n)
			}
			if _, live := rg.tally(t); live != 0 {
				t.Fatalf("%d of %d contexts never released", live, created)
			}
		})
	}
}
