// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/akennis/gwim/internal/contract"
	"github.com/patrickmn/go-cache"
)

// ErrServerNotConfigured is the error the authentication middlewares report,
// through AuthErrorHandlers.OnServerNotConfigured, for a request that arrived
// on an http.Server that ConfigureServer was not applied to. Such a request
// is always refused.
var ErrServerNotConfigured = errors.New("gwim: the http.Server serving this request was not prepared with gwim.ConfigureServer")

// ConfigureServer prepares server for the authentication middlewares. It
// gives every connection a unique, non-zero ID, which the middlewares need
// to keep a handshake that spans several requests (always for NTLM, and for
// a Negotiate exchange SSPI does not finish in one leg) tied to the
// connection it started on. With mode other than ChannelBindingOff it also
// records the certificate each TLS connection presented, which channel
// binding needs; see ConfigureServerCertCapture.
//
// Both wrap server.ConnContext, preserving any callback already set, so it
// must be called before the server starts.
func ConfigureServer(server *http.Server, mode ChannelBindingMode) (err error) {
	// Startup code is not a request path: a violation of the checks below
	// becomes the returned error rather than a panic in the caller.
	defer contract.Recover(&err)

	if server == nil {
		return errors.New("gwim: ConfigureServer needs a non-nil *http.Server")
	}
	if !mode.valid() {
		return fmt.Errorf("gwim: unknown channel binding mode %d", int(mode))
	}
	if mode != ChannelBindingOff {
		if err := ConfigureServerCertCapture(server); err != nil {
			return err
		}
	}
	installConnIDs(server)

	contract.Ensure(server.ConnContext != nil, "ConfigureServer left the server without a ConnContext")
	if mode != ChannelBindingOff {
		cfg := server.TLSConfig
		contract.Ensure(cfg != nil && cfg.GetCertificate != nil && len(cfg.Certificates) == 0,
			"ConfigureServer enabled channel binding without routing certificates through the capturing GetCertificate")
		contract.Ensure(cfg.SessionTicketsDisabled,
			"ConfigureServer enabled channel binding but left TLS session resumption on")
	}
	return nil
}

// installConnIDs wraps server.ConnContext so that each connection's context
// carries a unique connection ID. IDs start at 1, so 0 always means "not
// configured".
//
// It also wraps server.ConnState so that a handshake a middleware left half
// finished on a connection is dropped as soon as that connection closes or is
// hijacked, rather than holding its SSPI context until the cache expires it.
func installConnIDs(server *http.Server) {
	var next atomic.Uint64
	// open maps each live connection to its closer. ConnContext runs before
	// the connection's first ConnState call, and every connection ends with
	// StateClosed or StateHijacked, which removes it.
	var open sync.Map
	existing := server.ConnContext
	server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if existing != nil {
			ctx = existing(ctx, c)
		}
		// No contract check here: ConnContext runs outside any handler, where
		// a panic would take the whole process down. For the same reason a
		// connection type that cannot be a map key is not tracked; its
		// handshakes still expire from the cache.
		closer := &connCloser{}
		if c != nil && reflect.TypeOf(c).Comparable() {
			open.Store(c, closer)
		}
		ctx = context.WithValue(ctx, ContextKeyConnCloser, closer)
		return context.WithValue(ctx, ContextKeyConnID, next.Add(1))
	}
	existingState := server.ConnState
	server.ConnState = func(c net.Conn, state http.ConnState) {
		if existingState != nil {
			existingState(c, state)
		}
		if state != http.StateClosed && state != http.StateHijacked {
			return
		}
		if c == nil || !reflect.TypeOf(c).Comparable() {
			return
		}
		if v, ok := open.LoadAndDelete(c); ok {
			v.(*connCloser).close()
		}
	}
}

// connCloser holds the cleanups to run when one connection closes: the
// middlewares register one for each handshake they keep for the connection.
type connCloser struct {
	mu      sync.Mutex
	closed  bool
	cleanup map[any]func()
}

// onClose registers f to run when the connection closes, replacing any
// cleanup already registered under key, so a connection that runs many
// handshakes holds at most one cleanup per key. On a connection that has
// already closed f runs at once.
func (c *connCloser) onClose(key any, f func()) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		f()
		return
	}
	if c.cleanup == nil {
		c.cleanup = make(map[any]func())
	}
	c.cleanup[key] = f
	c.mu.Unlock()
}

// close runs every registered cleanup, once.
func (c *connCloser) close() {
	c.mu.Lock()
	fs := c.cleanup
	c.cleanup = nil
	c.closed = true
	c.mu.Unlock()
	for _, f := range fs {
		f()
	}
}

// handshakeKey names one middleware's handshake on one connection: the cache
// it is kept in, and its key there.
type handshakeKey struct {
	sessions *cache.Cache
	id       string
}

// dropOnClose arranges for the handshake kept under id in sessions to be
// deleted - and so, through the cache's eviction callback, released - when
// r's connection closes. A request that carries no closer (a server
// ConfigureServer did not prepare, or a test) relies on the cache expiry
// alone.
func dropOnClose(r *http.Request, sessions *cache.Cache, id string) {
	if c, _ := r.Context().Value(ContextKeyConnCloser).(*connCloser); c != nil {
		c.onClose(handshakeKey{sessions, id}, func() { sessions.Delete(id) })
	}
}

// errHandshakeDropped is keep's refusal of a handshake that was evicted -
// its connection closed, or it expired - while its leg was being processed.
var errHandshakeDropped = errors.New("gwim: the handshake was dropped before its next leg could be kept")

// pendingSession is a handshake a middleware keeps between legs.
type pendingSession interface {
	// ended reports whether the session's context has been released.
	ended() bool
}

// pendingHandshakes is one middleware's cache of half-finished handshakes,
// with the cap on how many it keeps. The cache's eviction callback must
// release the session evicted.
//
// The cap is exact. keep is the only way an entry gets into the cache, and
// it checks the count and inserts under mu, so no two keeps can both see
// room for the last slot. Everything else - completion, failure, a
// connection closing, the janitor expiring an entry - only removes entries,
// without mu, and a removal racing a keep can only leave the count lower than
// keep saw. ItemCount includes entries that have expired but not yet been
// evicted; each still holds its context until it is, so it is rightly
// counted.
//
// Lock order: mu, then the cache's own lock (taken and dropped inside each
// cache call), then a session's mu (in ended, and in release when a Delete
// under mu evicts). Nothing takes mu while holding a session's mu.
type pendingHandshakes struct {
	mu       sync.Mutex
	sessions *cache.Cache
	max      int
}

// newPendingHandshakes caps sessions at o's MaxPendingHandshakes, with the
// default for zero; Validate refuses a negative cap before this is reached.
func newPendingHandshakes(sessions *cache.Cache, o ServerAuthOptions) *pendingHandshakes {
	contract.Require(sessions != nil, "pending handshakes need a cache")
	max := o.maxPendingHandshakes()
	contract.Ensure(max > 0, "the cap on pending handshakes is not positive")
	return &pendingHandshakes{sessions: sessions, max: max}
}

// keep keeps sess under id for its next leg, refreshing its expiry, or
// refuses it. Continuing a handshake still kept under id takes no new slot.
// Otherwise sess needs one: whatever else is under id - an expired entry, or
// one this handshake replaces - is evicted first, so its context is released
// rather than silently overwritten, and sess itself is refused if it was
// evicted and released while its leg was processed.
//
// On success keep arranges for the entry to be dropped when r's connection
// closes. On failure the caller still owns sess and must release it.
func (p *pendingHandshakes) keep(r *http.Request, id string, sess pendingSession) error {
	contract.Require(id != "" && sess != nil, "keep needs a session and its ID")
	if err := p.insert(id, sess); err != nil {
		return err
	}
	// Outside mu: on a connection already closed this runs the Delete at
	// once, which is then just one more removal.
	dropOnClose(r, p.sessions, id)
	return nil
}

// insert is keep's work, under p.mu. The deferred unlock keeps mu from
// staying held if a contract check in an eviction callback panics, which
// guardStep recovers.
func (p *pendingHandshakes) insert(id string, sess pendingSession) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Already kept. Replace succeeds only while the entry is there and
	// unexpired, atomically under the cache's lock, and leaves the count as
	// it was. If a removal took the entry after Get, sess is handled as new.
	if cur, found := p.sessions.Get(id); found && cur == sess {
		if p.sessions.Replace(id, sess, cache.DefaultExpiration) == nil {
			return nil
		}
	}
	// A new slot. Delete evicts even an expired entry, which Add or Set would
	// overwrite without the eviction callback, leaking its context.
	p.sessions.Delete(id)
	if sess.ended() {
		return errHandshakeDropped
	}
	if p.sessions.ItemCount() >= p.max {
		return ErrTooManyHandshakes
	}
	// Under mu nothing can have added id since the Delete, so Add cannot
	// fail; if it somehow did, nothing was inserted and the caller releases
	// sess.
	return p.sessions.Add(id, sess, cache.DefaultExpiration)
}

// serverConnection returns the ID ConfigureServer gave r's connection, or
// ErrServerNotConfigured when r did not arrive on a server ConfigureServer
// prepared - or, with channel binding on, on one it prepared without
// certificate capture. Every authentication middleware calls it first, so a
// forgotten ConfigureServer refuses every request, including the very first
// challenge, instead of failing only for clients that need a second leg.
func serverConnection(r *http.Request, mode ChannelBindingMode) (uint64, error) {
	connID, _ := r.Context().Value(ContextKeyConnID).(uint64)
	if connID == 0 {
		return 0, ErrServerNotConfigured
	}
	if mode != ChannelBindingOff {
		if holder, _ := r.Context().Value(ContextKeyServerCert).(*ServerCertHolder); holder == nil {
			return 0, fmt.Errorf("%w with channel binding: certificate capture is missing (was it given this SSPIProvider?)", ErrServerNotConfigured)
		}
	}
	return connID, nil
}

// requireServerConnection is serverConnection for the middlewares: on
// failure it answers the request through OnServerNotConfigured and reports
// false.
func requireServerConnection(w http.ResponseWriter, r *http.Request, h AuthErrorHandlers, mode ChannelBindingMode) (uint64, bool) {
	connID, err := serverConnection(r, mode)
	if err != nil {
		h.GetOnServerNotConfigured()(w, r, err)
		return 0, false
	}
	contract.Ensure(connID != 0, "a configured connection has no ID")
	return connID, true
}
