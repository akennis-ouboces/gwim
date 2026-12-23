// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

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
// It wraps server.ConnContext and server.ConnState, preserving any callbacks
// already set, so it must be called before the server starts, after those
// callbacks are set. A ConnState callback assigned afterwards must call the
// one it replaces: otherwise a handshake left half finished is no longer
// dropped when its connection closes, only when it expires.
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

// nextConnID numbers connections for the whole process, not per server: the
// handshakes a provider keeps are keyed by connection ID, and one provider
// may serve several servers (two listeners, or an old and a new server during
// a graceful restart), so IDs must not repeat across them.
var nextConnID atomic.Uint64

// installConnIDs wraps server.ConnContext so that each connection's context
// carries a unique connection ID. IDs start at 1, so 0 always means "not
// configured".
//
// It also wraps server.ConnState so that a handshake a middleware left half
// finished on a connection is dropped as soon as that connection closes or is
// hijacked, rather than holding its SSPI context until it expires.
func installConnIDs(server *http.Server) {
	// tracked maps a connection to its closer, but only while a handshake is
	// kept for it: the entry is added when one is kept and removed when the
	// last one ends - completes, fails, is evicted or expires - or when the
	// connection closes. Nothing else holds a connection here, so a
	// ConnState hook the application installs later in place of this one
	// leaves at most one entry per kept handshake, never one per connection.
	tracked := &sync.Map{}
	existing := server.ConnContext
	server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if existing != nil {
			ctx = existing(ctx, c)
		}
		// No contract check here: ConnContext runs outside any handler, where
		// a panic would take the whole process down.
		ctx = context.WithValue(ctx, ContextKeyConnCloser, newConnCloser(c, tracked))
		return context.WithValue(ctx, ContextKeyConnID, nextConnID.Add(1))
	}
	existingState := server.ConnState
	server.ConnState = func(c net.Conn, state http.ConnState) {
		if existingState != nil {
			existingState(c, state)
		}
		if state != http.StateClosed && state != http.StateHijacked {
			return
		}
		if !trackableConn(c) {
			return
		}
		if v, ok := tracked.LoadAndDelete(c); ok {
			v.(*connCloser).close()
		}
	}
}

// trackableConn reports whether c can key the map of tracked connections. A
// pointer always hashes and names one connection. A connection held by value
// may hash with a panic, if it holds something unhashable, or equal another
// connection; such a connection is not tracked, and its handshakes are
// dropped only when they end or expire.
func trackableConn(c net.Conn) bool {
	return c != nil && reflect.ValueOf(c).Kind() == reflect.Pointer
}

// connCloser holds the cleanups to run when one connection closes: the
// middlewares register one for each handshake they keep for the connection,
// and withdraw it when the handshake ends.
type connCloser struct {
	// conn and tracked are nil for a connection that is not tracked; its
	// closer then only runs when close is called directly.
	conn    net.Conn
	tracked *sync.Map

	mu      sync.Mutex
	closed  bool
	cleanup map[any]closeEntry
}

// closeEntry is one registered cleanup, and the owner that may withdraw it.
type closeEntry struct {
	owner any
	f     func()
}

func newConnCloser(c net.Conn, tracked *sync.Map) *connCloser {
	if !trackableConn(c) {
		return &connCloser{}
	}
	return &connCloser{conn: c, tracked: tracked}
}

// onClose registers f to run when the connection closes, replacing any
// cleanup already registered under key, so a connection that runs many
// handshakes holds at most one cleanup per key. owner identifies the
// registration for cancel; it must be comparable. On a connection that has
// already closed f runs at once.
func (c *connCloser) onClose(key, owner any, f func()) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		if p := runCleanup(f); p != nil {
			panic(p)
		}
		return
	}
	if c.cleanup == nil {
		c.cleanup = make(map[any]closeEntry)
	}
	c.cleanup[key] = closeEntry{owner: owner, f: f}
	if c.tracked != nil {
		c.tracked.Store(c.conn, c)
	}
	c.mu.Unlock()
}

// cancel withdraws the cleanup under key if owner registered it. Once none
// is left, the connection is no longer tracked.
func (c *connCloser) cancel(key, owner any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.cleanup[key]; !ok || e.owner != owner {
		return
	}
	delete(c.cleanup, key)
	if len(c.cleanup) == 0 && c.tracked != nil {
		c.tracked.CompareAndDelete(c.conn, c)
	}
}

// close runs every registered cleanup, once. net/http calls ConnState
// outside any recover, so a contract violation in one cleanup is recovered
// and reported rather than allowed to take down the process, and it does not
// stop the cleanups after it. A panic that is not a violation is not this
// library's to swallow: it is raised again once every cleanup has run.
func (c *connCloser) close() {
	c.mu.Lock()
	fs := c.cleanup
	c.cleanup = nil
	c.closed = true
	if c.tracked != nil {
		c.tracked.CompareAndDelete(c.conn, c)
	}
	c.mu.Unlock()
	var foreign any
	for _, e := range fs {
		if p := runCleanup(e.f); p != nil && foreign == nil {
			foreign = p
		}
	}
	if foreign != nil {
		panic(foreign)
	}
}

// runCleanup runs f. It recovers and reports a contract violation, and
// returns any other panic value for the caller to raise again.
func runCleanup(f func()) (foreign any) {
	defer func() {
		p := recover()
		if p == nil {
			return
		}
		if v, ok := p.(*contract.Violation); ok {
			debugf("dropping a handshake as its connection closed: %v", v)
			return
		}
		foreign = p
	}()
	f()
	return nil
}

// handshakeKey names one middleware's handshake on one connection: the
// middleware's pending handshakes, and its key there.
type handshakeKey struct {
	pending *pendingHandshakes
	id      string
}

// errHandshakeDropped is keep's refusal of a handshake that was evicted -
// its connection closed, or it expired - while its leg was being processed.
var errHandshakeDropped = errors.New("gwim: the handshake was dropped before its next leg could be kept")

// staleHandshakeAge is how long a kept handshake may wait for its next leg
// before, with the cap reached, a new handshake may evict it. A client sends
// its next leg as soon as it has the challenge, within a round trip, so a
// handshake idle this long is one the client most likely abandoned.
const staleHandshakeAge = time.Second

// pendingSession is a handshake a middleware keeps between legs.
type pendingSession interface {
	// ended reports whether the session's context has been released.
	ended() bool
	// release releases the session's context, once; later calls do nothing.
	release()
}

// pendingHandshakes is one middleware's cache of half-finished handshakes,
// with the cap on how many it keeps.
//
// Each kept handshake has a slot, which keep takes before the cache entry is
// added and the cache's eviction callback gives back only after release has
// returned. So the slots count every context kept and not yet released,
// whatever removed its entry - completion, failure, a connection closing, an
// eviction, the janitor - and the cap on slots is exact for live contexts.
// keep is the only way a slot is taken, and it checks and takes one under mu,
// so no two keeps can both see room for the last one.
//
// Lock order: mu, then any one of the cache's lock (taken and dropped inside
// each cache call), a session's mu, smu, or a connCloser's mu. The eviction
// callback can run under mu or under nothing; it takes the last three, one
// at a time. Nothing takes mu while holding any of them.
type pendingHandshakes struct {
	mu         sync.Mutex
	sessions   *cache.Cache
	max        int
	staleAfter time.Duration

	smu    sync.Mutex
	order  *list.List                       // of *handshakeSlot, least recently kept first
	bySess map[pendingSession]*list.Element // every slot
	byID   map[string]*list.Element         // the newest slot under each ID
}

// handshakeSlot is one kept handshake.
type handshakeSlot struct {
	id     string
	sess   pendingSession
	kept   time.Time   // when its last leg was kept
	closer *connCloser // its connection's, or nil
}

// newPendingHandshakes caps sessions at o's MaxPendingHandshakes, with the
// default for zero; Validate refuses a negative cap before this is reached.
// It takes over sessions' eviction callback, which releases the session
// evicted and gives back its slot.
func newPendingHandshakes(sessions *cache.Cache, o ServerAuthOptions) *pendingHandshakes {
	contract.Require(sessions != nil, "pending handshakes need a cache")
	max := o.maxPendingHandshakes()
	contract.Ensure(max > 0, "the cap on pending handshakes is not positive")
	p := &pendingHandshakes{
		sessions:   sessions,
		max:        max,
		staleAfter: staleHandshakeAge,
		order:      list.New(),
		bySess:     make(map[pendingSession]*list.Element),
		byID:       make(map[string]*list.Element),
	}
	sessions.OnEvicted(p.evicted)
	return p
}

// evicted is the cache's eviction callback. The janitor runs it too, outside
// any request, where a panic would end the process and skip the evictions
// after it: a contract violation in release is recovered and reported.
func (p *pendingHandshakes) evicted(id string, v any) {
	s, ok := v.(pendingSession)
	if !ok {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			// A slot whose release failed is given back all the same: the
			// context is beyond reach now, and a slot held forever would
			// shrink the cap for good.
			p.freeSlot(id, s)
			if v, ok := r.(*contract.Violation); ok {
				debugf("releasing a handshake: %v", v)
				return
			}
			panic(r)
		}
	}()
	s.release()
	p.freeSlot(id, s)
}

// freeSlot gives back sess's slot, if it holds one, and withdraws the cleanup
// its connection would have run.
func (p *pendingHandshakes) freeSlot(id string, sess pendingSession) {
	p.smu.Lock()
	e, ok := p.bySess[sess]
	if !ok {
		p.smu.Unlock()
		return
	}
	slot := e.Value.(*handshakeSlot)
	delete(p.bySess, sess)
	if p.byID[id] == e {
		delete(p.byID, id)
	}
	p.order.Remove(e)
	p.smu.Unlock()
	if slot.closer != nil {
		slot.closer.cancel(handshakeKey{p, id}, sess)
	}
}

// count is the number of slots taken: the contexts kept and not yet
// released.
func (p *pendingHandshakes) count() int {
	p.smu.Lock()
	defer p.smu.Unlock()
	return p.order.Len()
}

// holds reports whether sess holds a slot.
func (p *pendingHandshakes) holds(sess pendingSession) bool {
	p.smu.Lock()
	defer p.smu.Unlock()
	_, ok := p.bySess[sess]
	return ok
}

// keep keeps sess under id for its next leg, refreshing its expiry, or
// refuses it. Continuing a handshake still kept under id takes no new slot.
// Otherwise sess needs one: whatever else is under id - an expired entry, or
// one this handshake replaces - is evicted first, so its context is released
// rather than silently overwritten, and sess itself is refused if it was
// evicted while its leg was processed. With every slot taken, the least
// recently kept handshake is evicted to make room if it has expired or has
// waited staleAfter for its next leg; otherwise sess is refused with
// ErrTooManyHandshakes.
//
// On success keep arranges for the entry to be dropped when r's connection
// closes. On failure the caller still owns sess and must release it.
func (p *pendingHandshakes) keep(r *http.Request, id string, sess pendingSession) error {
	contract.Require(id != "" && sess != nil, "keep needs a session and its ID")
	closer, _ := r.Context().Value(ContextKeyConnCloser).(*connCloser)
	if err := p.insert(id, sess, closer); err != nil {
		return err
	}
	if closer == nil {
		// A request that carries no closer (a server ConfigureServer did not
		// prepare, or a test) relies on expiry alone.
		return nil
	}
	// Outside mu: on a connection already closed this runs the drop at once.
	key := handshakeKey{p, id}
	closer.onClose(key, sess, func() { p.drop(id, sess) })
	// The slot may have been given back since insert - its freeSlot then had
	// nothing to withdraw - so withdraw the cleanup here instead, rather
	// than leave the connection tracked for a handshake that is gone.
	if !p.holds(sess) {
		closer.cancel(key, sess)
	}
	return nil
}

// insert is keep's work, under p.mu. The deferred unlock keeps mu from
// staying held if a contract check in an eviction callback panics, which
// guardStep recovers.
func (p *pendingHandshakes) insert(id string, sess pendingSession, closer *connCloser) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	// Already kept. Replace succeeds only while the entry is there and
	// unexpired, atomically under the cache's lock; the slot stays the same.
	// If a removal took the entry after Get, sess is handled as new.
	if cur, found := p.sessions.Get(id); found && cur == sess {
		if p.sessions.Replace(id, sess, cache.DefaultExpiration) == nil {
			p.touch(sess, now)
			return nil
		}
	}
	// A new slot. Delete evicts even an expired entry, which Add or Set would
	// overwrite without the eviction callback, leaking its context. If that
	// entry was sess, the eviction released it.
	p.sessions.Delete(id)
	// A session that still holds a slot but is no longer in the cache is
	// being evicted by someone else, whose callback has not yet released it.
	if sess.ended() || p.holds(sess) {
		return errHandshakeDropped
	}
	if !p.makeRoom(now) {
		return ErrTooManyHandshakes
	}
	// The slot first, so that a removal of the entry, the moment it is in
	// the cache, finds the slot to give back.
	p.takeSlot(id, sess, now, closer)
	// Under mu nothing can have added id since the Delete, so Add cannot
	// fail; if it somehow did, nothing was inserted and the caller releases
	// sess.
	if err := p.sessions.Add(id, sess, cache.DefaultExpiration); err != nil {
		p.freeSlot(id, sess)
		return err
	}
	return nil
}

// touch marks sess, which holds a slot, as kept just now.
func (p *pendingHandshakes) touch(sess pendingSession, now time.Time) {
	p.smu.Lock()
	defer p.smu.Unlock()
	if e, ok := p.bySess[sess]; ok {
		e.Value.(*handshakeSlot).kept = now
		p.order.MoveToBack(e)
	}
}

// takeSlot gives sess a slot under id.
func (p *pendingHandshakes) takeSlot(id string, sess pendingSession, now time.Time, closer *connCloser) {
	p.smu.Lock()
	defer p.smu.Unlock()
	contract.Invariant(p.order.Len() < p.max, "a slot was taken past the cap")
	e := p.order.PushBack(&handshakeSlot{id: id, sess: sess, kept: now, closer: closer})
	p.bySess[sess] = e
	p.byID[id] = e
}

// makeRoomScan bounds how many of the oldest slots makeRoom looks at, so a
// full cap costs a new handshake a few steps, not a walk of every slot.
const makeRoomScan = 8

// makeRoom reports whether a slot is free. While every slot is taken it
// first evicts, oldest first, handshakes that have expired or have waited
// staleAfter for their next leg. It runs under mu, so nothing takes a slot
// meanwhile.
//
// An expired entry is evicted here rather than left for the janitor, which
// may not run for minutes. Deleting a slot's ID is safe whatever the cache
// shows for it - live, expired, or gone because its eviction is under way
// elsewhere - as long as the slot is the newest under that ID: the ID then
// holds that handshake or nothing.
func (p *pendingHandshakes) makeRoom(now time.Time) bool {
	p.smu.Lock()
	if p.order.Len() < p.max {
		p.smu.Unlock()
		return true
	}
	var candidates []*handshakeSlot
	n := 0
	for e := p.order.Front(); e != nil && n < makeRoomScan; e = e.Next() {
		n++
		// A newer handshake under the same ID means this one's eviction is
		// already under way, and deleting the ID would drop the newer one.
		if s := e.Value.(*handshakeSlot); p.byID[s.id] == e {
			candidates = append(candidates, s)
		}
	}
	p.smu.Unlock()

	for _, s := range candidates {
		if now.Sub(s.kept) < p.staleAfter {
			if cur, found := p.sessions.Get(s.id); found && cur == s.sess {
				// Neither stale nor expired, and every later slot was kept
				// later still.
				break
			}
		}
		// The eviction callback releases it and gives back its slot.
		p.sessions.Delete(s.id)
		if p.count() < p.max {
			return true
		}
	}
	return p.count() < p.max
}

// drop deletes the handshake kept under id if it is still sess: the cleanup
// a connection runs when it closes.
func (p *pendingHandshakes) drop(id string, sess pendingSession) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.smu.Lock()
	e := p.byID[id]
	latest := e != nil && e.Value.(*handshakeSlot).sess == sess
	p.smu.Unlock()
	if latest {
		// Under mu nothing adds under id, so it holds sess or nothing.
		p.sessions.Delete(id)
	}
}

// dropConnection deletes whatever handshake is kept under id, releasing it.
func (p *pendingHandshakes) dropConnection(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sessions.Delete(id)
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
