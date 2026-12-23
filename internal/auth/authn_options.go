// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"errors"
	"strings"
)

// ServerAuthOptions configures the inbound authentication middlewares.
type ServerAuthOptions struct {
	// AllowedDomains lists the domains or realms a client may belong to,
	// compared case-insensitively. Empty means any domain is accepted.
	AllowedDomains []string
	// ChannelBinding selects whether authentication is bound to the TLS
	// channel. It needs ConfigureServer, given this mode, on the http.Server.
	ChannelBinding ChannelBindingMode
	// MaxPendingHandshakes caps the handshakes a middleware keeps between
	// legs - every NTLM login, and a Negotiate exchange SSPI does not finish
	// in one leg. Once the cap is reached a new one evicts the least
	// recently kept if that has expired or waited staleHandshakeAge for its
	// next leg, and is otherwise refused through OnAuthFailed with
	// ErrTooManyHandshakes. The cap does not count the
	// context a request holds while SSPI processes its token, which is
	// released or kept before the request returns. Zero means
	// DefaultMaxPendingHandshakes; a negative value is invalid.
	MaxPendingHandshakes int
}

// DefaultMaxPendingHandshakes is the cap on half-finished handshakes a
// middleware keeps when ServerAuthOptions.MaxPendingHandshakes is zero.
const DefaultMaxPendingHandshakes = 10000

// ErrTooManyHandshakes is the error OnAuthFailed receives when a handshake
// would need a second leg but the middleware already holds
// MaxPendingHandshakes of them, none stale.
var ErrTooManyHandshakes = errors.New("gwim: too many authentication handshakes in progress")

// maxPendingHandshakes is MaxPendingHandshakes with the default applied.
func (o ServerAuthOptions) maxPendingHandshakes() int {
	if o.MaxPendingHandshakes > 0 {
		return o.MaxPendingHandshakes
	}
	return DefaultMaxPendingHandshakes
}

// domainAllowed reports whether a client from domain may authenticate. With an
// allow-list in place a principal that carries no domain at all is refused.
func (o ServerAuthOptions) domainAllowed(domain string) bool {
	if len(o.AllowedDomains) == 0 {
		return true
	}
	// An empty domain never matches, so a blank entry in the list - a trailing
	// comma in a flag value, say - cannot let a domainless principal through.
	if domain == "" {
		return false
	}
	for _, d := range o.AllowedDomains {
		if strings.EqualFold(strings.TrimSpace(d), domain) {
			return true
		}
	}
	return false
}
