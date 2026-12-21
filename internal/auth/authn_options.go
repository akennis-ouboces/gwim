// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import "strings"

// ServerAuthOptions configures the inbound authentication middlewares.
type ServerAuthOptions struct {
	// AllowedDomains lists the domains or realms a client may belong to,
	// compared case-insensitively. Empty means any domain is accepted.
	AllowedDomains []string
	// ChannelBinding selects whether authentication is bound to the TLS
	// channel. It needs ConfigureServer, given this mode, on the http.Server.
	ChannelBinding ChannelBindingMode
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
