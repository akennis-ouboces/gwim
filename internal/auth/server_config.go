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
	"sync/atomic"

	"github.com/akennis/gwim/internal/contract"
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
func installConnIDs(server *http.Server) {
	var next atomic.Uint64
	existing := server.ConnContext
	server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if existing != nil {
			ctx = existing(ctx, c)
		}
		// No contract check here: ConnContext runs outside any handler, where
		// a panic would take the whole process down.
		return context.WithValue(ctx, ContextKeyConnID, next.Add(1))
	}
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
