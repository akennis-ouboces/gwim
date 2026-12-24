// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"errors"
	"net/http"
)

// ErrTLSRequired is the error the authentication middlewares report, through
// AuthErrorHandlers.OnTLSRequired, for a request that did not arrive over TLS.
// Such a request is always refused: over plain HTTP anyone on the network
// path can read the client's Kerberos ticket or NTLM response, and an
// attacker in the middle can rewrite the authenticated request.
var ErrTLSRequired = errors.New("gwim: authentication requires a TLS connection; the request arrived over plain HTTP")

// requireTLS refuses r, through OnTLSRequired, unless it arrived over TLS
// that terminated in this process, and reports whether r may go on. The
// middlewares call it before anything else, so a plain-HTTP request is never
// answered with a challenge: a client that got one would send its token in
// the clear before being refused.
func requireTLS(w http.ResponseWriter, r *http.Request, h AuthErrorHandlers) bool {
	if r.TLS != nil {
		return true
	}
	h.GetOnTLSRequired()(w, r, ErrTLSRequired)
	return false
}
