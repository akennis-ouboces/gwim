// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"log"
	"net/http"
	"sync"
)

// AuthErrorHandler is a function that handles an authentication error.
type AuthErrorHandler func(w http.ResponseWriter, r *http.Request, err error)

// AuthErrorHandlers allows customizing the behavior of the authentication handlers.
type AuthErrorHandlers struct {
	// OnUnauthorized is called when the authentication header is missing or invalid.
	OnUnauthorized AuthErrorHandler
	// OnInvalidToken is called when the base64 token provided by the client is malformed.
	OnInvalidToken AuthErrorHandler
	// OnAuthFailed is called when an error occurs during the SSPI/GSAPI token exchange,
	// and when a handshake that needs another leg cannot be kept because the cap on
	// pending handshakes is reached; err then wraps ErrTooManyHandshakes, which a
	// handler may answer with 503 Service Unavailable instead of the default 401.
	OnAuthFailed AuthErrorHandler
	// OnIdentityError is called when the username cannot be retrieved after successful authentication.
	OnIdentityError AuthErrorHandler
	// OnDomainNotAllowed is called when the client authenticated successfully but
	// belongs to a domain outside the configured allow-list.
	OnDomainNotAllowed AuthErrorHandler
	// OnUserNotFound is called by the LDAP middleware when RejectUnknownUsers is
	// set and the directory does not know the authenticated user, has the
	// account disabled, or finds it ambiguous.
	OnUserNotFound AuthErrorHandler
	// OnGeneralError is a catch-all for any request-error handler that is not
	// set, OnTLSRequired included. It does not cover OnInternalError or OnServerNotConfigured, whose
	// errors carry internal diagnostics; set those explicitly to override them.
	OnGeneralError AuthErrorHandler
	// OnLdapConnectionError is called when a connection to the LDAP server cannot be established.
	OnLdapConnectionError AuthErrorHandler
	// OnLdapLookupError is called when an error occurs during an LDAP search or lookup.
	OnLdapLookupError AuthErrorHandler
	// OnInternalError is called when the middleware catches itself breaking
	// one of its own internal invariants - a bug in this library, not a
	// problem with the request. The request is refused and never reaches the
	// next handler; err is a *contract.Violation that says which check failed.
	OnInternalError AuthErrorHandler
	// OnServerNotConfigured is called for every request that reaches the
	// authentication middleware on an http.Server that gwim.ConfigureServer
	// was not applied to. That is a mistake in the program, not in the
	// request: the request is refused and err wraps ErrServerNotConfigured.
	// The default logs the problem once and answers 500.
	OnServerNotConfigured AuthErrorHandler
	// OnTLSRequired is called for every request that reaches the
	// authentication middleware over plain HTTP rather than TLS. The request
	// is refused before any challenge is sent, and err wraps ErrTLSRequired.
	// The default answers 403 Forbidden.
	OnTLSRequired AuthErrorHandler
}

// DefaultAuthErrorHandlers returns the default authentication options with hardcoded behaviors.
func DefaultAuthErrorHandlers() AuthErrorHandlers {
	return AuthErrorHandlers{
		OnUnauthorized: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
		},
		OnInvalidToken: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Invalid Token", http.StatusBadRequest)
		},
		OnAuthFailed: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Authentication Failed", http.StatusUnauthorized)
		},
		OnIdentityError: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Identity Error", http.StatusInternalServerError)
		},
		OnDomainNotAllowed: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Forbidden", http.StatusForbidden)
		},
		OnUserNotFound: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Forbidden", http.StatusForbidden)
		},
		OnLdapConnectionError: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "LDAP connection problem, defaulting to not authorized", http.StatusInternalServerError)
		},
		OnLdapLookupError: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "LDAP group lookup problem, defaulting to not authorized", http.StatusInternalServerError)
		},
		OnInternalError: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		},
		OnServerNotConfigured: func(w http.ResponseWriter, r *http.Request, err error) {
			notConfiguredOnce.Do(func() {
				log.Printf("%v; every authenticated request will be refused until gwim.ConfigureServer is called on the http.Server before it starts", err)
			})
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		},
		OnTLSRequired: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "HTTPS Required", http.StatusForbidden)
		},
	}
}

// notConfiguredOnce keeps the default OnServerNotConfigured from logging the
// same configuration mistake for every request.
var notConfiguredOnce sync.Once

// ApplyGeneralError applies the OnGeneralError handler to any unset specific handlers.
func (o *AuthErrorHandlers) ApplyGeneralError() {
	if o.OnGeneralError == nil {
		return
	}
	if o.OnUnauthorized == nil {
		o.OnUnauthorized = o.OnGeneralError
	}
	if o.OnInvalidToken == nil {
		o.OnInvalidToken = o.OnGeneralError
	}
	if o.OnAuthFailed == nil {
		o.OnAuthFailed = o.OnGeneralError
	}
	if o.OnIdentityError == nil {
		o.OnIdentityError = o.OnGeneralError
	}
	if o.OnDomainNotAllowed == nil {
		o.OnDomainNotAllowed = o.OnGeneralError
	}
	if o.OnUserNotFound == nil {
		o.OnUserNotFound = o.OnGeneralError
	}
	if o.OnLdapConnectionError == nil {
		o.OnLdapConnectionError = o.OnGeneralError
	}
	if o.OnLdapLookupError == nil {
		o.OnLdapLookupError = o.OnGeneralError
	}
	if o.OnTLSRequired == nil {
		o.OnTLSRequired = o.OnGeneralError
	}
	// OnInternalError and OnServerNotConfigured are deliberately left alone:
	// their errors carry internal diagnostics (file and line of a failed
	// contract, configuration advice) that a catch-all written for client
	// errors might echo back to the client. They keep their generic 500
	// defaults unless set explicitly.
}

var defaultHandlers = DefaultAuthErrorHandlers()

// GetOnUnauthorized returns the OnUnauthorized handler or the default.
func (o AuthErrorHandlers) GetOnUnauthorized() AuthErrorHandler {
	if o.OnUnauthorized != nil {
		return o.OnUnauthorized
	}
	return defaultHandlers.OnUnauthorized
}

// GetOnInvalidToken returns the OnInvalidToken handler or the default.
func (o AuthErrorHandlers) GetOnInvalidToken() AuthErrorHandler {
	if o.OnInvalidToken != nil {
		return o.OnInvalidToken
	}
	return defaultHandlers.OnInvalidToken
}

// GetOnAuthFailed returns the OnAuthFailed handler or the default.
func (o AuthErrorHandlers) GetOnAuthFailed() AuthErrorHandler {
	if o.OnAuthFailed != nil {
		return o.OnAuthFailed
	}
	return defaultHandlers.OnAuthFailed
}

// GetOnIdentityError returns the OnIdentityError handler or the default.
func (o AuthErrorHandlers) GetOnIdentityError() AuthErrorHandler {
	if o.OnIdentityError != nil {
		return o.OnIdentityError
	}
	return defaultHandlers.OnIdentityError
}

// GetOnDomainNotAllowed returns the OnDomainNotAllowed handler or the default.
func (o AuthErrorHandlers) GetOnDomainNotAllowed() AuthErrorHandler {
	if o.OnDomainNotAllowed != nil {
		return o.OnDomainNotAllowed
	}
	return defaultHandlers.OnDomainNotAllowed
}

// GetOnUserNotFound returns the OnUserNotFound handler or the default.
func (o AuthErrorHandlers) GetOnUserNotFound() AuthErrorHandler {
	if o.OnUserNotFound != nil {
		return o.OnUserNotFound
	}
	return defaultHandlers.OnUserNotFound
}

// GetOnLdapConnectionError returns the OnLdapConnectionError handler or the default.
func (o AuthErrorHandlers) GetOnLdapConnectionError() AuthErrorHandler {
	if o.OnLdapConnectionError != nil {
		return o.OnLdapConnectionError
	}
	return defaultHandlers.OnLdapConnectionError
}

// GetOnLdapLookupError returns the OnLdapLookupError handler or the default.
func (o AuthErrorHandlers) GetOnLdapLookupError() AuthErrorHandler {
	if o.OnLdapLookupError != nil {
		return o.OnLdapLookupError
	}
	return defaultHandlers.OnLdapLookupError
}

// GetOnInternalError returns the OnInternalError handler or the default.
func (o AuthErrorHandlers) GetOnInternalError() AuthErrorHandler {
	if o.OnInternalError != nil {
		return o.OnInternalError
	}
	return defaultHandlers.OnInternalError
}

// GetOnServerNotConfigured returns the OnServerNotConfigured handler or the
// default.
func (o AuthErrorHandlers) GetOnServerNotConfigured() AuthErrorHandler {
	if o.OnServerNotConfigured != nil {
		return o.OnServerNotConfigured
	}
	return defaultHandlers.OnServerNotConfigured
}

// GetOnTLSRequired returns the OnTLSRequired handler or the default.
func (o AuthErrorHandlers) GetOnTLSRequired() AuthErrorHandler {
	if o.OnTLSRequired != nil {
		return o.OnTLSRequired
	}
	return defaultHandlers.OnTLSRequired
}
