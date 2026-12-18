// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"syscall"
	"unsafe"

	"github.com/alexbrainman/sspi"
	"github.com/alexbrainman/sspi/kerberos"
)

type kerberosServerContext interface {
	GetUsername() (string, error)
	Release() error
}

// kerberosProvider accepts a client token. cbt carries the TLS channel
// bindings the token must match and flags the AcceptSecurityContext
// requirements that go with them; an empty cbt means channel binding is off.
type kerberosProvider interface {
	NewServerContext(creds *sspi.Credentials, clientToken, cbt []byte, flags uint32) (kerberosServerContext, bool, []byte, error)
}

type defaultKerberosProvider struct{}

func (p *defaultKerberosProvider) NewServerContext(creds *sspi.Credentials, clientToken, cbt []byte, flags uint32) (kerberosServerContext, bool, []byte, error) {
	if len(cbt) == 0 {
		// Channel binding is off: the sspi library's own accept path, exactly
		// as before channel binding existed.
		krbCtx, authDone, out, err := kerberos.NewServerContext(creds, clientToken)
		if err != nil {
			return nil, false, nil, err
		}
		return krbCtx, authDone, out, nil
	}

	// The library call cannot carry channel bindings, so the token is handed
	// to SSPI directly.
	c := sspi.NewServerContext(creds, flags)
	out := make([]byte, kerberos.PackageInfo.MaxToken)
	var outBuf [1]sspi.SecBuffer
	outBuf[0].Set(sspi.SECBUFFER_TOKEN, out)
	outDesc := &sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: 1, Buffers: &outBuf[0]}

	switch ret := c.Update(nil, outDesc, tokenInput(clientToken, cbt)); ret {
	case sspi.SEC_E_OK:
		return &sspiKerberosContext{c}, true, out[:outBuf[0].BufferSize], nil
	case sspi.SEC_I_CONTINUE_NEEDED:
		return &sspiKerberosContext{c}, false, out[:outBuf[0].BufferSize], nil
	default:
		_ = c.Release()
		return nil, false, nil, ret
	}
}

// sspiKerberosContext is a server context accepted directly through SSPI.
type sspiKerberosContext struct {
	c *sspi.Context
}

func (k *sspiKerberosContext) Release() error { return k.c.Release() }

// secpkgAttrNativeNames is SECPKG_ATTR_NATIVE_NAMES.
const secpkgAttrNativeNames = 13

// GetUsername mirrors kerberos.ServerContext.GetUsername in the sspi library,
// so the name has the same "user@REALM" form whichever accept path produced
// the context.
func (k *sspiKerberosContext) GetUsername() (string, error) {
	var ns struct {
		ClientName *uint16
		ServerName *uint16
	}
	ret := sspi.QueryContextAttributes(k.c.Handle, secpkgAttrNativeNames, (*byte)(unsafe.Pointer(&ns)))
	if ret != sspi.SEC_E_OK {
		return "", ret
	}
	sspi.FreeContextBuffer((*byte)(unsafe.Pointer(ns.ServerName)))
	defer sspi.FreeContextBuffer((*byte)(unsafe.Pointer(ns.ClientName)))
	return syscall.UTF16ToString((*[2 << 20]uint16)(unsafe.Pointer(ns.ClientName))[:]), nil
}

func KerberosAuthn(serverCreds *sspi.Credentials, opts AuthErrorHandlers, srvOpts ServerAuthOptions) func(http.Handler) http.Handler {
	opts.ApplyGeneralError()
	return kerberosAuthn(serverCreds, &defaultKerberosProvider{}, opts, srvOpts)
}

func kerberosAuthn(serverCreds *sspi.Credentials, kp kerberosProvider, errHndlrs AuthErrorHandlers, srvOpts ServerAuthOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// If a non-empty username is already in the context, skip authentication.
			if username, ok := r.Context().Value(ContextKeyUsername).(string); ok && username != "" {
				next.ServeHTTP(w, r)
				return
			}

			authHeader := r.Header.Get(authorization)
			if !strings.HasPrefix(authHeader, negotiateSpc) {
				w.Header().Set(wwwAuthenticate, negotiate)
				errHndlrs.GetOnUnauthorized()(w, r, fmt.Errorf("requesting client to negotiate kerberos authentication"))
				return
			}

			token64 := authHeader[tokenOffset:]
			clientToken, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token64))
			// An empty token is never valid; refuse it before it reaches SSPI.
			if err == nil && len(clientToken) == 0 {
				err = errors.New("empty authentication token")
			}
			if err != nil {
				errHndlrs.GetOnInvalidToken()(w, r, err)
				return
			}

			// Fail closed: with binding on, a request whose bindings cannot be
			// worked out is refused rather than authenticated unbound.
			var acceptFlags uint32
			cbt, err := requestChannelBindings(r, srvOpts.ChannelBinding)
			if err != nil {
				errHndlrs.GetOnAuthFailed()(w, r, err)
				return
			}
			if len(cbt) > 0 {
				acceptFlags = srvOpts.ChannelBinding.acceptFlags()
			}

			krbCtx, authDone, _, err := kp.NewServerContext(serverCreds, clientToken, cbt, acceptFlags)
			if err != nil {
				errHndlrs.GetOnAuthFailed()(w, r, err)
				return
			}

			var username string
			var nameErr error
			if authDone {
				username, nameErr = krbCtx.GetUsername()
			}
			// The context is only needed to read the identity. Release it on
			// every path; nothing else frees it.
			_ = krbCtx.Release()

			if !authDone {
				errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("negotiation in progress"))
				return
			}
			if nameErr != nil {
				errHndlrs.GetOnIdentityError()(w, r, nameErr)
				return
			}
			domain, username := SplitPrincipal(username)
			if !srvOpts.domainAllowed(domain) {
				errHndlrs.GetOnDomainNotAllowed()(w, r, fmt.Errorf("domain %q is not allowed", domain))
				return
			}

			ctx := context.WithValue(r.Context(), ContextKeyUsername, username)
			ctx = context.WithValue(ctx, ContextKeyUserDomain, domain)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
