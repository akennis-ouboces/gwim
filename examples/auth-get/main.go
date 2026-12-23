// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// auth-get is a minimal authenticated HTTP client — a curl-like tool
// for testing gwim's outbound transport against Windows-integrated-auth endpoints.
//
// Usage:
//
//	go run ./examples/auth-get --url https://ca01.corp.local/certsrv/
//	go run ./examples/auth-get --url https://ca01.corp.local/certsrv/ --spn HTTP/ca01.corp.local
//	go run ./examples/auth-get --url https://ca01.corp.local/certsrv/ --ntlm-fallback
//	go run ./examples/auth-get --url https://ca01.corp.local/certsrv/ --require-mutual
//	go run ./examples/auth-get --url https://ca01.corp.local/certsrv/ --insecure
//	go run ./examples/auth-get --url http://localhost:8080/ --allow-http
//
// The tool is deliberately conservative about where the calling account's
// credentials go:
//
//   - Credentials are only sent to the host in --url.
//   - Kerberos only, unless --ntlm-fallback is given. With it, a server that
//     answers the Kerberos attempt with a bare 401 is offered an NTLM exchange.
//   - Kerberos mutual authentication is always requested, and verified when
//     the server answers with it. --require-mutual refuses a response whose
//     server did not prove its identity that way.
//   - Redirects are not followed; a 3xx response is printed with its Location.
//   - Plain http:// URLs are refused unless --allow-http is given.
//   - --insecure turns off TLS certificate verification, which is the only
//     thing identifying the server; it prints a warning.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/akennis/gwim"
)

func main() {
	target     := flag.String("url",          "", "URL to GET (required)")
	spn        := flag.String("spn",          "", "Kerberos SPN (default: HTTP/<host>)")
	insecure   := flag.Bool("insecure",       false, "Skip TLS certificate verification")
	noAuthTest := flag.Bool("no-auth-test",   false, "Send request with no credentials to verify the server rejects it")
	allowHTTP  := flag.Bool("allow-http",     false, "Send credentials over plain http:// (they are exposed to anyone on the network path)")
	ntlmFallback := flag.Bool("ntlm-fallback", false, "Also offer NTLM when the server rejects Kerberos with a bare 401 (the server, or anyone impersonating it, then receives an NTLM exchange for this account)")
	requireMutual := flag.Bool("require-mutual", false, "Refuse the response unless the server proves its identity with Kerberos mutual authentication (cannot be combined with --ntlm-fallback)")
	flag.Parse()

	if *target == "" {
		log.Fatal("--url is required")
	}
	u, err := url.Parse(*target)
	if err != nil {
		log.Fatalf("invalid --url: %v", err)
	}
	if *spn == "" {
		*spn = "HTTP/" + u.Hostname()
	}
	if *requireMutual && *ntlmFallback {
		log.Fatal("--require-mutual and --ntlm-fallback cannot be combined: NTLM never authenticates the server")
	}

	if *insecure && !*noAuthTest {
		fmt.Fprintln(os.Stderr, "WARNING: --insecure disables TLS certificate verification. Nothing then proves which server receives this account's credentials; anyone on the network path can pose as it.")
	}

	base := baseTransport(*insecure)

	// Never follow redirects. The transport would not send credentials to
	// another host anyway, but a tool for inspecting one endpoint should show
	// what that endpoint answered, not what it pointed to.
	noRedirects := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	var client *http.Client
	if *noAuthTest {
		client = &http.Client{Transport: base, Timeout: 15 * time.Second, CheckRedirect: noRedirects}
	} else {
		// The transport only sends credentials to the hosts it is told about;
		// name the URL's host so a custom --spn that differs from it still works.
		opts := []gwim.ClientTransportOption{
			gwim.WithClientBaseTransport(base),
			gwim.WithClientAllowedHosts(u.Hostname()),
		}
		// NTLM fallback lets the server pick NTLM simply by answering 401, so
		// it is only enabled on request.
		if *ntlmFallback {
			opts = append(opts, gwim.WithNTLMFallback())
		}
		if *requireMutual {
			opts = append(opts, gwim.WithClientRequireMutualAuth())
		}
		if u.Scheme != "https" {
			if !*allowHTTP {
				log.Fatalf("refusing to send credentials over %s://; use an https URL, or pass --allow-http for local testing", u.Scheme)
			}
			opts = append(opts, gwim.WithClientAllowInsecureHTTP())
		}
		rt, closer, err := gwim.NewNegotiateTransport(*spn, opts...)
		if err != nil {
			log.Fatalf("failed to create transport: %v", err)
		}
		defer closer.Close() //nolint:errcheck
		client = &http.Client{Transport: rt, Timeout: 15 * time.Second, CheckRedirect: noRedirects}
	}

	resp, err := client.Get(*target)
	if err != nil {
		log.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		log.Fatalf("failed to read body: %v", err)
	}

	fmt.Printf("Status : %s\n", resp.Status)
	if h := resp.Header.Get("WWW-Authenticate"); h != "" {
		fmt.Printf("WWW-Auth: %s\n", h)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		fmt.Printf("Location: %s (not followed)\n", resp.Header.Get("Location"))
	}
	if resp.StatusCode == http.StatusUnauthorized && !*noAuthTest && !*ntlmFallback {
		fmt.Println("Hint   : Kerberos was rejected. Check --spn, or retry with --ntlm-fallback if the server only accepts NTLM.")
	}
	if len(body) > 0 {
		fmt.Printf("\n%s\n", body)
	}
}

// baseTransport returns an HTTP/1.1-only transport suitable for Windows
// integrated authentication. IIS rejects HTTP/2 when Kerberos or NTLM is in
// use because both protocols bind auth state to the TCP connection.
func baseTransport(insecure bool) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	t.TLSClientConfig = &tls.Config{
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: insecure, //nolint:gosec
	}
	return t
}
