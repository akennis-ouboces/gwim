// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/akennis/gwim"
)

func main() {
	addr := flag.String("addr", ":8080", "Address to listen on")
	useNTLM := flag.Bool("use-ntlm", true, "Use NTLM if true, otherwise Kerberos")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if username, ok := gwim.User(r); ok {
			fmt.Fprintf(os.Stderr, "TestServer: Authenticated user %s\n", username)
			fmt.Fprintf(w, "Hello, %s", username)
		} else {
			fmt.Fprintf(os.Stderr, "TestServer: Unauthorized access\n")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
		}
	})

	var sspiOpts []gwim.SSPIOption
	if *useNTLM {
		sspiOpts = append(sspiOpts, gwim.WithNTLM())
	}
	// The integration client drives SSPI directly and sends no channel
	// bindings, which binding (on by default) would refuse.
	sspiOpts = append(sspiOpts, gwim.WithChannelBinding(gwim.ChannelBindingOff))
	sspiProvider, err := gwim.NewSSPIProvider(sspiOpts...)
	if err != nil {
		log.Fatalf("Failed to create SSPI provider: %v", err)
	}

	// gwim authenticates only over TLS. The certificate is made for this
	// run; the integration client does not verify it.
	cert, err := selfSignedCert()
	if err != nil {
		log.Fatalf("Failed to create a certificate: %v", err)
	}
	server := &http.Server{
		Addr:      *addr,
		Handler:   sspiProvider.Middleware(mux),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}

	if err := gwim.ConfigureServer(server, sspiProvider); err != nil {
		log.Fatalf("Failed to configure server: %v", err)
	}

	// Print actual address if port 0 was used
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", *addr, err)
	}
	fmt.Printf("Test server listening on https://%s (NTLM=%v)\n", ln.Addr().String(), *useNTLM)

	// Graceful shutdown
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	go func() {
		if err := server.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failure: %v", err)
		}
	}()

	<-stop
	fmt.Println("Shutting down server...")

	// Create a deadline to wait for.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}

	fmt.Println("Server exiting")
}

// selfSignedCert makes a throwaway certificate for this machine's names and
// loopback addresses.
func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	names := []string{"localhost"}
	if host, err := os.Hostname(); err == nil {
		names = append(names, host)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "gwim testserver"},
		DNSNames:     names,
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
