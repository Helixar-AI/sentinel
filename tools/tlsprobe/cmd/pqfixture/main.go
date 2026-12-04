package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const fixtureAddress = "127.0.0.1"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	flags := flag.NewFlagSet("pqfixture", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	tlsMode := flags.String("tls", "default", "TLS mode: default, x25519, tls12 or tls10")
	authMode := flags.String("auth", "off", "authorization mode: off, rsa2048, p384 or mldsa65")
	jwksPort := flags.Int("jwks-port", 0, "separate JWKS listener port, or 0 to use the main listener")
	caOut := flags.String("ca-out", "", "write the fixture CA certificate to this path")
	addr := flags.String("addr", "127.0.0.1:0", "main listener address")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "pqfixture: unexpected positional argument")
		return 2
	}
	if !validTLSMode(*tlsMode) {
		fmt.Fprintln(os.Stderr, "pqfixture: --tls must be default, x25519, tls12 or tls10")
		return 2
	}
	if !validAuthMode(*authMode) {
		fmt.Fprintln(os.Stderr, "pqfixture: --auth must be off, rsa2048, p384 or mldsa65")
		return 2
	}
	if *jwksPort < 0 || *jwksPort > 65535 {
		fmt.Fprintln(os.Stderr, "pqfixture: --jwks-port must be between 0 and 65535")
		return 2
	}

	certificate, caPEM, err := newFixtureCertificate()
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqfixture: could not create fixture certificate")
		return 1
	}
	if *caOut != "" {
		if err := os.WriteFile(*caOut, caPEM, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "pqfixture: could not write CA certificate")
			return 1
		}
	}

	jwk, alg, err := makeJWK(*authMode)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqfixture: could not create fixture JWKS")
		return 1
	}

	mainListener, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqfixture: could not listen on the requested address")
		return 1
	}
	mainPort, err := listenerPort(mainListener)
	if err != nil {
		_ = mainListener.Close()
		fmt.Fprintln(os.Stderr, "pqfixture: could not read the listening port")
		return 1
	}
	var separateJWKS net.Listener
	separatePort := 0
	if *jwksPort != 0 {
		separateJWKS, err = net.Listen("tcp", net.JoinHostPort(fixtureAddress, strconv.Itoa(*jwksPort)))
		if err != nil {
			_ = mainListener.Close()
			fmt.Fprintln(os.Stderr, "pqfixture: could not open the JWKS listener")
			return 1
		}
		separatePort, err = listenerPort(separateJWKS)
		if err != nil {
			_ = separateJWKS.Close()
			_ = mainListener.Close()
			fmt.Fprintln(os.Stderr, "pqfixture: could not read the JWKS port")
			return 1
		}
	}

	tlsConfig := fixtureTLSConfig(*tlsMode, certificate)
	mainHandler := fixtureHandler{
		mainPort:  mainPort,
		jwksPort:  separatePort,
		auth:      *authMode,
		alg:       alg,
		jwk:       jwk,
		serveJWKS: separateJWKS == nil,
	}
	go serveTLS(mainListener, tlsConfig, mainHandler)
	if separateJWKS != nil {
		go serveTLS(separateJWKS, tlsConfig, fixtureHandler{jwk: jwk, serveJWKS: true})
	}
	fmt.Printf("LISTENING %d\n", mainPort)
	if separateJWKS != nil {
		fmt.Printf("JWKS %d\n", separatePort)
	}
	select {}
}

type fixtureHandler struct {
	mainPort  int
	jwksPort  int
	auth      string
	alg       string
	jwk       map[string]string
	serveJWKS bool
}

func (h fixtureHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/jwks" && h.serveJWKS {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		keys := []map[string]string{}
		if h.jwk != nil {
			keys = append(keys, h.jwk)
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
		return
	}
	if h.auth == "off" {
		if (r.URL.Path == "/" || r.URL.Path == "/mcp") && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
			writeJSON(w, http.StatusOK, map[string]any{})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	switch r.URL.Path {
	case "/mcp":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		metadata := fmt.Sprintf("https://%s:%d/.well-known/oauth-protected-resource/mcp", fixtureAddress, h.mainPort)
		w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer resource_metadata=\"%s\"", metadata))
		w.WriteHeader(http.StatusUnauthorized)
	case "/.well-known/oauth-protected-resource/mcp":
		resource := fmt.Sprintf("https://%s:%d/mcp", fixtureAddress, h.mainPort)
		issuer := fmt.Sprintf("https://%s:%d", fixtureAddress, h.mainPort)
		writeJSON(w, http.StatusOK, map[string]any{
			"resource":              resource,
			"authorization_servers": []string{issuer},
		})
	case "/.well-known/oauth-authorization-server":
		jwksPort := h.mainPort
		if h.jwksPort != 0 {
			jwksPort = h.jwksPort
		}
		issuer := fmt.Sprintf("https://%s:%d", fixtureAddress, h.mainPort)
		jwksURI := fmt.Sprintf("https://%s:%d/jwks", fixtureAddress, jwksPort)
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                                issuer,
			"jwks_uri":                              jwksURI,
			"id_token_signing_alg_values_supported": []string{h.alg},
		})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func validTLSMode(mode string) bool {
	switch mode {
	case "default", "x25519", "tls12", "tls10":
		return true
	default:
		return false
	}
}

func validAuthMode(mode string) bool {
	switch mode {
	case "off", "rsa2048", "p384", "mldsa65":
		return true
	default:
		return false
	}
}

func fixtureTLSConfig(mode string, certificate tls.Certificate) *tls.Config {
	config := &tls.Config{Certificates: []tls.Certificate{certificate}}
	switch mode {
	case "x25519":
		config.CurvePreferences = []tls.CurveID{tls.X25519}
	case "tls12":
		config.MaxVersion = tls.VersionTLS12
	case "tls10":
		config.MinVersion = tls.VersionTLS10
		config.MaxVersion = tls.VersionTLS10
		config.CipherSuites = allCipherSuites()
	}
	return config
}

func allCipherSuites() []uint16 {
	suites := make([]uint16, 0, len(tls.CipherSuites())+len(tls.InsecureCipherSuites()))
	for _, suite := range tls.CipherSuites() {
		suites = append(suites, suite.ID)
	}
	for _, suite := range tls.InsecureCipherSuites() {
		suites = append(suites, suite.ID)
	}
	return suites
}

func newFixtureCertificate() (tls.Certificate, []byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caSerial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "pqfixture CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		MaxPathLen:            0,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafSerial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:       leafSerial,
		Subject:            pkix.Name{CommonName: fixtureAddress},
		NotBefore:          now.Add(-5 * time.Minute),
		NotAfter:           now.Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:           []string{"localhost"},
		IPAddresses:        []net.IP{net.ParseIP(fixtureAddress)},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return certificate, caPEM, nil
}

func randomSerial() (*big.Int, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	return serial.Add(serial, big.NewInt(1)), nil
}

func makeJWK(mode string) (map[string]string, string, error) {
	switch mode {
	case "off":
		return nil, "", nil
	case "rsa2048":
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, "", err
		}
		return map[string]string{
			"kty": "RSA", "kid": "fixture-rsa", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB",
		}, "RS256", nil
	case "p384":
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, "", err
		}
		x := make([]byte, 48)
		y := make([]byte, 48)
		key.X.FillBytes(x)
		key.Y.FillBytes(y)
		return map[string]string{
			"kty": "EC", "kid": "fixture-p384", "use": "sig", "alg": "ES384", "crv": "P-384",
			"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y),
		}, "ES384", nil
	case "mldsa65":
		publicBytes := make([]byte, 1952)
		if _, err := rand.Read(publicBytes); err != nil {
			return nil, "", err
		}
		// This is a shape-only fixture value, not a generated ML-DSA key.
		return map[string]string{
			"kty": "AKP", "kid": "fixture-mldsa65", "use": "sig", "alg": "ML-DSA-65",
			"pub": base64.RawURLEncoding.EncodeToString(publicBytes),
		}, "ML-DSA-65", nil
	default:
		return nil, "", fmt.Errorf("unsupported authorization mode %q", strings.TrimSpace(mode))
	}
}

func listenerPort(listener net.Listener) (int, error) {
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(portText)
}

func serveTLS(listener net.Listener, config *tls.Config, handler http.Handler) {
	server := &http.Server{Handler: handler}
	_ = server.Serve(tls.NewListener(listener, config))
}
