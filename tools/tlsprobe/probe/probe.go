package probe

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const HelperVersion = "0.1.0"

// Attempt records the outcome of one TLS handshake.
type Attempt struct {
	OK             bool   `json:"ok"`
	Version        string `json:"version"`         // "TLS1.0".."TLS1.3" or ""
	Group          string `json:"group"`           // IANA name from GroupNames, or ""
	GroupCodepoint int    `json:"group_codepoint"` // 0 when unknown
	CipherSuite    string `json:"cipher_suite"`    // tls.CipherSuiteName
	Error          string `json:"error"`
	FailureKind    string `json:"failure_kind"` // "", "tls" or "network"; rule below
}

// Result records the TLS probe output.
type Result struct {
	Schema         int      `json:"schema"`          // always 1
	Backend        string   `json:"backend"`         // "go-crypto-tls"
	BackendVersion string   `json:"backend_version"` // runtime.Version()
	HelperVersion  string   `json:"helper_version"`  // "0.1.0"
	Host           string   `json:"host"`            // dialled IP
	SNI            string   `json:"sni"`
	Port           int      `json:"port"`
	Reachable      bool     `json:"reachable"` // handshake 1, or handshake 2 after a tls-level refusal, completed
	MaxVersion     string   `json:"max_version"`
	HybridOnly     Attempt  `json:"hybrid_only"`
	Mixed          Attempt  `json:"mixed"`
	ChainDERB64    []string `json:"chain_der_b64"` // std base64, leaf first
	ChainVerified  bool     `json:"chain_verified"`
	VerifyError    string   `json:"verify_error"`
	Error          string   `json:"error"` // connect / max-version failure
}

// GroupNames maps supported TLS groups to their IANA names.
var GroupNames = map[tls.CurveID]string{
	tls.X25519MLKEM768:     "X25519MLKEM768",
	tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
	tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	tls.X25519:             "x25519",
	tls.CurveP256:          "secp256r1",
	tls.CurveP384:          "secp384r1",
	tls.CurveP521:          "secp521r1",
}

var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
var hybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
var mixedGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
}

// Probe makes the maximum-version, hybrid-only, and mixed TLS handshakes.
func Probe(host string, port int, sni string, verifyName string, caFile string, timeout time.Duration) Result {
	r := Result{
		Schema:         1,
		Backend:        "go-crypto-tls",
		BackendVersion: runtimeVersion(),
		HelperVersion:  HelperVersion,
		Host:           host,
		SNI:            sni,
		Port:           port,
		ChainDERB64:    []string{},
	}

	_, maxState, maxChain, maxErr := handshake(host, port, sni, timeout, tls.VersionTLS10, 0, classicalGroups, allCipherSuites())
	if maxErr != nil {
		if failureKind(maxErr) == "network" {
			r.Error = maxErr.Error()
			return r
		}
		// A peer that only accepts hybrid groups may refuse the classical offer.
		r.HybridOnly, _, maxChain, maxErr = handshake(host, port, sni, timeout, tls.VersionTLS13, 0, hybridGroups, nil)
		if maxErr != nil {
			r.Error = maxErr.Error()
			return r
		}
		r.Reachable = true
		r.MaxVersion = r.HybridOnly.Version
	} else {
		r.Reachable = true
		r.MaxVersion = versionName(maxState.Version)
		r.HybridOnly, _, _, _ = handshake(host, port, sni, timeout, tls.VersionTLS13, 0, hybridGroups, nil)
	}

	r.ChainDERB64 = encodeChain(maxChain)
	r.ChainVerified, r.VerifyError = verifyChain(maxChain, verifyName, caFile)
	r.Mixed, _, _, _ = handshake(host, port, sni, timeout, tls.VersionTLS13, 0, mixedGroups, nil)
	return r
}

func handshake(host string, port int, sni string, timeout time.Duration, minVersion, maxVersion uint16, groups []tls.CurveID, cipherSuites []uint16) (Attempt, *tls.ConnectionState, []*x509.Certificate, error) {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return Attempt{Error: err.Error(), FailureKind: failureKind(err)}, nil, nil, err
	}
	defer conn.Close()
	if timeout > 0 {
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			return Attempt{Error: err.Error(), FailureKind: "network"}, nil, nil, err
		}
	}
	config := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         minVersion,
		MaxVersion:         maxVersion,
		CurvePreferences:   append([]tls.CurveID(nil), groups...),
		CipherSuites:       append([]uint16(nil), cipherSuites...),
	}
	tlsConn := tls.Client(conn, config)
	if err := tlsConn.Handshake(); err != nil {
		return Attempt{Error: err.Error(), FailureKind: failureKind(err)}, nil, nil, err
	}
	state := tlsConn.ConnectionState()
	attempt := Attempt{
		OK:             true,
		Version:        versionName(state.Version),
		Group:          GroupNames[state.CurveID],
		GroupCodepoint: int(state.CurveID),
		CipherSuite:    tls.CipherSuiteName(state.CipherSuite),
	}
	return attempt, &state, state.PeerCertificates, nil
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

func versionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return ""
	}
}

func failureKind(err error) string {
	if err == nil {
		return ""
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "remote error" {
		return "tls"
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) || strings.HasPrefix(err.Error(), "tls:") {
		return "tls"
	}
	return "network"
}

func encodeChain(chain []*x509.Certificate) []string {
	encoded := make([]string, 0, len(chain))
	for _, cert := range chain {
		encoded = append(encoded, base64.StdEncoding.EncodeToString(cert.Raw))
	}
	return encoded
}

func verifyChain(chain []*x509.Certificate, verifyName, caFile string) (bool, string) {
	if len(chain) == 0 {
		return false, "peer supplied no certificates"
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if caFile != "" {
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return false, err.Error()
		}
		if !roots.AppendCertsFromPEM(caPEM) {
			return false, "CA file contains no certificates"
		}
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	_, err = chain[0].Verify(x509.VerifyOptions{
		DNSName:       verifyName,
		Roots:         roots,
		Intermediates: intermediates,
	})
	if err != nil {
		return false, err.Error()
	}
	return true, ""
}

func runtimeVersion() string {
	return runtime.Version()
}
