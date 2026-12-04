package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestDefaultServerNegotiatesHybrid(t *testing.T) {
	cert, _ := testCertificate(t)
	addr, _ := startTLSServer(t, cert, nil)
	r := probeAt(t, addr, "", "127.0.0.1", "")
	if !r.HybridOnly.OK {
		t.Fatalf("hybrid-only handshake failed: %s", r.HybridOnly.Error)
	}
	if r.Mixed.Group != "X25519MLKEM768" || r.Mixed.GroupCodepoint != 4588 {
		t.Fatalf("mixed handshake negotiated %q (%d)", r.Mixed.Group, r.Mixed.GroupCodepoint)
	}
}

func TestX25519OnlyServer(t *testing.T) {
	cert, _ := testCertificate(t)
	addr, _ := startTLSServer(t, cert, func(cfg *tls.Config) {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	})
	r := probeAt(t, addr, "", "127.0.0.1", "")
	if r.HybridOnly.OK {
		t.Fatal("hybrid-only handshake unexpectedly completed")
	}
	if r.Mixed.Group != "x25519" {
		t.Fatalf("mixed handshake negotiated %q", r.Mixed.Group)
	}
}

func TestTLS12Server(t *testing.T) {
	cert, _ := testCertificate(t)
	addr, _ := startTLSServer(t, cert, func(cfg *tls.Config) {
		cfg.MaxVersion = tls.VersionTLS12
	})
	r := probeAt(t, addr, "", "127.0.0.1", "")
	if r.MaxVersion != "TLS1.2" || r.HybridOnly.OK {
		t.Fatalf("got max_version %q and hybrid_only.ok %t", r.MaxVersion, r.HybridOnly.OK)
	}
}

func TestTLS10Server(t *testing.T) {
	cert, _ := testCertificate(t)
	addr, _ := startTLSServer(t, cert, func(cfg *tls.Config) {
		cfg.MinVersion = tls.VersionTLS10
		cfg.MaxVersion = tls.VersionTLS10
		cfg.CipherSuites = allCipherSuites()
	})
	r := probeAt(t, addr, "", "127.0.0.1", "")
	if !r.Reachable || r.MaxVersion != "TLS1.0" {
		t.Fatalf("got reachable=%t max_version=%q error=%q", r.Reachable, r.MaxVersion, r.Error)
	}
}

func TestHybridOnlyServer(t *testing.T) {
	cert, _ := testCertificate(t)
	addr, _ := startTLSServer(t, cert, func(cfg *tls.Config) {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	})
	r := probeAt(t, addr, "", "127.0.0.1", "")
	if !r.Reachable || !r.HybridOnly.OK || r.MaxVersion != "TLS1.3" {
		t.Fatalf("got reachable=%t hybrid_only.ok=%t max_version=%q error=%q", r.Reachable, r.HybridOnly.OK, r.MaxVersion, r.Error)
	}
}

func TestUnreachable(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	r := Probe("127.0.0.1", port, "", "127.0.0.1", "", time.Second)
	if r.Reachable || r.Error == "" {
		t.Fatalf("got reachable=%t error=%q", r.Reachable, r.Error)
	}
}

func TestChainVerifiedWithCAFile(t *testing.T) {
	cert, caPEM := testCertificate(t)
	addr, _ := startTLSServer(t, cert, nil)
	caFile := writeCAFile(t, caPEM)
	r := probeAt(t, addr, "", "127.0.0.1", caFile)
	if !r.ChainVerified || r.VerifyError != "" {
		t.Fatalf("chain verification failed: %q", r.VerifyError)
	}
}

func TestChainUnverifiedWithoutCA(t *testing.T) {
	cert, _ := testCertificate(t)
	addr, _ := startTLSServer(t, cert, nil)
	r := probeAt(t, addr, "", "127.0.0.1", "")
	if r.ChainVerified || r.VerifyError == "" {
		t.Fatalf("got chain_verified=%t verify_error=%q", r.ChainVerified, r.VerifyError)
	}
}

func TestNonIPHostExits2(t *testing.T) {
	binary := buildHelper(t)
	cmd := exec.Command(binary, "--host", "example.com", "--port", "443", "--verify-name", "example.com")
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("got command error %v; want exit code 2", err)
	}
}

func TestMissingVerifyNameExits2(t *testing.T) {
	binary := buildHelper(t)
	cmd := exec.Command(binary, "--host", "127.0.0.1", "--port", "443")
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("got command error %v; want exit code 2", err)
	}
}

func TestGroupNamesCodepoints(t *testing.T) {
	want := map[tls.CurveID]string{
		tls.X25519MLKEM768:     "X25519MLKEM768",
		tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
		tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
		tls.X25519:             "x25519",
		tls.CurveP256:          "secp256r1",
		tls.CurveP384:          "secp384r1",
		tls.CurveP521:          "secp521r1",
	}
	if len(GroupNames) != len(want) {
		t.Fatalf("GroupNames has %d entries; want %d", len(GroupNames), len(want))
	}
	for id, name := range want {
		if got := GroupNames[id]; got != name {
			t.Errorf("GroupNames[%d] = %q; want %q", id, got, name)
		}
	}
	codepoints := map[string]int{
		"X25519MLKEM768":     4588,
		"SecP256r1MLKEM768":  4587,
		"SecP384r1MLKEM1024": 4589,
		"x25519":             29,
		"secp256r1":          23,
		"secp384r1":          24,
		"secp521r1":          25,
	}
	for id, name := range GroupNames {
		if got := int(id); got != codepoints[name] {
			t.Errorf("codepoint for %s = %d; want %d", name, got, codepoints[name])
		}
	}
}

func TestFailureKindRemoteAlert(t *testing.T) {
	cert, _ := testCertificate(t)
	addr, _ := startTLSServer(t, cert, func(cfg *tls.Config) {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	})
	r := probeAt(t, addr, "", "127.0.0.1", "")
	if r.HybridOnly.FailureKind != "tls" {
		t.Fatalf("hybrid-only failure kind = %q; want tls", r.HybridOnly.FailureKind)
	}
}

func TestFailureKindEOF(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()
	conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	err = client.Handshake()
	_ = client.Close()
	if err == nil {
		t.Fatal("handshake unexpectedly succeeded")
	}
	if got := failureKind(err); got != "network" {
		t.Fatalf("failure kind = %q; want network", got)
	}
}

func TestOutputMatchesPythonFixture(t *testing.T) {
	fixturePath := filepath.Clean("../../../tests/unit/pq/data/helper_output_v1.json")
	fixtureBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]json.RawMessage
	if err := json.Unmarshal(fixtureBytes, &fixture); err != nil {
		t.Fatal(err)
	}
	cert, caPEM := testCertificate(t)
	addr, _ := startTLSServer(t, cert, nil)
	r := probeAt(t, addr, "", "127.0.0.1", writeCAFile(t, caPEM))
	resultBytes, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(resultBytes, &result); err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, "result", result, fixture)
	for _, key := range []string{"hybrid_only", "mixed"} {
		var got, want map[string]json.RawMessage
		if err := json.Unmarshal(result[key], &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(fixture[key], &want); err != nil {
			t.Fatal(err)
		}
		assertJSONKeys(t, key, got, want)
	}
	var chain []string
	if err := json.Unmarshal(fixture["chain_der_b64"], &chain); err != nil {
		t.Fatal(err)
	}
	if len(chain) == 0 {
		t.Fatal("fixture has no certificate chain")
	}
	if _, err := base64.StdEncoding.DecodeString(chain[0]); err != nil {
		t.Fatalf("fixture chain item is not standard base64: %v", err)
	}
}

func probeAt(t *testing.T, addr, sni, verifyName, caFile string) Result {
	t.Helper()
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return Probe(host, port, sni, verifyName, caFile, 3*time.Second)
}

func testCertificate(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tlsprobe test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return cert, caPEM
}

func startTLSServer(t *testing.T, cert tls.Certificate, configure func(*tls.Config)) (string, func()) {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	if configure != nil {
		configure(cfg)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				if tlsConn, ok := conn.(*tls.Conn); ok {
					_ = tlsConn.Handshake()
				}
				_ = conn.Close()
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return listener.Addr().String(), func() { _ = listener.Close() }
}

func writeCAFile(t *testing.T, caPEM []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func buildHelper(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "sentinel-tlsprobe")
	cmd := exec.Command("go", "build", "-o", binary, "../cmd/sentinel-tlsprobe")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v: %s", err, output)
	}
	return binary
}

func assertJSONKeys(t *testing.T, label string, got, want map[string]json.RawMessage) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s has %d keys; fixture has %d", label, len(got), len(want))
	}
	for key := range want {
		if _, ok := got[key]; !ok {
			t.Errorf("%s is missing fixture key %q", label, key)
		}
	}
	for key := range got {
		if _, ok := want[key]; !ok {
			t.Errorf("%s has extra key %q", label, key)
		}
	}
}
