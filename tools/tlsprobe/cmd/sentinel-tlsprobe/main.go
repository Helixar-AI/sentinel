//go:debug tlssha1=1

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/Helixar-AI/sentinel/tools/tlsprobe/probe"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	flags := flag.NewFlagSet("sentinel-tlsprobe", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	host := flags.String("host", "", "IP address to dial")
	port := flags.Int("port", 0, "TCP port to dial")
	verifyName := flags.String("verify-name", "", "name used for certificate verification")
	sni := flags.String("sni", "", "TLS server name indication")
	caFile := flags.String("ca-file", "", "additional CA certificates in PEM format")
	timeout := flags.Duration("timeout", 10*time.Second, "timeout for each TLS connection")
	showVersion := flags.Bool("version", false, "print the helper version")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "sentinel-tlsprobe: unexpected positional argument")
		return 2
	}
	if *showVersion {
		fmt.Printf("sentinel-tlsprobe %s %s\n", probe.HelperVersion, runtime.Version())
		return 0
	}
	if net.ParseIP(*host) == nil {
		fmt.Fprintln(os.Stderr, "sentinel-tlsprobe: --host must be an IP literal")
		return 2
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "sentinel-tlsprobe: --port must be between 1 and 65535")
		return 2
	}
	if *verifyName == "" {
		fmt.Fprintln(os.Stderr, "sentinel-tlsprobe: --verify-name is required")
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "sentinel-tlsprobe: --timeout must be positive")
		return 2
	}
	result := probe.Probe(*host, *port, *sni, *verifyName, *caFile, *timeout)
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, "sentinel-tlsprobe: could not encode result")
		return 1
	}
	return 0
}
