# Sentinel TLS probe helper

`sentinel-tlsprobe` performs three observational TLS handshakes against one IP address. It reports the maximum protocol version, hybrid and mixed key exchange results, the peer certificate chain, and separate chain verification status. The helper uses Go's `crypto/tls` and `crypto/x509` packages.

Install version 0.1.0 with Go 1.26 or newer:

```sh
go install github.com/Helixar-AI/sentinel/tools/tlsprobe/cmd/sentinel-tlsprobe@v0.1.0
```

The helper requires an IP literal for `--host` and a non-empty `--verify-name`. The IP is dialled directly; `--sni` controls the optional TLS server name. An additional CA bundle can be supplied with `--ca-file`.

```sh
sentinel-tlsprobe --host 203.0.113.10 --port 443 --verify-name service.example --sni service.example
```

## Local fixture server

`pqfixture` starts a TLS server with a throwaway ECDSA certificate and prints its selected port:

```sh
go run ./cmd/pqfixture --tls default --auth off --addr 127.0.0.1:18443 --ca-out ./fixture-ca.pem
```

TLS modes are `default`, `x25519`, `tls12`, and `tls10`. Authorization modes are `off`, `rsa2048`, `p384`, and `mldsa65`. Use `--jwks-port N` to serve JWKS on a separate local port. The `mldsa65` public value is a shape-only fixture.
