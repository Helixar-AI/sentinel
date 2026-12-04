<div align="center">

# 🛡️ Sentinel MCP Scanner

**Security scanner for Model Context Protocol servers**

[![CI](https://github.com/Helixar-AI/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Helixar-AI/sentinel/actions/workflows/ci.yml)
[![GitHub Stars](https://img.shields.io/github/stars/Helixar-AI/sentinel?style=social)](https://github.com/Helixar-AI/sentinel/stargazers)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](https://github.com/Helixar-AI/sentinel/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/helixar-sentinel?color=blue)](https://pypi.org/project/helixar-sentinel)
[![Marketplace](https://img.shields.io/badge/GitHub%20Action-Marketplace-2088FF?logo=github-actions&logoColor=white)](https://github.com/marketplace/actions/sentinel-mcp-security-scanner)

Sentinel scans MCP server configurations, live endpoints, and Docker containers for security misconfigurations. It reports findings with severity ratings and remediation guidance, and integrates with CI/CD. An opt-in module also reports post-quantum readiness.

> **Sentinel detects misconfigurations. For 360° enterprise runtime protection, see [Helixar](https://helixar.ai).**

</div>

---

## Features

- 🔍 **Config scanner**: static analysis of MCP server config files (10 checks)
- 🌐 **Probe scanner**: live endpoint security analysis (8 checks)
- 🐳 **Container scanner**: Docker container/image inspection (8 checks)
- 🔐 **PQ module (preview)**: post-quantum readiness of TLS, token signing keys and config crypto material (11 checks)
- 📋 **37 detection rules** across all modules
- 🎨 **4 output formats**: terminal (Rich), HTML, JSON, SARIF 2.1, plus a CycloneDX 1.6 CBOM from the pq module
- ⚙️ **GitHub Action**: drop-in CI integration with SARIF upload support
- 🚦 **Fail-on threshold**: block PRs on HIGH/CRITICAL findings

---

## Installation

```bash
pip install helixar-sentinel
```

Endpoint scans with the pq module also need the TLS helper; see [TLS helper](#tls-helper).

Or from source:

```bash
git clone https://github.com/Helixar-AI/sentinel
cd sentinel
pip install -e ".[dev]"
```

---

## Quick Start

```bash
# Scan a config file
sentinel config mcp.json

# Probe a live endpoint
sentinel probe https://your-mcp-server.example.com

# Inspect a Docker container
sentinel container my-mcp-image:latest

# Run all scanners in one pass
sentinel scan --config mcp.json --endpoint https://mcp.example.com --container my-image:latest

# Output as SARIF for GitHub Code Scanning
sentinel config mcp.json --format sarif --output sentinel.sarif.json

# Check post-quantum readiness of an endpoint and write a CBOM (needs the TLS helper)
sentinel scan --target https://mcp.example.com --modules pq --cbom sentinel-pq.cbom.json
```

---

## GitHub Actions

```yaml
- uses: Helixar-AI/sentinel@v1
  with:
    config: ./mcp.json
    endpoint: ${{ secrets.MCP_ENDPOINT }}
    container: my-mcp-image:latest
    fail-on: high
    format: sarif
    output: sentinel.sarif.json

- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: sentinel.sarif.json
```

The Action runs the config, probe and container modules. The pq module is available from the CLI and is not yet an Action input.

### Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `config` | No | (empty) | Path to MCP server config file |
| `endpoint` | No | (empty) | Live MCP endpoint URL to probe |
| `container` | No | (empty) | Docker container name or image |
| `fail-on` | No | `high` | Minimum severity to fail the build |
| `format` | No | `sarif` | Output format (`terminal`/`json`/`sarif`/`html`) |
| `output` | No | `sentinel.sarif.json` | Report output path |

---

## Output Formats

| Format | Flag | Use case |
|--------|------|----------|
| Terminal | `--format terminal` (default) | Local development |
| JSON | `--format json` | Custom tooling |
| SARIF | `--format sarif` | GitHub Code Scanning |
| HTML | `--format html` | Stakeholder reports |

---

## Detection Rules

### Config module — 10 rules

| ID | Severity | Check |
|----|----------|-------|
| CFG-001 | 🔴 CRITICAL | No authentication configured |
| CFG-002 | 🔴 CRITICAL | Plaintext secrets in config |
| CFG-003 | 🟠 HIGH | Wildcard tool permissions |
| CFG-004 | 🟠 HIGH | No rate limiting |
| CFG-005 | 🟡 MEDIUM | Debug mode enabled |
| CFG-006 | 🟠 HIGH | No TLS configuration |
| CFG-007 | 🟠 HIGH | Wildcard CORS origin |
| CFG-008 | 🟡 MEDIUM | No input validation |
| CFG-009 | 🟡 MEDIUM | Sensitive data logging |
| CFG-010 | 🔵 LOW | No request timeout |

### Probe module — 8 rules

| ID | Severity | Check |
|----|----------|-------|
| PRB-001 | 🔴 CRITICAL | TLS certificate invalid/expired |
| PRB-002 | 🟠 HIGH | Weak TLS version (< TLS 1.2) |
| PRB-003 | 🔴 CRITICAL | No authentication required |
| PRB-004 | 🟡 MEDIUM | Server version disclosed in headers |
| PRB-005 | 🟡 MEDIUM | Missing security headers |
| PRB-006 | 🟠 HIGH | Tool listing publicly exposed |
| PRB-007 | 🔵 LOW | Verbose error messages |
| PRB-008 | 🟠 HIGH | No rate limiting detected |

### Container module — 8 rules

| ID | Severity | Check |
|----|----------|-------|
| CTR-001 | 🟠 HIGH | Container running as root |
| CTR-002 | 🔴 CRITICAL | Privileged container mode |
| CTR-003 | 🟡 MEDIUM | No CPU/memory resource limits |
| CTR-004 | 🟠 HIGH | Sensitive env vars exposed |
| CTR-005 | 🟡 MEDIUM | Writable root filesystem |
| CTR-006 | 🔵 LOW | No health check configured |
| CTR-007 | 🟡 MEDIUM | Outdated base image |
| CTR-008 | 🟠 HIGH | Dangerous ports exposed |

---

## PQ module (preview)

The `pq` module reports where an MCP deployment stands on the migration to post-quantum cryptography. It is a preview: rule IDs, severities and output fields may change before the module is declared stable. It is opt-in and is not part of the default `--modules` set.

### Scope and limitations

Endpoint scans (`--target`, the same option as `--endpoint`) check:

- the highest TLS version each probed host accepts;
- whether each host completes a TLS 1.3 handshake when Sentinel offers only the hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024;
- which group each host negotiates when hybrid and classical groups are offered together;
- the key and signature algorithms of the certificate chain each host sends, and whether that chain verifies against the trust store used;
- MCP authorisation discovery without credentials (RFC 9728 protected resource metadata, RFC 8414 and OpenID Connect Discovery server metadata), then the advertised JOSE signing algorithms and the keys in the JWKS.

The probed hosts are the target, up to five of its authorisation servers, and their JWKS hosts. An `http` target is reported as having no TLS; discovery still runs, and only the hosts reached over HTTPS get TLS checks.

Config scans (`--config`, `--discover`) look for PEM blocks, base64 DER blobs, OpenSSH private and public keys, SSH identity file names, JWT headers (including `alg: none`), HDP token headers and inline HDP key documents. They read the config and the `.env` files it names through `envFile` or `env_file`. Values are never written to a report; findings carry fingerprints and algorithm names only.

The module does not check:

- source code, or anything that needs credentials;
- downgrade, fuzzing or any other active testing;
- whether issued tokens use the algorithms a server advertises;
- certificate expiry, revocation or hostname policy beyond chain verification;
- JWKS keys marked for encryption (`use: enc`), more than 200 JWKS keys or 50 advertised-algorithm fields per document, authorisation servers beyond the first five, and hosts refused because they resolve to link-local, reserved or metadata addresses (or to private addresses when the target is public);
- `/.well-known/hdp-keys.json` on endpoints;
- files a config does not name, key material in other encodings (hex, PKCS#12, values split across fields), or whether a detected credential is valid or in use;
- whether a hostname resolves to the same address for discovery requests as it did when it was checked. Each discovery hop connects to the address it just vetted, except when an environment proxy is used; the remaining gap is that the TLS helper and discovery resolve the name separately.

A result does not prove:

- That other clients, network locations or server instances see the same thing. Results show what the scanning machine observed at scan time. A TLS-intercepting proxy would be observed in place of the server, and the TLS helper does not use `HTTPS_PROXY` while discovery requests do, so the two can take different network paths.
- That a config without findings holds no secrets. It means none of the encodings above were present.
- That any algorithm is attackable today. Quantum-risk ratings follow NIST IR 8547 and NSA CNSA 2.0 guidance on migration timelines. Deprecated ratings (SHA-1, RSA below 2048 bits, `alg: none`) are weaknesses independent of quantum computing.

Every report records the name and version of each cryptography backend used, the scan time, and this scope statement. For the same input, toolchain and scan time, the JSON, SARIF and CBOM output is byte-identical.

### Usage

```bash
# TLS and authorisation checks for one endpoint (needs the helper, see below)
sentinel scan --target https://mcp.example.com --modules pq

# Crypto material in one config file
sentinel scan --config mcp.json --modules pq

# Run the pq and config checks on one file; CFG-002 skips values SEN-PQ-008 already reported
sentinel scan --config mcp.json --modules config,pq

# Scan known agent and MCP config locations in the home and working directories
sentinel scan --discover --modules pq

# Write SARIF and a CycloneDX 1.6 CBOM next to the normal output
sentinel scan --target https://mcp.example.com --modules pq \
  --sarif sentinel-pq.sarif.json --cbom sentinel-pq.cbom.json
```

`--sarif` writes SARIF 2.1.0 in addition to whatever `--format` selects. `--cbom` writes a CycloneDX 1.6 JSON inventory of the cryptographic assets the pq module observed, and requires `pq` in `--modules`, as does `--discover`. `--fail-on` applies to pq findings like any other. In SARIF, endpoint findings are anchored to a repository file (`--sarif-anchor`, default `README.md`) because GitHub Code Scanning accepts only file locations; the endpoint is in the result's logical location and its `endpoint` property.

Config scans need only the Python package. Endpoint scans need the TLS helper.

### PQ rules (11)

| ID | Default severity | Title |
|----|------------------|-------|
| SEN-PQ-001 | 🟠 HIGH | TLS 1.3 not supported |
| SEN-PQ-002 | 🟠 HIGH | No hybrid post-quantum key exchange supported |
| SEN-PQ-003 | 🔵 LOW | Hybrid supported, but server negotiates a classical group when both are offered |
| SEN-PQ-004 | 🟡 MEDIUM | Certificate key or signature in a classical or deprecated class |
| SEN-PQ-005 | ⚪ INFO | Authorisation chain not discoverable |
| SEN-PQ-006 | 🟡 MEDIUM | No post-quantum token-signing key in JWKS |
| SEN-PQ-007 | 🔴 CRITICAL | Deprecated or unsafe token algorithm (none, RSA below 2048) |
| SEN-PQ-008 | 🔴 CRITICAL | Private key or certificate embedded in agent or MCP config |
| SEN-PQ-009 | 🔵 LOW | Classical SSH key referenced by agent config |
| SEN-PQ-010 | ⚪ INFO | Agent token in config signed with a classical algorithm |
| SEN-PQ-ERR | ⚪ INFO | PQ TLS check could not run |

For SEN-PQ-004, SEN-PQ-006 and SEN-PQ-007 the table shows the catalogue severity. The severity of a finding is that of the worst algorithm class it covers, taken from the severity policy below (for example, a certificate with a deprecated algorithm is HIGH under SEN-PQ-004). SEN-PQ-008 is CRITICAL for a private key and INFO for a certificate or public key alone. SEN-PQ-ERR records a TLS check that could not complete, so a skipped check is visible in the report.

### TLS helper

Endpoint scans run TLS handshakes through `sentinel-tlsprobe`, a small Go program that uses Go's `crypto/tls` and `crypto/x509`. It needs Go 1.26 or newer to build, because the hybrid group constants and the negotiated-group field are not in earlier releases. Install it with:

```bash
go install github.com/Helixar-AI/sentinel/tools/tlsprobe/cmd/sentinel-tlsprobe@v0.1.0
```

The `v0.1.0` module tag is published together with the Sentinel release that ships the pq module. Sentinel finds the helper on `PATH`, or at the absolute path in `SENTINEL_TLSPROBE`:

```bash
export SENTINEL_TLSPROBE=/absolute/path/to/sentinel-tlsprobe
```

Without the helper, a scan that includes an endpoint exits with code 2 and prints the install command. See [tools/tlsprobe/README.md](tools/tlsprobe/README.md) for the helper itself.

### Severity policy

`--pq-policy FILE` changes the severity that SEN-PQ-004, SEN-PQ-006 and SEN-PQ-007 assign to each algorithm class. The file is a YAML mapping from a class to a severity (`critical`, `high`, `medium`, `low`, `info`) or to `pass`, which clears the check for that class. Unlisted classes keep their defaults. If every class a finding covers is set to `pass`, the finding is not reported (SEN-PQ-006 then keeps its catalogue severity).

| Class | Default |
|-------|---------|
| `post-quantum` | pass |
| `hybrid` | pass |
| `not-applicable` | pass |
| `unknown` | pass |
| `classical-interim` | low |
| `classical-priority` | medium |
| `deprecated` | high |
| `none` | critical |

```yaml
# policy.yaml: treat priority-class classical keys as high
classical-priority: high
classical-interim: pass
```

```bash
sentinel scan --target https://mcp.example.com --modules pq --pq-policy policy.yaml
```

The other pq rules have fixed severities. An unknown class or an invalid value exits with a usage error.

---

## Fail-on Threshold

```bash
sentinel config mcp.json --fail-on critical   # exit 1 on CRITICAL only
sentinel config mcp.json --fail-on high        # exit 1 on HIGH+ (default)
sentinel config mcp.json --fail-on medium      # exit 1 on MEDIUM+
sentinel config mcp.json --fail-on low         # exit 1 on any finding
```

---

## Adding a New Rule

Rules are data, not code — adding one takes three steps:

**1.** Add to `sentinel/rules/rules.yaml`
**2.** Add a `_check_<key>` method in the relevant module scanner
**3.** Add tests

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

---

## Running Tests

```bash
python -m pytest tests/unit/ -v
python -m pytest tests/ --cov=sentinel --cov-report=html
```

The pq acceptance matrix runs against the real TLS helper and a local fixture server. Build both with Go 1.26 or newer into a directory outside the repository, then point the tests at them with absolute paths:

```bash
(cd tools/tlsprobe && go build -o "$HOME/.local/sentinel-bin/" ./cmd/...)
SENTINEL_TLSPROBE="$HOME/.local/sentinel-bin/sentinel-tlsprobe" \
SENTINEL_PQFIXTURE="$HOME/.local/sentinel-bin/pqfixture" \
python -m pytest tests/integration/pq -m pq_integration
```

---

## Roadmap

- [ ] `sentinel watch` — continuous monitoring mode
- [ ] Kubernetes manifest scanning
- [ ] JWT algorithm confusion + replay attack probe checks
- [ ] `--diff` flag for regression detection across runs
- [ ] Additional output: JUnit XML for legacy CI systems

---

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

<div align="center">

Built by [Helixar Security Research](https://helixar.ai) &bull; Runtime protection: [helixar.ai](https://helixar.ai)

⭐ **Star this repo** if sentinel is useful to you — it helps others find it.

</div>
