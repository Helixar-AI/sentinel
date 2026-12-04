"""Tests for the TLS probe backend: helper output parsing, helper lookup and TLS rules."""
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from sentinel.pq import tlsprobe
from sentinel.pq.classify import AlgClass
from sentinel.pq.tlsprobe import (
    BackendUnavailable,
    GoHelperBackend,
    ProbeFailed,
    evaluate_tls,
    parse_helper_output,
)
from tests.unit.pq.helpers import (
    failed_attempt,
    handshake_attempt,
    probe_result,
    write_helper_fixture,
)

DATA = Path(__file__).parent / "data" / "helper_output_v1.json"
LOCATION = "127.0.0.1:443"


def _by_key(findings):
    return {f.check_key: f for f in findings}


def _protocol(assets):
    return next(a for a in assets if a.asset_type == "protocol")


# ---------------------------------------------------------------- parsing


def test_parse_helper_output_fixture():
    r = parse_helper_output(DATA.read_text())
    assert r.reachable
    assert r.hybrid_only.group == "X25519MLKEM768"
    assert r.hybrid_only.group_codepoint == 4588
    assert r.max_version == "TLS1.3"
    assert len(r.chain_der) >= 1
    assert r.backend == "go-crypto-tls"
    assert r.backend_version.startswith("go")


def test_parse_real_chain_from_written_fixture(tmp_path):
    path = write_helper_fixture(tmp_path / "out.json")
    r = parse_helper_output(path.read_text())
    assert len(r.chain_der) == 1
    assert r.chain_der[0][:1] == b"\x30"


def test_parse_rejects_schema_2():
    raw = json.loads(DATA.read_text())
    raw["schema"] = 2
    with pytest.raises(ProbeFailed):
        parse_helper_output(json.dumps(raw))


def test_parse_rejects_bad_base64():
    raw = json.loads(DATA.read_text())
    raw["chain_der_b64"] = ["not base64 !!"]
    with pytest.raises(ProbeFailed):
        parse_helper_output(json.dumps(raw))


def test_parse_rejects_wrong_shape():
    raw = json.loads(DATA.read_text())
    del raw["hybrid_only"]
    with pytest.raises(ProbeFailed):
        parse_helper_output(json.dumps(raw))


# ------------------------------------------------------------- TLS rules


def test_hybrid_server_no_findings():
    assets, findings = evaluate_tls(probe_result(), LOCATION)
    assert findings == []
    assert {a.asset_type for a in assets} == {"protocol", "algorithm"}


def test_protocol_asset_detail_keys():
    assets, _ = evaluate_tls(probe_result(), LOCATION)
    details = dict(_protocol(assets).details)
    assert details["version"] == "TLS1.3"
    assert details["cipherSuite"] == "TLS_AES_128_GCM_SHA256"
    assert details["chainVerified"] == "true"
    group = next(a for a in assets if a.asset_type == "algorithm")
    assert group.classification.algorithm == "X25519MLKEM768"
    assert group.classification.alg_class is AlgClass.HYBRID


def test_x25519_only_emits_002_not_003():
    r = probe_result(
        hybrid_only=failed_attempt("tls"),
        mixed=handshake_attempt(group="x25519", group_codepoint=29),
    )
    _, findings = evaluate_tls(r, LOCATION)
    assert [f.check_key for f in findings] == ["pq_002"]
    assert findings[0].location == LOCATION


def test_tls12_emits_001_and_002():
    r = probe_result(
        max_version="TLS1.2",
        hybrid_only=failed_attempt("tls"),
        mixed=failed_attempt("tls"),
    )
    _, findings = evaluate_tls(r, LOCATION)
    by_key = _by_key(findings)
    assert sorted(by_key) == ["pq_001", "pq_002"]
    assert "TLS1.2" in by_key["pq_001"].detail
    assert "deprecated" not in by_key["pq_001"].detail
    assert by_key["pq_001"].classifications[0].algorithm == "TLS1.2"


def test_tls10_detail_says_deprecated():
    r = probe_result(
        max_version="TLS1.0",
        hybrid_only=failed_attempt("tls"),
        mixed=failed_attempt("tls"),
    )
    _, findings = evaluate_tls(r, LOCATION)
    detail = _by_key(findings)["pq_001"].detail
    assert "TLS1.0" in detail
    assert "(deprecated: below TLS 1.2)" in detail


def test_hybrid_ok_mixed_classical_emits_003():
    r = probe_result(mixed=handshake_attempt(group="x25519", group_codepoint=29))
    _, findings = evaluate_tls(r, LOCATION)
    assert [f.check_key for f in findings] == ["pq_003"]
    assert findings[0].classifications[0].algorithm == "X25519"


def test_mixed_failed_skips_003():
    r = probe_result(mixed=failed_attempt("tls", error="remote error: tls: internal error"))
    assets, findings = evaluate_tls(r, LOCATION)
    assert findings == []
    details = dict(_protocol(assets).details)
    assert "internal error" in details["mixedHandshakeError"]


def test_hybrid_network_failure_is_err_not_002():
    r = probe_result(hybrid_only=failed_attempt("network", error="i/o timeout"))
    _, findings = evaluate_tls(r, LOCATION)
    assert [f.check_key for f in findings] == ["pq_err"]
    assert "i/o timeout" in findings[0].detail


def test_unreachable_emits_only_err():
    r = probe_result(
        reachable=False,
        max_version=None,
        error="dial tcp 127.0.0.1:443: connect: connection refused\x1b[31m",
    )
    assets, findings = evaluate_tls(r, LOCATION)
    assert assets == []
    assert len(findings) == 1
    f = findings[0]
    assert f.check_key == "pq_err"
    assert f.detail.startswith(f"TLS handshake to {LOCATION} failed: ")
    assert "connection refused" in f.detail
    assert "\x1b" not in f.detail
    assert f.classifications == ()
    assert f.properties == {}


def test_unverified_chain_marked_on_findings():
    r = probe_result(
        max_version="TLS1.2",
        hybrid_only=failed_attempt("tls"),
        mixed=failed_attempt("tls"),
        chain_verified=False,
        verify_error="x509: certificate signed by unknown authority",
    )
    assets, findings = evaluate_tls(r, LOCATION)
    assert [f.check_key for f in findings] == ["pq_001", "pq_002"]
    for f in findings:
        assert f.properties["chain_verified"] == "false"
    assert dict(_protocol(assets).details)["chainVerified"] == "false"


def test_verified_chain_adds_no_property():
    r = probe_result(max_version="TLS1.2", hybrid_only=failed_attempt("tls"))
    _, findings = evaluate_tls(r, LOCATION)
    assert findings
    for f in findings:
        assert "chain_verified" not in f.properties


# ------------------------------------------------------- helper location


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


@pytest.fixture
def clean_env(monkeypatch, tmp_path):
    empty = tmp_path / "empty-path"
    empty.mkdir()
    monkeypatch.delenv("SENTINEL_TLSPROBE", raising=False)
    monkeypatch.delenv("GOBIN", raising=False)
    monkeypatch.delenv("GOPATH", raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join([str(empty), "/usr/bin", "/bin"]))
    return monkeypatch


def test_missing_helper_raises_backend_unavailable(clean_env):
    with pytest.raises(BackendUnavailable):
        GoHelperBackend().require_backend()


def test_helper_in_cwd_rejected(clean_env, tmp_path):
    work = tmp_path / "checkout"
    work.mkdir()
    _script(work / "sentinel-tlsprobe", 'echo "sentinel-tlsprobe 0.1.0 go1.26.4"\n')
    clean_env.chdir(work)
    clean_env.setenv("PATH", str(work))
    with pytest.raises(BackendUnavailable):
        GoHelperBackend().require_backend()


def test_env_helper_honoured_when_cwd_is_ancestor(clean_env, tmp_path):
    bin_dir = tmp_path / "go" / "bin"
    bin_dir.mkdir(parents=True)
    helper = _script(bin_dir / "sentinel-tlsprobe", 'echo "sentinel-tlsprobe 0.1.0 go1.26.4"\n')
    clean_env.chdir(tmp_path)
    clean_env.setenv("SENTINEL_TLSPROBE", str(helper))
    backend = GoHelperBackend()
    backend.require_backend()
    assert backend.version == "go1.26.4"


def test_path_helper_in_gobin_under_cwd_allowed(clean_env, tmp_path):
    bin_dir = tmp_path / "go" / "bin"
    bin_dir.mkdir(parents=True)
    _script(bin_dir / "sentinel-tlsprobe", 'echo "sentinel-tlsprobe 0.1.0 go1.26.4"\n')
    clean_env.chdir(tmp_path)
    clean_env.setenv("PATH", os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"]))
    clean_env.setenv("HOME", str(tmp_path))
    GoHelperBackend().require_backend()


@pytest.mark.parametrize("variable", ["GOBIN", "GOPATH"])
def test_path_helper_in_go_env_dir_under_cwd_allowed(clean_env, tmp_path, variable):
    gopath = tmp_path / "gopath"
    bin_dir = gopath / "bin"
    bin_dir.mkdir(parents=True)
    _script(bin_dir / "sentinel-tlsprobe", 'echo "sentinel-tlsprobe 0.1.0 go1.26.4"\n')
    clean_env.chdir(tmp_path)
    clean_env.setenv("HOME", str(tmp_path / "elsewhere"))
    clean_env.setenv("PATH", os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"]))
    clean_env.setenv(variable, str(bin_dir if variable == "GOBIN" else gopath))
    GoHelperBackend().require_backend()


def test_path_helper_outside_go_dirs_under_cwd_rejected(clean_env, tmp_path):
    bin_dir = tmp_path / "project" / "bin"
    bin_dir.mkdir(parents=True)
    _script(bin_dir / "sentinel-tlsprobe", 'echo "sentinel-tlsprobe 0.1.0 go1.26.4"\n')
    clean_env.chdir(tmp_path)
    clean_env.setenv("HOME", str(tmp_path))
    clean_env.setenv("PATH", os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"]))
    with pytest.raises(BackendUnavailable):
        GoHelperBackend().require_backend()


def test_relative_sentinel_tlsprobe_rejected(clean_env, tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _script(bin_dir / "sentinel-tlsprobe", 'echo "sentinel-tlsprobe 0.1.0 go1.26.4"\n')
    clean_env.chdir(tmp_path)
    clean_env.setenv("SENTINEL_TLSPROBE", "bin/sentinel-tlsprobe")
    with pytest.raises(BackendUnavailable):
        GoHelperBackend().require_backend()


def test_helper_wrong_version_raises_backend_unavailable(clean_env, tmp_path):
    fake = _script(tmp_path / "fake-helper", 'echo "sentinel-tlsprobe 9.0.0 go1.26.4"\n')
    clean_env.setenv("SENTINEL_TLSPROBE", str(fake))
    with pytest.raises(BackendUnavailable):
        GoHelperBackend().require_backend()


def test_helper_version_accepted_and_recorded(clean_env, tmp_path):
    fake = _script(tmp_path / "fake-helper", 'echo "sentinel-tlsprobe 0.1.3 go1.26.4"\n')
    clean_env.setenv("SENTINEL_TLSPROBE", str(fake))
    backend = GoHelperBackend()
    backend.require_backend()
    assert backend.name == "go-crypto-tls"
    assert backend.version == "go1.26.4"


# ---------------------------------------------------------- helper runs


def _probe_script(tmp_path: Path, body: str, version_delay: float = 0) -> Path:
    return _script(
        tmp_path / "fake-helper",
        f'if [ "$1" = "--version" ]; then sleep {version_delay}; '
        'echo "sentinel-tlsprobe 0.1.0 go1.26.4"; exit 0; fi\n'
        + body,
    )


def test_helper_passes_pinned_arguments(clean_env, tmp_path):
    out = write_helper_fixture(tmp_path / "out.json")
    args_file = tmp_path / "args.txt"
    fake = _probe_script(tmp_path, f'printf "%s\\n" "$@" > "{args_file}"\ncat "{out}"\n')
    clean_env.setenv("SENTINEL_TLSPROBE", str(fake))
    r = GoHelperBackend(ca_file="/etc/ca.pem").probe(
        "93.184.216.34", 8443, "mcp.example", "mcp.example", 10.0
    )
    assert r.reachable
    args = args_file.read_text().split("\n")
    pairs = dict(zip(args[0::2], args[1::2]))
    assert pairs["--host"] == "93.184.216.34"
    assert pairs["--port"] == "8443"
    assert pairs["--sni"] == "mcp.example"
    assert pairs["--verify-name"] == "mcp.example"
    assert pairs["--ca-file"] == "/etc/ca.pem"


def test_helper_timeout_raises_probe_failed(clean_env, tmp_path, monkeypatch):
    # A slow --version must not be mistaken for the probe timing out.
    fake = _probe_script(tmp_path, "sleep 30\n", version_delay=0.5)
    clean_env.setenv("SENTINEL_TLSPROBE", str(fake))
    real_run = subprocess.run

    def quick_run(argv, *args, **kwargs):
        # Keep the real subprocess and timeout path, but do not wait for 3*timeout+5.
        # Only the probe call is shortened; the --version check keeps its own timeout.
        if "--version" not in argv:
            kwargs["timeout"] = 0.3
        return real_run(argv, *args, **kwargs)

    monkeypatch.setattr(tlsprobe.subprocess, "run", quick_run)
    with pytest.raises(ProbeFailed, match="timeout"):
        GoHelperBackend().probe("93.184.216.34", 443, "", "93.184.216.34", 0.1)


def test_helper_non_json_raises_probe_failed(clean_env, tmp_path):
    fake = _probe_script(tmp_path, 'echo "this is not json"\n')
    clean_env.setenv("SENTINEL_TLSPROBE", str(fake))
    with pytest.raises(ProbeFailed):
        GoHelperBackend().probe("93.184.216.34", 443, "", "93.184.216.34", 5.0)
