"""Tests for config discovery, .env follow-through and PqScanner.scan_config.

Keys are generated at run time. Leak checks compare against labelled encodings,
so a failing assertion names which encoding leaked without printing it.
"""
import base64
import json
from pathlib import Path

import cryptography
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from sentinel.pq import PqScanner
from sentinel.pq.configscan import (
    iter_nodes,
    known_config_paths,
    pq_covered_paths,
    scan_config_file,
)

HOME = Path("/h")
CWD = Path("/w")


@pytest.fixture(scope="module")
def p256():
    return ec.generate_private_key(ec.SECP256R1())


def _pem(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def _leaks(key, output: str) -> list:
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    forms = {f"pem-line-{i}": line for i, line in enumerate(_pem(key).splitlines()[1:-1])}
    forms["der-b64"] = base64.b64encode(der).decode()
    forms["der-hex"] = der.hex()
    return [label for label, text in forms.items() if text in output]


def _write_config(directory, doc, name="mcp.json"):
    path = directory / name
    path.write_text(json.dumps(doc))
    return path


def test_known_config_paths_darwin_order():
    paths = known_config_paths(HOME, CWD, "Darwin", None)
    assert paths == [
        CWD / "mcp.json",
        CWD / ".mcp.json",
        CWD / ".cursor" / "mcp.json",
        CWD / ".vscode" / "mcp.json",
        HOME / ".claude.json",
        HOME / ".cursor" / "mcp.json",
        HOME / "Library/Application Support/Claude/claude_desktop_config.json",
        HOME / "Library/Application Support/Code/User/mcp.json",
    ]


def test_known_config_paths_linux():
    paths = known_config_paths(HOME, CWD, "Linux", None)
    assert paths[-2:] == [
        HOME / ".config/Claude/claude_desktop_config.json",
        HOME / ".config/Code/User/mcp.json",
    ]


def test_known_config_paths_windows_uses_appdata():
    appdata = Path("/ad")
    paths = known_config_paths(HOME, CWD, "Windows", appdata)
    assert paths[-2:] == [
        appdata / "Claude" / "claude_desktop_config.json",
        appdata / "Code" / "User" / "mcp.json",
    ]
    assert paths[:6] == known_config_paths(HOME, CWD, "Darwin", None)[:6]


def test_iter_nodes_yields_dicts_and_lists_with_paths():
    doc = {"a": {"b": [{"c": 1}, "s"]}}
    assert list(iter_nodes(doc)) == [
        ("", doc),
        ("a", doc["a"]),
        ("a.b", doc["a"]["b"]),
        ("a.b[0]", {"c": 1}),
    ]


def test_env_file_scanned_and_values_redacted(tmp_path, p256):
    (tmp_path / "prod.env").write_text(
        "# comment\n"
        "export PLAIN=value\n"
        f'SIGNING_KEY="{_pem(p256)}"\n'
        "AFTER=1\n"
    )
    config = _write_config(
        tmp_path, {"mcpServers": {"a": {"command": "x", "envFile": "prod.env"}}}
    )
    assets, findings, skipped = scan_config_file(config)
    assert skipped == []
    assert [f.check_key for f in findings] == ["pq_008"]
    assert findings[0].location == f"{tmp_path / 'prod.env'}:SIGNING_KEY"
    assert findings[0].properties["json_path"] == "SIGNING_KEY"
    assert findings[0].properties["material"] == "private"
    result = PqScanner().scan_config(config)
    assert _leaks(p256, repr(result) + repr(assets) + repr(findings)) == []


def test_env_file_snake_case_key_in_list(tmp_path, p256):
    (tmp_path / ".env").write_text("K='" + _pem(p256) + "'\n")
    config = _write_config(tmp_path, {"servers": [{"env_file": ".env"}]})
    _, findings, skipped = scan_config_file(config)
    assert skipped == []
    assert [f.location for f in findings] == [f"{tmp_path / '.env'}:K"]


def test_env_file_missing_noted(tmp_path):
    config = _write_config(tmp_path, {"mcpServers": {"a": {"envFile": "absent.env"}}})
    assets, findings, skipped = scan_config_file(config)
    assert (assets, findings) == ([], [])
    assert skipped == [f"{tmp_path / 'absent.env'}: env file not found"]
    assert PqScanner().scan_config(config).metadata["skipped"] == skipped


def test_env_file_resolved_relative_to_config_not_cwd(tmp_path, p256, monkeypatch):
    sub = tmp_path / "conf"
    sub.mkdir()
    (sub / "k.env").write_text(f'KEY="{_pem(p256)}"\n')
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    config = _write_config(sub, {"a": {"envFile": "k.env"}})
    _, findings, skipped = scan_config_file(config)
    assert skipped == [] and len(findings) == 1


def test_scan_config_metadata_backend_and_scope(tmp_path):
    config = _write_config(tmp_path, {"a": {"b": "c"}})
    result = PqScanner().scan_config(config)
    assert result.module == "pq" and result.target == str(config)
    assert result.metadata["backend"] == {
        "name": "pyca/cryptography",
        "version": cryptography.__version__,
    }
    scope = result.metadata["scope"]
    assert scope["checked"] == [
        "PEM blocks, base64 DER blobs, OpenSSH private and public keys, SSH identity "
        "file names, JWT headers (including alg none), HDP token headers and inline HDP "
        "key documents in this config and the .env files it names via envFile/env_file"
    ]
    assert scope["not_checked"] == [
        "Files the config does not name",
        "Key material in other encodings (for example hex, PKCS#12, or split across values)",
        "Whether any detected credential is valid or in use",
        "The algorithm behind an SSH identity file is inferred from its name, not read",
    ]
    assert scope["does_not_prove"] == [
        "Finding nothing means none of the encodings above were present, not that the "
        "config holds no secrets"
    ]
    assert result.metadata["catalogue_version"] == "2026.12.0"


def test_config_and_envfile_findings_have_location_kind(tmp_path, p256):
    (tmp_path / "k.env").write_text(f'KEY="{_pem(p256)}"\n')
    config = _write_config(
        tmp_path, {"a": {"private_key_pem": _pem(p256), "envFile": "k.env"}}
    )
    result = PqScanner().scan_config(config)
    kinds = {f.location: f.properties["location_kind"] for f in result.findings}
    assert kinds == {str(config): "file", f"{tmp_path / 'k.env'}:KEY": "envfile"}


def test_hdp_token_object_in_config_found_via_iter_nodes(tmp_path):
    token = {
        "hdp": "0.1",
        "header": {"alg": "Ed25519", "kid": "k"},
        "principal": {"id": "PRINCIPAL-SECRET"},
        "scope": {},
        "chain": [],
        "signature": {"alg": "Ed25519", "value": "SIG-SECRET"},
    }
    config = _write_config(tmp_path, {"mcpServers": {"a": {"hdp": token}}})
    result = PqScanner().scan_config(config)
    assert [f.rule_id for f in result.findings] == ["SEN-PQ-010"]
    assert result.findings[0].properties["json_path"] == "mcpServers.a.hdp"
    assert "PRINCIPAL-SECRET" not in repr(result) and "SIG-SECRET" not in repr(result)


def test_duplicate_rule_and_path_keeps_private_finding(tmp_path, p256):
    public = (
        p256.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    # The public block comes first in the value; the private finding must survive.
    config = _write_config(tmp_path, {"k": public + _pem(p256)})
    _, findings, _ = scan_config_file(config)
    assert [(f.check_key, f.properties["material"]) for f in findings] == [
        ("pq_008", "private")
    ]


def test_pq_covered_paths_lists_008_json_paths(tmp_path, p256):
    config = _write_config(
        tmp_path,
        {"a": {"private_key": _pem(p256)}, "b": {"jwt": "x"}, "c": {"api_key": "x1"}},
    )
    result = PqScanner().scan_config(config)
    assert pq_covered_paths(result) == {"a.private_key"}


def test_scan_config_output_is_sorted_and_deterministic(tmp_path, p256):
    other = ec.generate_private_key(ec.SECP384R1())
    config = _write_config(tmp_path, {"z": _pem(p256), "a": _pem(other)})
    first = PqScanner().scan_config(config)
    second = PqScanner().scan_config(config)
    keys = [(f.rule_id, f.location, f.detail) for f in first.findings]
    assert keys == sorted(keys)
    assert [a.sort_key() for a in first.assets] == sorted(a.sort_key() for a in first.assets)
    assert [a.bom_ref() for a in first.assets] == [a.bom_ref() for a in second.assets]
