"""Fixtures for the pq acceptance matrix.

The matrix drives the real entry point against the real ``pqfixture`` server
and the real ``sentinel-tlsprobe`` helper. ``SENTINEL_TLSPROBE`` and
``SENTINEL_PQFIXTURE`` must name absolute paths to those binaries; without
them every test here is skipped. The helper must live outside the working
directory of the scan, because the scanner refuses a helper inside it.
"""
from __future__ import annotations

import json
import os
import select
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = ROOT / "tests" / "fixtures" / "schemas"
HELPER_ENV = "SENTINEL_TLSPROBE"
FIXTURE_ENV = "SENTINEL_PQFIXTURE"
ARTIFACT_ENV = "PQ_ARTIFACT_DIR"
START_TIMEOUT = 20.0

SKIP_REASON = f"needs ${HELPER_ENV} and ${FIXTURE_ENV} to name the Go helper and fixture binaries"


def binaries_available() -> bool:
    return bool(os.environ.get(HELPER_ENV) and os.environ.get(FIXTURE_ENV))


@dataclass
class ServerInfo:
    url: str
    ca_path: str
    port: int
    jwks_port: Optional[int]


@dataclass
class ScanRun:
    returncode: int
    stdout: str
    stderr: str
    document: Optional[Dict[str, Any]]
    sarif_text: str
    cbom_text: str
    sarif: Optional[Dict[str, Any]]
    cbom: Optional[Dict[str, Any]]

    @property
    def findings(self) -> List[Dict[str, Any]]:
        if self.document is None:
            return []
        return [f for r in self.document["results"] for f in r["findings"]]

    def by_rule(self, rule_id: str) -> List[Dict[str, Any]]:
        return [f for f in self.findings if f["rule_id"] == rule_id]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _read_lines(proc: subprocess.Popen, count: int, deadline: float) -> List[str]:
    """Read ``count`` lines from the server's stdout without a buffered reader.

    A buffered ``readline`` can swallow a later line that ``select`` then never
    reports, so this reads the raw descriptor.
    """
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    data = b""
    while data.count(b"\n") < count:
        remaining = deadline - time.monotonic()
        ready = select.select([fd], [], [], max(remaining, 0))[0] if remaining > 0 else []
        if not ready:
            raise TimeoutError("fixture server did not report its ports in time")
        chunk = os.read(fd, 4096)
        if not chunk:
            raise RuntimeError(f"fixture server exited with status {proc.poll()}")
        data += chunk
    return data.decode().splitlines()[:count]


@pytest.fixture
def pq_server(tmp_path, monkeypatch) -> Callable[..., ServerInfo]:
    """Return ``start(tls, auth, jwks_separate, addr) -> ServerInfo``."""
    if not binaries_available():
        pytest.skip(SKIP_REASON)
    procs: List[subprocess.Popen] = []

    def start(
        tls: str = "default",
        auth: str = "off",
        jwks_separate: bool = False,
        addr: Optional[str] = None,
    ) -> ServerInfo:
        ca_path = tmp_path / f"fixture-ca-{len(procs)}.pem"
        argv = [os.environ[FIXTURE_ENV], "--tls", tls, "--auth", auth, "--ca-out", str(ca_path)]
        if jwks_separate:
            argv += ["--jwks-port", str(free_port())]
        if addr:
            argv += ["--addr", addr]
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
        procs.append(proc)
        deadline = time.monotonic() + START_TIMEOUT
        lines = _read_lines(proc, 2 if jwks_separate else 1, deadline)
        first = lines[0].split()
        assert first[0] == "LISTENING", "fixture server gave no LISTENING line"
        port = int(first[1])
        jwks_port: Optional[int] = None
        if jwks_separate:
            second = lines[1].split()
            assert second[0] == "JWKS", "fixture server gave no JWKS line"
            jwks_port = int(second[1])
        monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(ca_path))
        return ServerInfo(
            url=f"https://127.0.0.1:{port}/mcp",
            ca_path=str(ca_path),
            port=port,
            jwks_port=jwks_port,
        )

    yield start

    for proc in procs:
        proc.terminate()
    for proc in procs:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()


def _validators() -> Dict[str, Draft7Validator]:
    names = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
    docs = [json.loads((SCHEMAS / n).read_text()) for n in names]
    registry = Registry().with_resources(
        [(d["$id"], Resource.from_contents(d, default_specification=DRAFT7)) for d in docs]
    )
    sarif = json.loads((SCHEMAS / "sarif-schema-2.1.0.json").read_text())
    return {
        "cbom": Draft7Validator(
            docs[0], registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER
        ),
        "sarif": Draft7Validator(sarif, format_checker=Draft7Validator.FORMAT_CHECKER),
    }


def validate_cbom(doc: Dict[str, Any]) -> List[str]:
    return [e.message for e in _validators()["cbom"].iter_errors(doc)]


def validate_sarif(doc: Dict[str, Any]) -> List[str]:
    return [e.message for e in _validators()["sarif"].iter_errors(doc)]


def invoke(
    args: List[str], cwd: Path, timeout: float = 120.0
) -> "subprocess.CompletedProcess[str]":
    """Run ``python -m sentinel.cli`` from ``cwd`` with this checkout on the path."""
    env = dict(os.environ)
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + existing if existing else "")
    return subprocess.run(
        [sys.executable, "-m", "sentinel.cli", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _read_json(path: Path) -> Tuple[str, Optional[Dict[str, Any]]]:
    if not path.is_file():
        return "", None
    text = path.read_text()
    return text, json.loads(text)


def _copy_artifacts(label: str, sarif: Path, cbom: Path) -> None:
    target = os.environ.get(ARTIFACT_ENV)
    if not target:
        return
    directory = Path(target)
    directory.mkdir(parents=True, exist_ok=True)
    if sarif.is_file():
        shutil.copyfile(sarif, directory / f"{label}.sarif")
    if cbom.is_file():
        shutil.copyfile(cbom, directory / f"{label}.cdx.json")


@pytest.fixture
def run_scan(tmp_path) -> Callable[..., ScanRun]:
    """Run ``sentinel scan`` through the entry point and validate both side outputs."""
    counter = {"n": 0}

    def run(label: str, *scan_args: str, fmt: str = "json", modules: str = "pq") -> ScanRun:
        counter["n"] += 1
        work = tmp_path / f"run-{counter['n']}"
        work.mkdir()
        sarif_path, cbom_path = work / "s.sarif", work / "c.cdx.json"
        proc = invoke(
            [
                "scan",
                *scan_args,
                "--modules", modules,
                "--format", fmt,
                "--sarif", str(sarif_path),
                "--cbom", str(cbom_path),
            ],
            cwd=work,
        )
        sarif_text, sarif = _read_json(sarif_path)
        cbom_text, cbom = _read_json(cbom_path)
        document = json.loads(proc.stdout) if fmt == "json" and proc.stdout.strip() else None
        if sarif is not None:
            assert validate_sarif(sarif) == [], "SARIF does not validate against 2.1.0"
        if cbom is not None:
            assert validate_cbom(cbom) == [], "CBOM does not validate against CycloneDX 1.6"
        _copy_artifacts(label, sarif_path, cbom_path)
        return ScanRun(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            document=document,
            sarif_text=sarif_text,
            cbom_text=cbom_text,
            sarif=sarif,
            cbom=cbom,
        )

    return run
