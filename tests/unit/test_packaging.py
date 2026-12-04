"""Packaging checks that the editable install used in development would hide."""
from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]


def test_wheel_contains_rules_yaml(tmp_path):
    # Build from a copy so no build/ or egg-info state from an earlier build can leak in.
    src = tmp_path / "src"
    src.mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE", "NOTICE"):
        if (_ROOT / name).exists():
            shutil.copy2(_ROOT / name, src / name)
    shutil.copytree(
        _ROOT / "sentinel", src / "sentinel", ignore=shutil.ignore_patterns("__pycache__")
    )
    out = tmp_path / "wheelhouse"
    build = subprocess.run(
        [
            sys.executable, "-m", "pip", "wheel", str(src),
            "--no-deps", "--no-build-isolation", "-w", str(out),
        ],
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    assert build.returncode == 0, build.stderr[-2000:]
    wheels = list(out.glob("helixar_sentinel-*.whl"))
    assert len(wheels) == 1, wheels
    with zipfile.ZipFile(wheels[0]) as zf:
        assert "sentinel/rules/rules.yaml" in zf.namelist()
