"""sentinel CLI — 4 commands: config, probe, container, scan."""
from __future__ import annotations

import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Set

import click

from sentinel import __version__
from sentinel.core import Severity
from sentinel.modules.config import ConfigScanner
from sentinel.report import html as html_report
from sentinel.report import sarif as sarif_report
from sentinel.report import terminal as terminal_report

_FAIL_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

_FMT_CHOICES = click.Choice(["terminal", "json", "sarif", "html"])


def _should_fail(results, fail_on: str) -> bool:
    try:
        threshold = Severity.from_string(fail_on)
    except ValueError:
        threshold = Severity.HIGH
    for result in results:
        for f in result.findings:
            if f.severity >= threshold:
                return True
    return False


def _scan_config_or_exit(config_path: str, skip_paths: Optional[Set[str]] = None):
    """Scan an explicit config; a parse error exits 2 with its message."""
    try:
        return ConfigScanner().scan(Path(config_path), skip_paths=skip_paths)
    except ValueError as exc:
        click.echo(str(exc), err=True)
        sys.exit(2)


def _write_output(
    results,
    fmt: str,
    output: Optional[str],
    scan_time: datetime,
    sarif_anchor: Optional[str] = None,
) -> None:
    if fmt == "html":
        content = html_report.render(results, scan_time=scan_time)
    elif fmt == "sarif":
        content = sarif_report.render_sarif_string(
            results, scan_time=scan_time, sarif_anchor=sarif_anchor
        )
    elif fmt == "json":
        content = sarif_report.render_json_string(results, scan_time=scan_time)
    else:
        content = terminal_report.render_to_string(results)

    if output:
        Path(output).write_text(content)
        click.echo(f"Report written to: {output}")
    elif fmt in ("html", "sarif", "json"):
        click.echo(content)
    else:
        terminal_report.render(results)


@click.group()
@click.version_option(version=__version__, prog_name="sentinel")
def cli() -> None:
    """sentinel — MCP security scanner by Helixar."""


@cli.command()
@click.argument("config_path", type=click.Path(exists=True))
@click.option("--format", "fmt", default="terminal", type=_FMT_CHOICES)
@click.option("--output", default=None, help="Write report to file instead of stdout.")
@click.option(
    "--fail-on",
    default="high",
    help="Exit 1 if findings >= this severity (critical/high/medium/low/info).",
)
def config(config_path: str, fmt: str, output: Optional[str], fail_on: str) -> None:
    """Scan an MCP server config file for security issues."""
    scan_time = datetime.now(timezone.utc)
    results = [_scan_config_or_exit(config_path)]

    _write_output(results, fmt, output, scan_time)

    if _should_fail(results, fail_on):
        sys.exit(1)


@cli.command()
@click.argument("endpoint")
@click.option("--format", "fmt", default="terminal", type=_FMT_CHOICES)
@click.option("--output", default=None)
@click.option("--fail-on", default="high")
@click.option(
    "--safe-mode/--no-safe-mode",
    default=True,
    help="Safe mode: observe only, no mutations.",
)
@click.option("--timeout", default=10, help="Request timeout in seconds.")
def probe(
    endpoint: str,
    fmt: str,
    output: Optional[str],
    fail_on: str,
    safe_mode: bool,
    timeout: int,
) -> None:
    """Probe a live MCP endpoint for security issues."""
    from sentinel.modules.probe import ProbeScanner

    scan_time = datetime.now(timezone.utc)
    scanner = ProbeScanner(safe_mode=safe_mode)
    result = scanner.scan(endpoint, timeout=timeout)
    results = [result]

    _write_output(results, fmt, output, scan_time)

    if _should_fail(results, fail_on):
        sys.exit(1)


@cli.command()
@click.argument("target")
@click.option("--format", "fmt", default="terminal", type=_FMT_CHOICES)
@click.option("--output", default=None)
@click.option("--fail-on", default="high")
def container(target: str, fmt: str, output: Optional[str], fail_on: str) -> None:
    """Inspect a Docker container or image for security issues."""
    from sentinel.modules.container import ContainerScanner

    scan_time = datetime.now(timezone.utc)
    scanner = ContainerScanner()
    result = scanner.scan(target)
    results = [result]

    _write_output(results, fmt, output, scan_time)

    if _should_fail(results, fail_on):
        sys.exit(1)


_MODULE_NAMES = ("config", "probe", "container", "pq")
_DEFAULT_MODULES = "config,probe,container"
_HELPER_INSTALL = (
    "go install github.com/Helixar-AI/sentinel/tools/tlsprobe/cmd/sentinel-tlsprobe@v0.1.0"
)


def _parse_modules(value: str) -> Set[str]:
    names = [part.strip() for part in value.split(",") if part.strip()]
    unknown = [name for name in names if name not in _MODULE_NAMES]
    if unknown or not names:
        raise click.UsageError(
            f"Unknown module: {', '.join(unknown) or value!r}. "
            f"Choose from {', '.join(_MODULE_NAMES)}."
        )
    return set(names)


def _pq_config_or_exit(pq_scanner, config_path: str):
    """Run the pq config scan on an explicit config; a parse error exits 2."""
    try:
        return pq_scanner.scan_config(Path(config_path))
    except ValueError as exc:
        click.echo(str(exc), err=True)
        sys.exit(2)


def _discover_configs(pq_scanner) -> list:
    """Scan every existing known agent or MCP config; unparsable ones are skipped."""
    from sentinel.pq.configscan import known_config_paths

    appdata = os.environ.get("APPDATA")
    candidates = known_config_paths(
        Path.home(), Path.cwd(), platform.system(), Path(appdata) if appdata else None
    )
    found = []
    for path in candidates:
        if not path.is_file():
            continue
        try:
            found.append(pq_scanner.scan_config(path))
        except ValueError as exc:
            click.echo(f"Skipped {exc}", err=True)
        except OSError:
            click.echo(f"Skipped {path}: could not be read", err=True)
    return found


def _write_side_outputs(
    results,
    sarif_path: Optional[str],
    cbom_path: Optional[str],
    scan_time: datetime,
    sarif_anchor: Optional[str] = None,
) -> None:
    if sarif_path:
        Path(sarif_path).write_text(
            sarif_report.render_sarif_string(
                results, scan_time=scan_time, sarif_anchor=sarif_anchor
            )
        )
        click.echo(f"SARIF written to: {sarif_path}", err=True)
    if cbom_path:
        from sentinel.report.cbom import render_cbom_string

        pq_results = [r for r in results if r.module == "pq"]
        Path(cbom_path).write_text(render_cbom_string(pq_results, scan_time))
        click.echo(f"CBOM written to: {cbom_path}", err=True)


@cli.command()
@click.option("--config", "config_path", default=None, type=click.Path())
@click.option("--endpoint", "--target", "endpoint", default=None)
@click.option("--container", "container_target", default=None)
@click.option(
    "--modules",
    "modules_text",
    default=_DEFAULT_MODULES,
    show_default=True,
    help="Comma list of modules to run: config, probe, container, pq.",
)
@click.option("--format", "fmt", default="terminal", type=_FMT_CHOICES)
@click.option("--output", default=None)
@click.option(
    "--sarif", "sarif_path", default=None, type=click.Path(), help="Also write SARIF here."
)
@click.option(
    "--sarif-anchor",
    "sarif_anchor",
    default="README.md",
    show_default=True,
    type=click.Path(),
    help="Repository file that endpoint findings are anchored to in SARIF.",
)
@click.option(
    "--cbom",
    "cbom_path",
    default=None,
    type=click.Path(),
    help="Also write a CBOM here (needs pq).",
)
@click.option(
    "--discover",
    is_flag=True,
    help="Scan known agent and MCP config locations (needs pq).",
)
@click.option(
    "--pq-policy",
    "pq_policy",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help="Severity policy file for the pq module.",
)
@click.option("--fail-on", default="high")
@click.option("--safe-mode/--no-safe-mode", default=True)
@click.option("--timeout", default=10)
def scan(
    config_path: Optional[str],
    endpoint: Optional[str],
    container_target: Optional[str],
    modules_text: str,
    fmt: str,
    output: Optional[str],
    sarif_path: Optional[str],
    sarif_anchor: str,
    cbom_path: Optional[str],
    discover: bool,
    pq_policy: Optional[str],
    fail_on: str,
    safe_mode: bool,
    timeout: int,
) -> None:
    """Run the selected scanners in one pass."""
    modules = _parse_modules(modules_text)
    if cbom_path and "pq" not in modules:
        raise click.UsageError("--cbom requires the pq module (add it to --modules).")
    if discover and "pq" not in modules:
        raise click.UsageError("--discover requires the pq module (add it to --modules).")

    policy = None
    if pq_policy:
        from sentinel.pq.classify import SeverityPolicy

        try:
            policy = SeverityPolicy.load(Path(pq_policy))
        except ValueError as exc:
            raise click.UsageError(f"Invalid --pq-policy: {exc}")

    run_config = bool(config_path) and "config" in modules
    run_pq_config = bool(config_path) and "pq" in modules
    run_probe = bool(endpoint) and "probe" in modules
    run_pq_endpoint = bool(endpoint) and "pq" in modules
    run_container = bool(container_target) and "container" in modules
    run_discover = discover
    if not (
        run_config or run_pq_config or run_probe or run_pq_endpoint or run_container
        or run_discover
    ):
        click.echo("No targets specified. Use --config, --endpoint, or --container.", err=True)
        sys.exit(2)

    scan_time = datetime.now(timezone.utc)
    results = []

    pq_scanner = None
    if "pq" in modules and (run_pq_config or run_pq_endpoint or run_discover):
        from sentinel.pq import PqScanner
        from sentinel.pq.tlsprobe import BackendUnavailable

        pq_scanner = PqScanner(policy=policy)
        if run_pq_endpoint:
            try:
                pq_scanner.require_backend()
            except BackendUnavailable as exc:
                click.echo(f"{exc}\nInstall the helper with: {_HELPER_INSTALL}", err=True)
                sys.exit(2)

    if run_discover:
        results.extend(_discover_configs(pq_scanner))

    skip_paths = None
    if run_pq_config:
        pq_config_result = _pq_config_or_exit(pq_scanner, config_path)
        results.append(pq_config_result)
        if run_config:
            from sentinel.pq.configscan import pq_covered_paths

            skip_paths = pq_covered_paths(pq_config_result)

    if run_config:
        results.append(_scan_config_or_exit(config_path, skip_paths))

    if run_probe:
        from sentinel.modules.probe import ProbeScanner

        scanner_p = ProbeScanner(safe_mode=safe_mode)
        results.append(scanner_p.scan(endpoint, timeout=timeout))

    if run_pq_endpoint:
        results.append(pq_scanner.scan_endpoint(endpoint, timeout=timeout))

    if run_container:
        from sentinel.modules.container import ContainerScanner

        scanner_c = ContainerScanner()
        results.append(scanner_c.scan(container_target))

    _write_output(results, fmt, output, scan_time, sarif_anchor)
    _write_side_outputs(results, sarif_path, cbom_path, scan_time, sarif_anchor)

    if _should_fail(results, fail_on):
        sys.exit(1)


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
