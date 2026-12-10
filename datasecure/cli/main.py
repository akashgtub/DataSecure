"""Typer CLI interface for DataSecure."""

from pathlib import Path
from typing import Optional
import typer

from datasecure import __version__
from datasecure.cli.formatters import format_finding, print_banner, print_summary
from datasecure.configuration.loader import load_config
from datasecure.core.engine import ScanEngine
from datasecure.core.exceptions import DataSecureError
from datasecure.core.models import Severity
from datasecure.reporting import load_scan_result_from_json, write_report

app = typer.Typer(
    name="datasecure",
    help="DataSecure: AI Security Scanning Tool for code, datasets, models, and LLM configs.",
    add_completion=False,
)


@app.command()
def version() -> None:
    """Show the DataSecure version."""
    typer.echo(f"DataSecure version: {__version__}")


@app.command()
def scan(
    target: str = typer.Argument(".", help="Target directory or file to scan"),
    dataset: Optional[str] = typer.Option(None, "--dataset", "-d", help="Scan a specific dataset file"),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Scan a specific model file or directory"),
    llm: bool = typer.Option(False, "--llm", help="Run LLM configuration and active safety checks"),
    endpoint: Optional[str] = typer.Option(
        None,
        "--endpoint",
        help="LLM HTTP/HTTPS endpoint URL for non-destructive active safety probing",
    ),
    config: Optional[str] = typer.Option(None, "--config", "-c", help="Path to custom config YAML"),
    fail_on: Optional[str] = typer.Option(
        None,
        "--fail-on",
        help="Minimum severity level to trigger non-zero exit code: critical, high, medium, low, info",
    ),
    format: str = typer.Option("console", "--format", "-f", help="Output format: console, json, or html"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write report output to file path"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress banner and non-essential output"),
) -> None:
    """Scan an AI/ML project, dataset, model, or LLM endpoint for security risks."""
    format_lower = format.strip().lower()
    if format_lower not in {"console", "json", "html"}:
        typer.secho(
            f"Unsupported format '{format}'. Supported formats: console, json, html",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    # Keep stdout clean when emitting structured JSON/HTML directly to stdout
    stdout_structured = format_lower in {"json", "html"} and output is None
    suppress_console = quiet or stdout_structured

    if not suppress_console:
        print_banner()

    target_path = Path(dataset or model or target).resolve()
    if not target_path.exists():
        typer.secho(f"Error: Target path does not exist: {target_path}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    # Load configuration
    try:
        cfg = load_config(
            config_path=Path(config) if config else None,
            base_dir=target_path if target_path.is_dir() else target_path.parent,
        )
    except Exception as e:
        typer.secho(f"Configuration error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    # Determine failure threshold
    threshold_str = fail_on or (cfg.fail_on_severity.value if cfg.fail_on_severity else "HIGH")
    try:
        threshold = Severity.from_string(threshold_str)
    except ValueError:
        typer.secho(f"Invalid --fail-on value: {threshold_str}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    if llm or endpoint:
        cfg.llm.enabled = True
    if endpoint:
        cfg.llm.endpoint_url = endpoint

    category: Optional[str] = None
    if dataset:
        mode_label = "Specific Dataset Scanner"
        category = "dataset"
    elif model:
        mode_label = "Specific Model Scanner"
        category = "model"
    elif llm or endpoint:
        mode_label = "LLM Safety Scanner"
        category = "llm"
    else:
        mode_label = "Full Project Scanner"

    if not suppress_console:
        typer.echo(f"[*] Scanning target: {target_path}")
        typer.echo(f"[*] Mode: {mode_label}")

    engine = ScanEngine()
    result = engine.scan_path(target_path, cfg, category=category)
    findings = result.findings

    if not suppress_console:
        for f in findings:
            typer.echo(format_finding(f))
            typer.echo("-" * 40)
        print_summary(result)

    if format_lower in {"json", "html"}:
        rendered = write_report(result, format_lower, Path(output) if output else None)
        if output is None:
            typer.echo(rendered)
        elif not quiet:
            typer.echo(f"[*] {format_lower.upper()} report written to: {output}")
    elif output is not None:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [format_finding(f) + "\n" + "-" * 40 for f in findings]
        lines.append(
            f"Target: {result.project_path} | Scanned: {result.summary.scanned_targets} | "
            f"Findings: {result.summary.total_findings}"
        )
        out_path.write_text("\n".join(lines), encoding="utf-8")
        if not quiet:
            typer.echo(f"[*] Console report written to: {output}")

    # Check exit code based on threshold
    has_exceeding_findings = any(f.severity.meets_or_exceeds(threshold) for f in findings)
    if has_exceeding_findings:
        raise typer.Exit(code=1)

    raise typer.Exit(code=0)


@app.command()
def report(
    format: str = typer.Option("json", "--format", "-f", help="Report format: json or html"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output file path"),
    input: Optional[str] = typer.Option(
        None,
        "--input",
        "-i",
        help="Path to a previously saved JSON scan report to convert/export",
    ),
    target: str = typer.Option(".", "--target", "-t", help="Target directory or file to scan when --input is omitted"),
    config: Optional[str] = typer.Option(None, "--config", "-c", help="Path to custom config YAML"),
) -> None:
    """Generate or export security reports from previous scan results or a fresh scan."""
    format_lower = format.strip().lower()
    if format_lower not in {"json", "html"}:
        typer.secho(f"Unsupported format '{format}'. Supported formats: json, html", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    if input is not None:
        try:
            result = load_scan_result_from_json(Path(input))
        except DataSecureError as e:
            typer.secho(f"Report error: {e}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2)
    else:
        target_path = Path(target).resolve()
        if not target_path.exists():
            typer.secho(f"Error: Target path does not exist: {target_path}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2)
        try:
            cfg = load_config(
                config_path=Path(config) if config else None,
                base_dir=target_path if target_path.is_dir() else target_path.parent,
            )
        except Exception as e:
            typer.secho(f"Configuration error: {e}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2)
        result = ScanEngine().scan_path(target_path, cfg)

    rendered = write_report(result, format_lower, Path(output) if output else None)
    if output is not None:
        typer.echo(f"DataSecure {format_lower.upper()} report written to: {output}")
    else:
        typer.echo(rendered)

    raise typer.Exit(code=0)


if __name__ == "__main__":
    app()
