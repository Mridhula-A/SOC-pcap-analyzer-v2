"""Command-line interface for SOC PCAP Analyzer."""

from pathlib import Path
import json

import typer
from rich import print

from .core.pcap_forensics import analyze_capture
from .core.evidence import sha256_file
from .core.evidence_manager import EvidenceManager
from .core.evidence_manifest import EvidenceManifestExporter
from .modules.threat_detection.analyzer import ThreatDetectionAnalyzer
from .modules.reporting.generator import ReportGenerator
from .modules.threat_intelligence.manager import ThreatIntelligenceManager


app = typer.Typer(
    help="SOC PCAP Analyzer - Advanced Network Threat Intelligence & Investigation Toolkit",
    no_args_is_help=True,
)
report_app = typer.Typer(help="Generate investigation reports.", no_args_is_help=True)
case_app = typer.Typer(help="Manage investigation cases.", no_args_is_help=True)
evidence_app = typer.Typer(help="Manage digital evidence.", no_args_is_help=True)

app.add_typer(report_app, name="report")
app.add_typer(case_app, name="case")
app.add_typer(evidence_app, name="evidence")


def output_json(data):
    print(json.dumps(data, indent=4, default=str))


def get_manager(db: Path):
    return EvidenceManager(db_path=str(db))


@app.command()
def analyze(capture: Path = typer.Argument(..., exists=True, readable=True)):
    """Analyze a PCAP capture file."""
    output_json(analyze_capture(str(capture)))


@app.command()
def hash(file_path: Path = typer.Argument(..., exists=True, readable=True)):
    """Calculate the SHA-256 hash of a file."""
    output_json({"file": str(file_path), "sha256": sha256_file(str(file_path))})


@app.command()
def intel(indicator: str = typer.Argument(..., help="IP address, domain, or URL")):
    """Look up an indicator using threat intelligence providers."""
    try:
        result = ThreatIntelligenceManager().lookup(indicator)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    output_json(result)


@report_app.command("generate")
def generate_report(
    capture: Path = typer.Argument(..., exists=True, readable=True),
    format: str = typer.Option("json", "--format", help="Report format: json or html"),
    output: Path = typer.Option(None, "--output", "-o", help="Output report path"),
    manifest: Path = typer.Option(None, "--manifest", help="Evidence manifest path"),
):
    """Generate a PCAP investigation report."""
    if format.lower() not in ("json", "html"):
        raise typer.BadParameter("Format must be json or html.")

    analysis_result = ThreatDetectionAnalyzer().analyze(str(capture))
    generator = ReportGenerator()
    extension = "json" if format.lower() == "json" else "html"
    output_path = output or Path("reports") / f"{capture.stem}_report.{extension}"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path = str(manifest) if manifest else None

    if format.lower() == "json":
        result = generator.generate_json_report(
            analysis_result,
            str(output_path),
            evidence_manifest_path=manifest_path,
        )
    else:
        result = generator.generate_html_report(
            analysis_result,
            str(output_path),
            evidence_manifest_path=manifest_path,
        )

    print(f"[green]Report generated:[/green] {output_path}")
    if result is not None:
        output_json(result)


@case_app.command("create")
def create_case(
    name: str = typer.Argument(..., help="Investigation case name"),
    examiner: str = typer.Option(..., "--examiner", help="Examiner name"),
    description: str = typer.Option("", "--description", "-d"),
    db: Path = typer.Option(Path("evidence.db"), "--db"),
):
    """Create an investigation case."""
    result = get_manager(db).create_case(
        case_name=name,
        examiner=examiner,
        description=description,
    )
    output_json(result)


@case_app.command("list")
def list_cases(db: Path = typer.Option(Path("evidence.db"), "--db")):
    """List investigation cases."""
    output_json(get_manager(db).list_cases())


@case_app.command("show")
def show_case(
    case_id: str = typer.Argument(...),
    db: Path = typer.Option(Path("evidence.db"), "--db"),
):
    """Show investigation case details."""
    result = get_manager(db).get_case(case_id)
    if result is None:
        typer.echo("Case not found", err=True)
        raise typer.Exit(code=1)
    output_json(result)


@evidence_app.command("register")
def register_evidence(
    case_id: str = typer.Argument(...),
    file_path: Path = typer.Argument(..., exists=True, readable=True),
    registered_by: str = typer.Option(..., "--registered-by"),
    db: Path = typer.Option(Path("evidence.db"), "--db"),
):
    """Register a file as evidence."""
    result = get_manager(db).register_evidence(
        case_id=case_id,
        file_path=str(file_path),
        registered_by=registered_by,
    )
    output_json(result)


@evidence_app.command("verify")
def verify_evidence(
    evidence_id: str = typer.Argument(...),
    db: Path = typer.Option(Path("evidence.db"), "--db"),
):
    """Verify evidence file integrity."""
    output_json(get_manager(db).verify_evidence(evidence_id))


@evidence_app.command("history")
def evidence_history(
    evidence_id: str = typer.Argument(...),
    db: Path = typer.Option(Path("evidence.db"), "--db"),
):
    """Show evidence chain-of-custody history."""
    output_json(get_manager(db).list_custody_events(evidence_id))


@evidence_app.command("verify-chain")
def verify_chain(
    evidence_id: str = typer.Argument(...),
    db: Path = typer.Option(Path("evidence.db"), "--db"),
):
    """Verify the chain of custody for an evidence item."""
    output_json(get_manager(db).verify_custody_chain(evidence_id))


@evidence_app.command("export")
def export_evidence_manifest(
    case_id: str = typer.Argument(...),
    output_argument: Path = typer.Argument(Path("reports/evidence_manifest.json")),
    output_option: Path = typer.Option(None, "--output", "-o"),
    db: Path = typer.Option(Path("evidence.db"), "--db"),
):
    """Export an investigation evidence manifest."""
    output_path = output_option or output_argument
    output_path.parent.mkdir(parents=True, exist_ok=True)
    manager = get_manager(db)
    exporter = EvidenceManifestExporter(manager)
    output_json(exporter.export_case_manifest(case_id, str(output_path)))


@app.command()
def verify_manifest(
    manifest: Path = typer.Argument(..., exists=True, readable=True),
):
    """Verify an exported evidence manifest."""
    manager = get_manager(Path("evidence.db"))
    output_json(EvidenceManifestExporter(manager).verify_manifest(str(manifest)))


if __name__ == "__main__":
    app()
