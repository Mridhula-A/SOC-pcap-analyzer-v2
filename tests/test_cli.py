
import json
from unittest.mock import patch

from typer.testing import CliRunner

from soc_pcap_analyzer.cli import app
from soc_pcap_analyzer.core.evidence_manager import EvidenceManager


runner = CliRunner()


# --------------------------------------------------
# CLI HELP TESTS
# --------------------------------------------------

def test_cli_help():
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "analyze" in result.output
    assert "hash" in result.output
    assert "intel" in result.output
    assert "case" in result.output
    assert "evidence" in result.output


def test_cli_case_help():
    result = runner.invoke(app, ["case", "--help"])

    assert result.exit_code == 0
    assert "create" in result.output
    assert "list" in result.output
    assert "show" in result.output


def test_cli_evidence_help():
    result = runner.invoke(app, ["evidence", "--help"])

    assert result.exit_code == 0
    assert "register" in result.output
    assert "verify" in result.output
    assert "history" in result.output
    assert "verify-chain" in result.output
    assert "export" in result.output


# --------------------------------------------------
# CASE MANAGEMENT TESTS
# --------------------------------------------------

def test_cli_case_create(tmp_path):
    db = tmp_path / "evidence.db"

    result = runner.invoke(
        app,
        [
            "case",
            "create",
            "Investigation-001",
            "--examiner",
            "Test Examiner",
            "--description",
            "CLI integration test",
            "--db",
            str(db),
        ],
    )

    assert result.exit_code == 0
    assert "Investigation-001" in result.output
    assert db.exists()


def test_cli_case_list(tmp_path):
    db = tmp_path / "evidence.db"

    manager = EvidenceManager(db_path=str(db))
    manager.create_case(
        case_name="Case-List-Test",
        examiner="Test Examiner",
    )

    result = runner.invoke(
        app,
        ["case", "list", "--db", str(db)],
    )

    assert result.exit_code == 0
    assert "Case-List-Test" in result.output


def test_cli_case_show(tmp_path):
    db = tmp_path / "evidence.db"

    manager = EvidenceManager(db_path=str(db))
    case = manager.create_case(
        case_name="Case-Show-Test",
        examiner="Test Examiner",
    )

    result = runner.invoke(
        app,
        [
            "case",
            "show",
            case["case_id"],
            "--db",
            str(db),
        ],
    )

    assert result.exit_code == 0
    assert "Case-Show-Test" in result.output


def test_cli_case_show_missing_case(tmp_path):
    db = tmp_path / "evidence.db"

    result = runner.invoke(
        app,
        [
            "case",
            "show",
            "missing-case",
            "--db",
            str(db),
        ],
    )

    assert result.exit_code == 1
    assert "Case not found" in result.output


# --------------------------------------------------
# EVIDENCE REGISTRATION TEST
# --------------------------------------------------

def test_cli_evidence_register(tmp_path):
    db = tmp_path / "evidence.db"
    evidence_file = tmp_path / "sample.pcap"

    evidence_file.write_bytes(b"sample PCAP evidence")

    manager = EvidenceManager(db_path=str(db))
    case = manager.create_case(
        case_name="Registration-Test",
        examiner="Test Examiner",
    )

    result = runner.invoke(
        app,
        [
            "evidence",
            "register",
            case["case_id"],
            str(evidence_file),
            "--registered-by",
            "Test Examiner",
            "--db",
            str(db),
        ],
    )

    assert result.exit_code == 0
    assert "evidence_id" in result.output
    assert "sha256" in result.output


# --------------------------------------------------
# EVIDENCE INTEGRITY VERIFICATION TEST
# --------------------------------------------------

def test_cli_evidence_verify(tmp_path):
    db = tmp_path / "evidence.db"
    evidence_file = tmp_path / "sample.pcap"

    evidence_file.write_bytes(b"sample PCAP evidence")

    manager = EvidenceManager(db_path=str(db))
    case = manager.create_case(
        case_name="Verification-Test",
        examiner="Test Examiner",
    )

    evidence = manager.register_evidence(
        case_id=case["case_id"],
        file_path=str(evidence_file),
        registered_by="Test Examiner",
    )

    result = runner.invoke(
        app,
        [
            "evidence",
            "verify",
            evidence["evidence_id"],
            "--db",
            str(db),
        ],
    )

    assert result.exit_code == 0
    assert "verified" in result.output


# --------------------------------------------------
# CHAIN OF CUSTODY TESTS
# --------------------------------------------------

def test_cli_evidence_history(tmp_path):
    db = tmp_path / "evidence.db"
    evidence_file = tmp_path / "sample.pcap"

    evidence_file.write_bytes(b"sample PCAP evidence")

    manager = EvidenceManager(db_path=str(db))
    case = manager.create_case(
        case_name="History-Test",
        examiner="Test Examiner",
    )

    evidence = manager.register_evidence(
        case_id=case["case_id"],
        file_path=str(evidence_file),
        registered_by="Test Examiner",
    )

    result = runner.invoke(
        app,
        [
            "evidence",
            "history",
            evidence["evidence_id"],
            "--db",
            str(db),
        ],
    )

    assert result.exit_code == 0
    assert "registered" in result.output


def test_cli_evidence_verify_chain(tmp_path):
    db = tmp_path / "evidence.db"
    evidence_file = tmp_path / "sample.pcap"

    evidence_file.write_bytes(b"sample PCAP evidence")

    manager = EvidenceManager(db_path=str(db))
    case = manager.create_case(
        case_name="Chain-Test",
        examiner="Test Examiner",
    )

    evidence = manager.register_evidence(
        case_id=case["case_id"],
        file_path=str(evidence_file),
        registered_by="Test Examiner",
    )

    result = runner.invoke(
        app,
        [
            "evidence",
            "verify-chain",
            evidence["evidence_id"],
            "--db",
            str(db),
        ],
    )

    assert result.exit_code == 0
    assert "verified" in result.output


# --------------------------------------------------
# EVIDENCE MANIFEST EXPORT TEST
# --------------------------------------------------

def test_cli_evidence_export(tmp_path):
    db = tmp_path / "evidence.db"
    evidence_file = tmp_path / "sample.pcap"
    manifest_file = tmp_path / "manifest.json"

    evidence_file.write_bytes(b"sample PCAP evidence")

    manager = EvidenceManager(db_path=str(db))
    case = manager.create_case(
        case_name="Export-Test",
        examiner="Test Examiner",
    )

    manager.register_evidence(
        case_id=case["case_id"],
        file_path=str(evidence_file),
        registered_by="Test Examiner",
    )

    result = runner.invoke(
        app,
        [
            "evidence",
            "export",
            case["case_id"],
            str(manifest_file),
            "--db",
            str(db),
        ],
    )

    assert result.exit_code == 0
    assert manifest_file.exists()

    exported = json.loads(
        manifest_file.read_text(encoding="utf-8")
    )

    assert exported["payload"]["case"]["case_name"] == "Export-Test"
    assert exported["payload"]["evidence_count"] == 1
    assert (
        exported["payload"]["evidence"][0]["integrity"]["status"]
        == "verified"
    )
    assert exported["manifest_sha256"]


# --------------------------------------------------
# THREAT INTELLIGENCE CLI TESTS
# --------------------------------------------------

def test_cli_intel_private_ip():
    result = runner.invoke(
        app,
        ["intel", "192.168.1.10"],
    )

    assert result.exit_code == 0
    assert '"status": "skipped"' in result.output


def test_cli_intel_invalid_indicator():
    result = runner.invoke(
        app,
        ["intel", "invalid domain name"],
    )

    assert result.exit_code != 0
    assert "Invalid IP address or domain name" in result.output


@patch("soc_pcap_analyzer.cli.ThreatIntelligenceManager")
def test_cli_intel_public_ip(mock_manager):
    mock_manager.return_value.lookup.return_value = {
        "indicator": "8.8.8.8",
        "indicator_type": "ip",
        "status": "completed",
        "providers": {},
    }

    result = runner.invoke(
        app,
        ["intel", "8.8.8.8"],
    )

    assert result.exit_code == 0
    assert "8.8.8.8" in result.output

    mock_manager.return_value.lookup.assert_called_once_with(
        "8.8.8.8"
    )
