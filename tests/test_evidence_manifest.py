
import json

from soc_pcap_analyzer.core.evidence_manager import EvidenceManager
from soc_pcap_analyzer.core.evidence_manifest import (
    EvidenceManifestExporter,
)


def create_case_with_evidence(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")

    case = manager.create_case(
        "Network Investigation",
        "Security Analyst",
        "Manifest export test",
    )

    pcap = tmp_path / "sample.pcap"
    pcap.write_bytes(b"sample PCAP evidence")

    evidence = manager.register_evidence(
        case["case_id"],
        pcap,
        "Security Analyst",
    )

    manager.add_custody_event(
        evidence["evidence_id"],
        "examined",
        "Second Analyst",
        "Initial forensic examination",
    )

    return manager, case, evidence


def test_export_case_manifest(tmp_path):
    manager, case, evidence = create_case_with_evidence(tmp_path)

    exporter = EvidenceManifestExporter(manager)

    output = tmp_path / "reports" / "case_manifest.json"

    result = exporter.export_case_manifest(
        case["case_id"],
        output,
    )

    assert output.is_file()
    assert result["evidence_count"] == 1

    manifest = json.loads(output.read_text(encoding="utf-8"))

    assert manifest["payload"]["case"]["case_id"] == case["case_id"]
    assert manifest["payload"]["evidence"][0]["metadata"]["evidence_id"] == evidence["evidence_id"]


def test_verify_valid_manifest(tmp_path):
    manager, case, _ = create_case_with_evidence(tmp_path)

    exporter = EvidenceManifestExporter(manager)

    output = tmp_path / "manifest.json"

    exporter.export_case_manifest(case["case_id"], output)

    result = exporter.verify_manifest(output)

    assert result["status"] == "verified"
    assert result["integrity_verified"] is True


def test_detect_modified_manifest(tmp_path):
    manager, case, _ = create_case_with_evidence(tmp_path)

    exporter = EvidenceManifestExporter(manager)

    output = tmp_path / "manifest.json"

    exporter.export_case_manifest(case["case_id"], output)

    manifest = json.loads(output.read_text(encoding="utf-8"))
    manifest["payload"]["case"]["case_name"] = "Modified Case"

    output.write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )

    result = exporter.verify_manifest(output)

    assert result["status"] == "modified"
    assert result["integrity_verified"] is False


def test_export_nonexistent_case_rejected(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    exporter = EvidenceManifestExporter(manager)

    try:
        exporter.export_case_manifest(
            "CASE-INVALID",
            tmp_path / "manifest.json",
        )
        assert False, "Expected ValueError"
    except ValueError:
        pass


def test_manifest_contains_custody_history(tmp_path):
    manager, case, _ = create_case_with_evidence(tmp_path)

    exporter = EvidenceManifestExporter(manager)

    output = tmp_path / "manifest.json"

    exporter.export_case_manifest(case["case_id"], output)

    manifest = json.loads(output.read_text(encoding="utf-8"))

    events = manifest["payload"]["evidence"][0]["custody_events"]

    assert len(events) == 2
    assert events[0]["action"] == "registered"
    assert events[1]["action"] == "examined"
