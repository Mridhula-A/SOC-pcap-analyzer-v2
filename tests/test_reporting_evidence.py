
import json

from soc_pcap_analyzer.core.evidence_manifest import EvidenceManifestExporter
from soc_pcap_analyzer.modules.reporting import ReportGenerator


def test_reporting_with_valid_evidence_manifest(
    tmp_path,
):
    manifest_path = tmp_path / "manifest.json"

    payload = {
        "manifest_version": "1.0",
        "exported_at": "2026-12-04T00:00:00+00:00",
        "case": {
            "case_id": "CASE-001",
            "title": "Network Investigation",
        },
        "evidence_count": 2,
        "evidence": [],
    }

    manifest = {
        "payload": payload,
        "manifest_sha256": (
            EvidenceManifestExporter._calculate_manifest_hash(payload)
        ),
    }

    manifest_path.write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )

    analysis = {
        "pcap_file": "missing.pcap",
        "total_packets": 50,
        "alerts": [],
    }

    report = ReportGenerator().build_report(
        analysis,
        evidence_manifest_path=manifest_path,
    )

    evidence = report["evidence_manifest"]

    assert evidence["provided"] is True
    assert evidence["verification"]["status"] == "verified"
    assert evidence["verification"]["integrity_verified"] is True
    assert evidence["evidence_count"] == 2
    assert evidence["case"]["case_id"] == "CASE-001"


def test_reporting_detects_modified_manifest(tmp_path):
    manifest_path = tmp_path / "manifest.json"

    payload = {
        "manifest_version": "1.0",
        "case": {"case_id": "CASE-002"},
        "evidence_count": 1,
        "evidence": [],
    }

    original_hash = (
        EvidenceManifestExporter._calculate_manifest_hash(payload)
    )

    payload["evidence_count"] = 5

    manifest = {
        "payload": payload,
        "manifest_sha256": original_hash,
    }

    manifest_path.write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )

    analysis = {
        "total_packets": 10,
        "alerts": [],
    }

    report = ReportGenerator().build_report(
        analysis,
        evidence_manifest_path=manifest_path,
    )

    evidence = report["evidence_manifest"]

    assert evidence["verification"]["status"] == "modified"
    assert evidence["verification"]["integrity_verified"] is False


def test_reporting_rejects_missing_manifest(tmp_path):
    analysis = {
        "total_packets": 10,
        "alerts": [],
    }

    missing_manifest = tmp_path / "missing.json"

    try:
        ReportGenerator().build_report(
            analysis,
            evidence_manifest_path=missing_manifest,
        )
        assert False, "Expected FileNotFoundError"
    except FileNotFoundError:
        pass
