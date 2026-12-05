
import sqlite3

import pytest

from soc_pcap_analyzer.core.evidence_manager import EvidenceManager


def create_test_evidence(manager, tmp_path):
    case = manager.create_case("Test Investigation", "Analyst")

    pcap = tmp_path / "sample.pcap"
    pcap.write_bytes(b"sample PCAP evidence")

    evidence = manager.register_evidence(
        case["case_id"],
        pcap,
        "Analyst",
    )

    return evidence, pcap


def test_create_case(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")

    case = manager.create_case(
        "Network Investigation",
        "Security Analyst",
        "Test case",
    )

    assert case["case_id"].startswith("CASE-")
    assert case["case_name"] == "Network Investigation"


def test_get_case(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    created = manager.create_case("Test Case", "Analyst")

    retrieved = manager.get_case(created["case_id"])

    assert retrieved["case_id"] == created["case_id"]


def test_list_cases(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")

    manager.create_case("Case One", "Analyst")
    manager.create_case("Case Two", "Analyst")

    assert len(manager.list_cases()) == 2


def test_get_nonexistent_case(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")

    assert manager.get_case("CASE-INVALID") is None


def test_empty_case_name_rejected(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")

    with pytest.raises(ValueError):
        manager.create_case("", "Analyst")


def test_register_evidence(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    evidence, _ = create_test_evidence(manager, tmp_path)

    assert evidence["evidence_id"].startswith("EVD-")
    assert evidence["filename"] == "sample.pcap"
    assert evidence["file_size"] == len(b"sample PCAP evidence")
    assert len(evidence["sha256"]) == 64


def test_verify_unchanged_evidence(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    evidence, _ = create_test_evidence(manager, tmp_path)

    result = manager.verify_evidence(evidence["evidence_id"])

    assert result["status"] == "verified"
    assert result["integrity_verified"] is True


def test_detect_modified_evidence(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    evidence, pcap = create_test_evidence(manager, tmp_path)

    pcap.write_bytes(b"modified evidence")

    result = manager.verify_evidence(evidence["evidence_id"])

    assert result["status"] == "modified"
    assert result["integrity_verified"] is False


def test_reject_nonexistent_case_for_evidence(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    pcap = tmp_path / "sample.pcap"
    pcap.write_bytes(b"sample evidence")

    with pytest.raises(ValueError):
        manager.register_evidence(
            "CASE-INVALID",
            pcap,
            "Analyst",
        )


def test_get_and_list_evidence(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    evidence, _ = create_test_evidence(manager, tmp_path)

    retrieved = manager.get_evidence(evidence["evidence_id"])

    assert retrieved["sha256"] == evidence["sha256"]
    assert len(manager.list_evidence(evidence["case_id"])) == 1


def test_registration_creates_initial_custody_event(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    evidence, _ = create_test_evidence(manager, tmp_path)

    events = manager.list_custody_events(evidence["evidence_id"])

    assert len(events) == 1
    assert events[0]["action"] == "registered"
    assert events[0]["handled_by"] == "Analyst"


def test_add_custody_event(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    evidence, _ = create_test_evidence(manager, tmp_path)

    event = manager.add_custody_event(
        evidence["evidence_id"],
        "transferred",
        "Investigator B",
        "Transferred for forensic examination",
    )

    assert event["sequence"] == 2
    assert event["action"] == "transferred"
    assert event["handled_by"] == "Investigator B"


def test_custody_events_are_sequential(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    evidence, _ = create_test_evidence(manager, tmp_path)

    manager.add_custody_event(
        evidence["evidence_id"],
        "examined",
        "Analyst B",
    )

    manager.add_custody_event(
        evidence["evidence_id"],
        "archived",
        "Analyst C",
    )

    events = manager.list_custody_events(evidence["evidence_id"])

    assert [event["sequence"] for event in events] == [1, 2, 3]


def test_valid_custody_chain(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    evidence, _ = create_test_evidence(manager, tmp_path)

    manager.add_custody_event(
        evidence["evidence_id"],
        "examined",
        "Analyst B",
    )

    result = manager.verify_custody_chain(evidence["evidence_id"])

    assert result["status"] == "verified"
    assert result["integrity_verified"] is True
    assert result["event_count"] == 2


def test_detect_tampered_custody_event(tmp_path):
    db_path = tmp_path / "evidence.db"
    manager = EvidenceManager(db_path)
    evidence, _ = create_test_evidence(manager, tmp_path)

    manager.add_custody_event(
        evidence["evidence_id"],
        "examined",
        "Analyst B",
    )

    with sqlite3.connect(db_path) as connection:
        connection.execute(
            """
            UPDATE custody_events
            SET notes = ?
            WHERE evidence_id = ? AND sequence = 1
            """,
            ("Tampered audit record", evidence["evidence_id"]),
        )

    result = manager.verify_custody_chain(evidence["evidence_id"])

    assert result["status"] == "invalid"
    assert result["integrity_verified"] is False


def test_reject_empty_custody_action(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")
    evidence, _ = create_test_evidence(manager, tmp_path)

    with pytest.raises(ValueError):
        manager.add_custody_event(
            evidence["evidence_id"],
            "",
            "Analyst B",
        )


def test_reject_unknown_evidence_for_custody(tmp_path):
    manager = EvidenceManager(tmp_path / "evidence.db")

    with pytest.raises(ValueError):
        manager.add_custody_event(
            "EVD-INVALID",
            "examined",
            "Analyst",
        )
