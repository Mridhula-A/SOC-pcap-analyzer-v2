
import json

import pytest

from soc_pcap_analyzer.modules.reporting import ReportGenerator


@pytest.fixture
def generator():
    return ReportGenerator()


@pytest.fixture
def sample_analysis():
    return {
        "pcap_file": "datasets/dns.cap",
        "total_packets": 100,
        "total_alerts": 2,
        "alerts": [
            {
                "rule_id": "TD-001",
                "severity": "HIGH",
                "title": "Possible Port Scan",
                "description": "Multiple destination ports contacted.",
                "evidence": {"unique_destination_ports": 20},
                "mitre_attack": {
                    "status": "mapped",
                    "techniques": [
                        {
                            "technique_id": "T1046",
                            "name": "Network Service Discovery",
                            "tactics": ["Discovery"],
                        }
                    ],
                },
            },
            {
                "rule_id": "TD-008",
                "severity": "CRITICAL",
                "title": "Known Malicious IP Indicator",
                "description": "Known malicious IP observed.",
                "evidence": {"ip_address": "192.0.2.10"},
                "mitre_attack": {
                    "status": "not_applicable",
                    "techniques": [],
                },
            },
        ],
    }


def test_report_generator_import():
    assert ReportGenerator is not None


def test_build_report(generator, sample_analysis):
    report = generator.build_report(sample_analysis)

    assert report["report_type"] == "SOC PCAP Investigation Report"
    assert report["summary"]["total_packets"] == 100
    assert report["summary"]["total_alerts"] == 2


def test_severity_summary(generator, sample_analysis):
    report = generator.build_report(sample_analysis)

    counts = report["summary"]["severity_counts"]

    assert counts["HIGH"] == 1
    assert counts["CRITICAL"] == 1
    assert counts["MEDIUM"] == 0
    assert counts["LOW"] == 0


def test_mitre_summary(generator, sample_analysis):
    report = generator.build_report(sample_analysis)

    mitre = report["summary"]["mitre_attack"]

    assert mitre["mapped_alerts"] == 1
    assert mitre["not_applicable_alerts"] == 1
    assert mitre["unmapped_alerts"] == 0
    assert "T1046" in mitre["techniques"]


def test_build_report_rejects_invalid_input(generator):
    with pytest.raises(ValueError):
        generator.build_report("invalid")


def test_build_report_requires_alerts_list(generator):
    with pytest.raises(ValueError):
        generator.build_report({"total_packets": 10})


def test_build_report_rejects_invalid_alert(generator):
    with pytest.raises(ValueError):
        generator.build_report({"alerts": ["invalid"]})


def test_json_report_generation(
    generator,
    sample_analysis,
    tmp_path,
):
    output = tmp_path / "reports" / "report.json"

    result = generator.generate_json_report(
        sample_analysis,
        output,
    )

    assert result["status"] == "success"
    assert output.exists()

    report = json.loads(output.read_text(encoding="utf-8"))

    assert report["summary"]["total_alerts"] == 2
    assert report["alerts"][0]["rule_id"] == "TD-001"


def test_html_report_generation(
    generator,
    sample_analysis,
    tmp_path,
):
    output = tmp_path / "reports" / "report.html"

    result = generator.generate_html_report(
        sample_analysis,
        output,
    )

    assert result["status"] == "success"
    assert output.exists()

    content = output.read_text(encoding="utf-8")

    assert "SOC PCAP Investigation Report" in content
    assert "Possible Port Scan" in content
    assert "T1046" in content
    assert "CRITICAL" in content


def test_missing_pcap_metadata(generator):
    analysis = {
        "pcap_file": "missing.pcap",
        "total_packets": 0,
        "alerts": [],
    }

    report = generator.build_report(analysis)

    assert report["pcap_metadata"]["exists"] is False
    assert report["pcap_metadata"]["sha256"] is None


def test_no_evidence_manifest(generator, sample_analysis):
    report = generator.build_report(sample_analysis)

    assert report["evidence_manifest"]["provided"] is False
    assert report["evidence_manifest"]["evidence_count"] == 0


def test_empty_alert_report(generator):
    report = generator.build_report({
        "total_packets": 0,
        "alerts": [],
    })

    assert report["summary"]["total_alerts"] == 0
    assert report["summary"]["severity_counts"]["HIGH"] == 0
    assert report["summary"]["mitre_attack"]["mapped_alerts"] == 0


def test_alert_evidence_preserved(generator, sample_analysis):
    report = generator.build_report(sample_analysis)

    assert (
        report["alerts"][0]["evidence"]["unique_destination_ports"]
        == 20
    )
