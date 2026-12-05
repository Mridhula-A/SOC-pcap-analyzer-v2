
import pytest

from soc_pcap_analyzer.modules.mitre_attack import MitreAttackMapper


@pytest.fixture
def mapper():
    return MitreAttackMapper()


def test_mapper_import():
    assert MitreAttackMapper is not None


def test_list_techniques(mapper):
    techniques = mapper.list_techniques()

    assert len(techniques) == 6
    assert "T1046" in [
        item["technique_id"] for item in techniques
    ]


def test_list_mappings(mapper):
    assert len(mapper.list_mappings()) == 9


def test_get_existing_technique(mapper):
    technique = mapper.get_technique("T1046")

    assert technique["name"] == "Network Service Discovery"


def test_get_unknown_technique(mapper):
    assert mapper.get_technique("T9999") is None


def test_get_existing_rule_mapping(mapper):
    mapping = mapper.get_rule_mapping("TD-001")

    assert mapping["rule_id"] == "TD-001"
    assert mapping["techniques"] == ["T1046"]
    assert mapping["confidence"] == "high"


def test_get_unknown_rule_mapping(mapper):
    assert mapper.get_rule_mapping("TD-999") is None


def test_map_alert_with_technique(mapper):
    alert = {
        "rule_id": "TD-001",
        "severity": "high",
        "description": "Possible port scan",
    }

    result = mapper.map_alert(alert)

    assert result["mitre_attack"]["status"] == "mapped"
    assert result["mitre_attack"]["techniques"][0]["technique_id"] == "T1046"


def test_map_alert_not_applicable(mapper):
    alert = {"rule_id": "TD-008"}

    result = mapper.map_alert(alert)

    assert result["mitre_attack"]["status"] == "not_applicable"
    assert result["mitre_attack"]["techniques"] == []


def test_map_unknown_rule_alert(mapper):
    alert = {"rule_id": "TD-999"}

    result = mapper.map_alert(alert)

    assert result["mitre_attack"]["status"] == "unmapped"


def test_map_alert_rejects_invalid_input(mapper):
    with pytest.raises(ValueError):
        mapper.map_alert("invalid")


def test_map_alert_rejects_missing_rule_id(mapper):
    with pytest.raises(ValueError):
        mapper.map_alert({"severity": "high"})


def test_map_multiple_alerts(mapper):
    alerts = [
        {"rule_id": "TD-001"},
        {"rule_id": "TD-008"},
        {"rule_id": "TD-999"},
    ]

    results = mapper.map_alerts(alerts)

    assert len(results) == 3
    assert results[0]["mitre_attack"]["status"] == "mapped"
    assert results[1]["mitre_attack"]["status"] == "not_applicable"
    assert results[2]["mitre_attack"]["status"] == "unmapped"


def test_map_analysis_summary(mapper):
    analysis = {
        "alerts": [
            {"rule_id": "TD-001"},
            {"rule_id": "TD-008"},
            {"rule_id": "TD-999"},
        ],
        "total_packets": 100,
    }

    result = mapper.map_analysis(analysis)

    summary = result["mitre_attack_summary"]

    assert summary["total_alerts"] == 3
    assert summary["mapped_alerts"] == 1
    assert summary["not_applicable_alerts"] == 1
    assert summary["unmapped_alerts"] == 1


def test_map_analysis_rejects_invalid_input(mapper):
    with pytest.raises(ValueError):
        mapper.map_analysis("invalid")


def test_map_analysis_requires_alerts_list(mapper):
    with pytest.raises(ValueError):
        mapper.map_analysis({"total_packets": 100})


def test_map_alert_does_not_modify_original(mapper):
    alert = {"rule_id": "TD-001"}

    mapper.map_alert(alert)

    assert "mitre_attack" not in alert


def test_mapping_returns_independent_data(mapper):
    mapping = mapper.get_rule_mapping("TD-001")
    mapping["techniques"].clear()

    original = mapper.get_rule_mapping("TD-001")

    assert original["techniques"] == ["T1046"]
