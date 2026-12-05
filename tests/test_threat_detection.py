
from scapy.all import Ether, IP, TCP, wrpcap

from soc_pcap_analyzer.modules.threat_detection.analyzer import (
    ThreatDetectionAnalyzer,
)
from soc_pcap_analyzer.modules.threat_detection import rules


def test_detects_possible_port_scan(tmp_path):
    pcap_file = tmp_path / "port_scan.pcap"

    packets = []

    # Simulate one source contacting 20 different TCP ports.
    for port in range(1, 21):
        packet = (
            Ether()
            / IP(src="192.168.1.100", dst="192.168.1.10")
            / TCP(sport=50000 + port, dport=port, flags="S")
        )
        packets.append(packet)

    wrpcap(str(pcap_file), packets)

    original_threshold = rules.PORT_SCAN_UNIQUE_PORTS
    rules.PORT_SCAN_UNIQUE_PORTS = 15

    try:
        result = ThreatDetectionAnalyzer().analyze(pcap_file)

        assert result["total_packets"] == 20
        assert result["total_alerts"] >= 1

        alerts = result["alerts"]
        assert any(
            alert["rule_id"] == "TD-001"
            for alert in alerts
        )

    finally:
        rules.PORT_SCAN_UNIQUE_PORTS = original_threshold


def test_clean_capture_has_no_alerts(tmp_path):
    pcap_file = tmp_path / "clean.pcap"

    packets = [
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=50000, dport=443, flags="A")
    ]

    wrpcap(str(pcap_file), packets)

    result = ThreatDetectionAnalyzer().analyze(pcap_file)

    assert result["total_packets"] == 1
    assert result["total_alerts"] == 0


def test_analyzer_can_be_reused(tmp_path):
    pcap_file = tmp_path / "reuse.pcap"

    packets = [
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=50000, dport=443, flags="A")
    ]

    wrpcap(str(pcap_file), packets)

    analyzer = ThreatDetectionAnalyzer()

    first_result = analyzer.analyze(pcap_file)
    second_result = analyzer.analyze(pcap_file)

    assert first_result["total_alerts"] == 0
    assert second_result["total_alerts"] == 0
