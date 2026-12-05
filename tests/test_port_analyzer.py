
from pathlib import Path

from soc_pcap_analyzer.modules.ports.analyzer import PortAnalyzer


def test_port_analyzer():

    capture = Path("datasets/dns.cap")

    assert capture.exists(), "DNS sample capture is missing"

    analyzer = PortAnalyzer()

    result = analyzer.analyze(str(capture))

    # Verify packet statistics
    assert result["total_udp_packets"] == 38
    assert result["total_tcp_packets"] == 0
    assert result["total_transport_packets"] == 38

    # Verify port analysis
    assert result["unique_observed_ports"] > 0
    assert isinstance(result["ports"], list)
    assert isinstance(result["port_counts"], dict)

    # Verify service statistics
    assert isinstance(result["service_counts"], dict)
    assert isinstance(result["protocol_counts"], dict)

    # Verify individual port records
    for port in result["ports"]:
        assert port["protocol"] in ("TCP", "UDP")
        assert 0 <= port["port"] <= 65535
        assert port["packets"] > 0
        assert port["bytes"] > 0
        assert "service" in port
