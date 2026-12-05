
from pathlib import Path

from soc_pcap_analyzer.modules.flows.analyzer import FlowAnalyzer


def test_flow_analyzer():

    capture = Path("datasets/dns.cap")

    assert capture.exists(), "DNS sample capture is missing"

    analyzer = FlowAnalyzer()

    result = analyzer.analyze(str(capture))

    # Verify summary fields
    assert result["total_flows"] > 0
    assert result["total_udp_packets"] == 38
    assert result["total_tcp_packets"] == 0
    assert result["total_packets_analyzed"] == 38

    # Verify flow statistics
    assert result["udp_flows"] > 0
    assert result["tcp_flows"] == 0

    # Verify flow records
    assert isinstance(result["flows"], list)

    for flow in result["flows"]:
        assert flow["protocol"] in ("TCP", "UDP")
        assert flow["total_packets"] > 0
        assert flow["total_bytes"] > 0
        assert flow["duration_seconds"] >= 0
        assert "source_ip" in flow
        assert "destination_ip" in flow
