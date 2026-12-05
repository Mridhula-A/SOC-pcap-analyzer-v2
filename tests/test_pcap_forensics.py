from scapy.all import Ether, IP, TCP, wrpcap
from soc_pcap_analyzer.core.pcap_forensics import analyze_capture

def test_analyze_small_pcap(tmp_path):
    capture = tmp_path / "sample.pcap"
    packets = [
        Ether()/IP(src="192.0.2.10", dst="198.51.100.20")/TCP(sport=12345, dport=80),
        Ether()/IP(src="192.0.2.10", dst="198.51.100.20")/TCP(sport=12345, dport=80),
    ]
    wrpcap(str(capture), packets)
    result = analyze_capture(capture)
    assert result["packet_count"] == 2
    assert result["protocol_counts"]["TCP"] == 2
    assert result["top_source_ips"][0]["ip"] == "192.0.2.10"
