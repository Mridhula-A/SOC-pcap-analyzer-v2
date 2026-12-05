
from scapy.all import Ether, IP, TCP, Raw, wrpcap

from soc_pcap_analyzer.modules.tls.analyzer import TLSAnalyzer


def test_tls_analyzer_with_non_tls_capture(tmp_path):

    capture = tmp_path / "non_tls.pcap"

    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=50000, dport=80)
        / Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )

    wrpcap(str(capture), [packet])

    result = TLSAnalyzer().analyze(str(capture))

    assert result["total_tls_records"] == 0
    assert result["total_client_hellos"] == 0
    assert result["total_server_hellos"] == 0
    assert result["client_hellos"] == []
    assert result["server_hellos"] == []


def test_tls_analyzer_with_empty_capture(tmp_path):

    capture = tmp_path / "empty.pcap"

    wrpcap(str(capture), [])

    result = TLSAnalyzer().analyze(str(capture))

    assert result["total_tls_records"] == 0
    assert result["total_client_hellos"] == 0
    assert result["total_server_hellos"] == 0
    assert result["tls_version_counts"] == {}
    assert result["server_name_counts"] == {}

