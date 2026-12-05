
from scapy.all import Ether, IP, TCP, Raw, wrpcap

from soc_pcap_analyzer.modules.http.analyzer import HTTPAnalyzer


def test_http_analyzer(tmp_path):

    capture = tmp_path / "http_test.pcap"

    request = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: TestBrowser/1.0\r\n"
        b"\r\n"
    )

    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: TestServer\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 12\r\n"
        b"\r\n"
        b"Hello World!"
    )

    packets = [
        Ether() / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=50000, dport=80) / Raw(load=request),

        Ether() / IP(src="93.184.216.34", dst="192.168.1.10")
        / TCP(sport=80, dport=50000) / Raw(load=response),
    ]

    wrpcap(str(capture), packets)

    result = HTTPAnalyzer().analyze(str(capture))

    assert result["total_http_requests"] == 1
    assert result["total_http_responses"] == 1
    assert result["unique_hosts"] == 1

    assert result["requests"][0]["method"] == "GET"
    assert result["requests"][0]["host"] == "example.com"
    assert result["requests"][0]["path"] == "/index.html"

    assert result["responses"][0]["status_code"] == 200
    assert result["responses"][0]["server"] == "TestServer"
