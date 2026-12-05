
from pathlib import Path

from soc_pcap_analyzer.modules.dns.analyzer import DNSAnalyzer


def test_dns_analyzer():

    capture = Path("datasets/dns.cap")

    # Check that the sample PCAP exists
    assert capture.exists(), "DNS sample capture is missing"

    analyzer = DNSAnalyzer()

    result = analyzer.analyze(str(capture))

    # Verify DNS query and response counts
    assert result["total_dns_queries"] == 19
    assert result["total_dns_responses"] == 19

    # Verify unique domains
    assert result["unique_domains"] == 14

    # Verify extracted data structures
    assert isinstance(result["queries"], list)
    assert isinstance(result["responses"], list)

    # Verify query and response statistics
    assert isinstance(result["query_type_counts"], dict)
    assert isinstance(result["response_code_counts"], dict)

    # Verify query records
    for query in result["queries"]:
        assert "domain" in query
        assert "query_type" in query
        assert "transaction_id" in query

    # Verify response records
    for response in result["responses"]:
        assert "transaction_id" in response
        assert "response_code" in response
        assert "response_status" in response
        assert "answers" in response
