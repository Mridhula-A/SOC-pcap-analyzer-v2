
from unittest.mock import patch, Mock

from soc_pcap_analyzer.modules.threat_intelligence.providers.virustotal import (
    VirusTotalProvider,
)


def test_provider_disabled_without_api_key():
    provider = VirusTotalProvider(api_key="")

    result = provider.lookup_ip("8.8.8.8")

    assert result["status"] == "disabled"


def test_provider_ip_lookup():
    provider = VirusTotalProvider(api_key="test-api-key")

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 2,
                    "suspicious": 1,
                    "harmless": 60,
                    "undetected": 5,
                },
                "reputation": -5,
                "last_analysis_date": 1700000000,
            }
        }
    }

    with patch(
        "soc_pcap_analyzer.modules.threat_intelligence.providers.virustotal.requests.get",
        return_value=mock_response,
    ):
        result = provider.lookup_ip("8.8.8.8")

    assert result["status"] == "success"
    assert result["malicious"] == 2
    assert result["suspicious"] == 1
    assert result["reputation"] == -5


def test_provider_not_found():
    provider = VirusTotalProvider(api_key="test-api-key")

    mock_response = Mock()
    mock_response.status_code = 404

    with patch(
        "soc_pcap_analyzer.modules.threat_intelligence.providers.virustotal.requests.get",
        return_value=mock_response,
    ):
        result = provider.lookup_domain("example.invalid")

    assert result["status"] == "not_found"
