
from unittest.mock import patch, Mock

import requests

from soc_pcap_analyzer.modules.threat_intelligence.providers.abuseipdb import (
    AbuseIPDBProvider,
)


def test_provider_disabled_without_api_key():
    provider = AbuseIPDBProvider(api_key="")

    result = provider.lookup_ip("8.8.8.8")

    assert result["status"] == "disabled"


def test_provider_ip_lookup():
    provider = AbuseIPDBProvider(api_key="test-api-key")

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "ipAddress": "8.8.8.8",
            "isPublic": True,
            "abuseConfidenceScore": 15,
            "countryCode": "US",
            "usageType": "Data Center/Web Hosting/Transit",
            "isp": "Example ISP",
            "domain": "example.com",
            "totalReports": 5,
            "numDistinctUsers": 3,
            "lastReportedAt": "2026-11-20T10:00:00+00:00",
        }
    }

    with patch(
        "soc_pcap_analyzer.modules.threat_intelligence.providers.abuseipdb.requests.get",
        return_value=mock_response,
    ):
        result = provider.lookup_ip("8.8.8.8")

    assert result["status"] == "success"
    assert result["abuse_confidence_score"] == 15
    assert result["total_reports"] == 5
    assert result["ip_address"] == "8.8.8.8"


def test_provider_handles_api_error():
    provider = AbuseIPDBProvider(api_key="test-api-key")

    mock_response = Mock()
    mock_response.status_code = 401

    mock_response.raise_for_status.side_effect = requests.HTTPError(
        "Unauthorized",
        response=mock_response,
    )

    with patch(
        "soc_pcap_analyzer.modules.threat_intelligence.providers.abuseipdb.requests.get",
        return_value=mock_response,
    ):
        result = provider.lookup_ip("8.8.8.8")

    assert result["status"] == "error"
    assert result["http_status"] == 401
