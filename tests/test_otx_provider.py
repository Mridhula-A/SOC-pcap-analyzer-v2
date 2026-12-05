
from unittest.mock import patch, Mock

import requests

from soc_pcap_analyzer.modules.threat_intelligence.providers.otx import (
    OTXProvider,
)


def test_provider_disabled_without_api_key():
    provider = OTXProvider(api_key="")

    result = provider.lookup_ip("8.8.8.8")

    assert result["status"] == "disabled"


def test_provider_ip_lookup():
    provider = OTXProvider(api_key="test-api-key")

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "reputation": 0,
        "pulse_info": {
            "count": 2,
            "pulses": [
                {
                    "name": "Suspicious Activity",
                    "author_name": "Researcher",
                    "created": "2026-11-20T10:00:00",
                }
            ],
        },
    }

    with patch(
        "soc_pcap_analyzer.modules.threat_intelligence.providers.otx.requests.get",
        return_value=mock_response,
    ):
        result = provider.lookup_ip("8.8.8.8")

    assert result["status"] == "success"
    assert result["pulse_count"] == 2
    assert result["indicator"] == "8.8.8.8"


def test_provider_domain_lookup():
    provider = OTXProvider(api_key="test-api-key")

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "reputation": 1,
        "pulse_info": {
            "count": 1,
            "pulses": [],
        },
    }

    with patch(
        "soc_pcap_analyzer.modules.threat_intelligence.providers.otx.requests.get",
        return_value=mock_response,
    ):
        result = provider.lookup_domain("example.com")

    assert result["status"] == "success"
    assert result["indicator_type"] == "domain"


def test_provider_handles_api_error():
    provider = OTXProvider(api_key="test-api-key")

    mock_response = Mock()
    mock_response.status_code = 401

    mock_response.raise_for_status.side_effect = requests.HTTPError(
        "Unauthorized",
        response=mock_response,
    )

    with patch(
        "soc_pcap_analyzer.modules.threat_intelligence.providers.otx.requests.get",
        return_value=mock_response,
    ):
        result = provider.lookup_ip("8.8.8.8")

    assert result["status"] == "error"
    assert result["http_status"] == 401
