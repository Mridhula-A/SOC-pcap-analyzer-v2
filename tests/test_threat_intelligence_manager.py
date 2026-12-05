
from unittest.mock import Mock

import pytest

from soc_pcap_analyzer.modules.threat_intelligence.manager import (
    ThreatIntelligenceManager,
)


class FakeCache:
    def __init__(self):
        self.data = {}

    def get(self, indicator, provider):
        return self.data.get((indicator, provider))

    def set(self, indicator, provider, result):
        self.data[(indicator, provider)] = result


def create_manager():
    return ThreatIntelligenceManager(cache=FakeCache())


def create_provider(result=None):
    provider = Mock()
    provider.enabled = True
    provider.lookup_ip.return_value = result or {
        "provider": "test",
        "status": "success",
    }
    provider.lookup_domain.return_value = result or {
        "provider": "test",
        "status": "success",
    }
    return provider


def test_manager_identifies_ip():
    manager = create_manager()
    result = manager.lookup("8.8.8.8")

    assert result["indicator"] == "8.8.8.8"
    assert result["indicator_type"] == "ip"


def test_manager_identifies_domain():
    manager = create_manager()
    result = manager.lookup("example.com")

    assert result["indicator"] == "example.com"
    assert result["indicator_type"] == "domain"


def test_manager_rejects_invalid_indicator():
    manager = create_manager()

    with pytest.raises(ValueError):
        manager.lookup("invalid domain name")


def test_manager_rejects_empty_indicator():
    manager = create_manager()

    with pytest.raises(ValueError):
        manager.lookup("")


def test_manager_routes_ip_to_providers():
    manager = create_manager()

    vt = create_provider()
    abuse = create_provider()
    otx = create_provider()

    manager.providers = {
        "virustotal": vt,
        "abuseipdb": abuse,
        "otx": otx,
    }

    manager.lookup("8.8.8.8")

    vt.lookup_ip.assert_called_once_with("8.8.8.8")
    abuse.lookup_ip.assert_called_once_with("8.8.8.8")
    otx.lookup_ip.assert_called_once_with("8.8.8.8", version=4)


def test_manager_routes_domain_correctly():
    manager = create_manager()

    vt = create_provider()
    abuse = create_provider()
    otx = create_provider()

    manager.providers = {
        "virustotal": vt,
        "abuseipdb": abuse,
        "otx": otx,
    }

    result = manager.lookup("example.com")

    vt.lookup_domain.assert_called_once_with("example.com")
    otx.lookup_domain.assert_called_once_with("example.com")
    abuse.lookup_ip.assert_not_called()

    assert result["providers"]["abuseipdb"]["status"] == "unsupported"


def test_manager_reuses_cached_result():
    manager = create_manager()

    cached_result = {
        "provider": "virustotal",
        "status": "success",
        "reputation": 5,
    }

    manager.cache.set("8.8.8.8", "virustotal", cached_result)

    vt = create_provider()

    manager.providers = {
        "virustotal": vt,
        "abuseipdb": Mock(enabled=False),
        "otx": Mock(enabled=False),
    }

    result = manager.lookup("8.8.8.8")

    assert result["providers"]["virustotal"]["cached"] is True
    assert result["providers"]["virustotal"]["reputation"] == 5
    vt.lookup_ip.assert_not_called()

@pytest.mark.parametrize(
    "ip_address",
    [
        "192.168.1.10",   # Private IPv4
        "10.0.0.5",       # Private IPv4
        "127.0.0.1",      # Loopback
        "169.254.1.10",   # Link-local
        "224.0.0.1",      # Multicast
        "0.0.0.0",        # Unspecified
        "255.255.255.255",  # Broadcast
        "::1",            # IPv6 loopback
        "fc00::1",        # IPv6 private
        "fe80::1",        # IPv6 link-local
    ],
)
def test_manager_skips_non_public_ips(ip_address):
    manager = create_manager()

    providers = {
        "virustotal": create_provider(),
        "abuseipdb": create_provider(),
        "otx": create_provider(),
    }

    manager.providers = providers

    result = manager.lookup(ip_address)

    assert result["status"] == "skipped"
    assert result["providers"] == {}

    for provider in providers.values():
        provider.lookup_ip.assert_not_called()


def test_manager_allows_public_ip():
    manager = create_manager()

    providers = {
        "virustotal": create_provider(),
        "abuseipdb": create_provider(),
        "otx": create_provider(),
    }

    manager.providers = providers

    result = manager.lookup("8.8.8.8")

    assert result["status"] == "completed"

    for provider in providers.values():
        provider.lookup_ip.assert_called_once()


def test_manager_rejects_non_string_indicator():
    manager = create_manager()

    with pytest.raises(ValueError):
        manager.lookup(12345)
