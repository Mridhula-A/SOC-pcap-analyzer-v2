
from soc_pcap_analyzer.modules.threat_intelligence.cache import (
    ThreatIntelCache,
)


def test_cache_stores_and_retrieves_result(tmp_path):
    cache = ThreatIntelCache(
        db_path=tmp_path / "test_cache.db"
    )

    result = {
        "ip": "8.8.8.8",
        "reputation": "clean",
    }

    cache.set("8.8.8.8", "virustotal", result)

    retrieved = cache.get("8.8.8.8", "virustotal")

    assert retrieved == result


def test_cache_returns_none_for_unknown_indicator(tmp_path):
    cache = ThreatIntelCache(
        db_path=tmp_path / "test_cache.db"
    )

    assert cache.get("1.2.3.4", "virustotal") is None


def test_cache_is_provider_specific(tmp_path):
    cache = ThreatIntelCache(
        db_path=tmp_path / "test_cache.db"
    )

    cache.set("8.8.8.8", "virustotal", {"score": 0})

    assert cache.get("8.8.8.8", "virustotal") == {"score": 0}
    assert cache.get("8.8.8.8", "abuseipdb") is None


def test_cache_expired_result_returns_none(tmp_path):
    cache = ThreatIntelCache(
        db_path=tmp_path / "test_cache.db",
        expiry_hours=0,
    )

    cache.set("8.8.8.8", "virustotal", {"score": 0})

    assert cache.get("8.8.8.8", "virustotal") is None

