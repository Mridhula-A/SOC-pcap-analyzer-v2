"""Central manager for safe threat intelligence lookups."""

import ipaddress
import os

from dotenv import load_dotenv

from .cache import ThreatIntelCache
from .providers.virustotal import VirusTotalProvider
from .providers.abuseipdb import AbuseIPDBProvider
from .providers.otx import OTXProvider


class ThreatIntelligenceManager:
    def __init__(self, cache=None):
        # Load .env once at the manager boundary, then pass credentials explicitly.
        # Provider classes themselves do not read process or .env configuration.
        load_dotenv()

        self.cache = cache if cache is not None else ThreatIntelCache()
        self.providers = {
            "virustotal": VirusTotalProvider(
                api_key=os.getenv("VIRUSTOTAL_API_KEY")
            ),
            "abuseipdb": AbuseIPDBProvider(
                api_key=os.getenv("ABUSEIPDB_API_KEY")
            ),
            "otx": OTXProvider(api_key=os.getenv("OTX_API_KEY")),
        }

    @staticmethod
    def _identify_indicator(indicator):
        """Validate an IP address or domain."""
        if not isinstance(indicator, str):
            raise ValueError("Indicator must be a string.")

        indicator = indicator.strip().lower()
        if not indicator:
            raise ValueError("Indicator cannot be empty.")

        try:
            address = ipaddress.ip_address(indicator)
            return str(address), "ip"
        except ValueError:
            pass

        labels = indicator.split(".")
        if (
            len(indicator) > 253
            or "." not in indicator
            or any(not label for label in labels)
            or any(len(label) > 63 for label in labels)
            or any(
                not all(character.isalnum() or character == "-" for character in label)
                or label.startswith("-")
                or label.endswith("-")
                for label in labels
            )
        ):
            raise ValueError("Invalid IP address or domain name.")

        return indicator, "domain"

    @staticmethod
    def _is_public_ip(indicator):
        """Return True only for globally routable public IP addresses."""
        address = ipaddress.ip_address(indicator)
        return (
            address.is_global
            and not address.is_private
            and not address.is_loopback
            and not address.is_link_local
            and not address.is_multicast
            and not address.is_reserved
            and not address.is_unspecified
        )

    def lookup(self, indicator):
        """Query enabled providers using validated indicators."""
        indicator, indicator_type = self._identify_indicator(indicator)

        if indicator_type == "ip" and not self._is_public_ip(indicator):
            return {
                "indicator": indicator,
                "indicator_type": indicator_type,
                "status": "skipped",
                "message": (
                    "This IP address is private, reserved, or otherwise "
                    "not globally routable. External lookup was skipped."
                ),
                "providers": {},
            }

        results = {}
        for provider_name, provider in self.providers.items():
            if provider_name == "abuseipdb" and indicator_type != "ip":
                results[provider_name] = {
                    "provider": provider_name,
                    "status": "unsupported",
                    "message": "AbuseIPDB supports IP address lookups only.",
                }
                continue

            if not provider.enabled:
                results[provider_name] = {
                    "provider": provider_name,
                    "status": "disabled",
                    "message": "API key is not configured.",
                }
                continue

            cached_result = self.cache.get(indicator, provider_name)
            if cached_result is not None:
                results[provider_name] = {**cached_result, "cached": True}
                continue

            if provider_name == "virustotal":
                result = (
                    provider.lookup_ip(indicator)
                    if indicator_type == "ip"
                    else provider.lookup_domain(indicator)
                )
            elif provider_name == "abuseipdb":
                result = provider.lookup_ip(indicator)
            elif provider_name == "otx":
                if indicator_type == "ip":
                    version = ipaddress.ip_address(indicator).version
                    result = provider.lookup_ip(indicator, version=version)
                else:
                    result = provider.lookup_domain(indicator)
            else:
                continue

            results[provider_name] = result
            if result.get("status") in {"success", "not_found"}:
                self.cache.set(indicator, provider_name, result)

        return {
            "indicator": indicator,
            "indicator_type": indicator_type,
            "status": "completed",
            "providers": results,
        }
