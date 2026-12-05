"""AlienVault Open Threat Exchange (OTX) API integration."""

import requests


class OTXProvider:
    BASE_URL = "https://otx.alienvault.com/api/v1"

    def __init__(self, api_key=None, timeout=15):
        # Credentials are supplied by ThreatIntelligenceManager.
        self.api_key = api_key
        self.timeout = timeout

    @property
    def enabled(self):
        return bool(self.api_key)

    def _lookup(self, indicator_type, indicator):
        """Look up an IP address or domain in OTX."""
        if not self.enabled:
            return {
                "provider": "otx",
                "status": "disabled",
                "message": "OTX API key is not configured.",
            }

        if indicator_type not in {"IPv4", "IPv6", "domain"}:
            return {
                "provider": "otx",
                "status": "error",
                "message": "Unsupported indicator type.",
            }

        try:
            url = f"{self.BASE_URL}/indicators/{indicator_type}/{indicator}/general"
            response = requests.get(
                url,
                headers={"X-OTX-API-KEY": self.api_key, "Accept": "application/json"},
                timeout=self.timeout,
            )
            if response.status_code == 404:
                return {"provider": "otx", "status": "not_found"}

            response.raise_for_status()
            data = response.json()
            pulse_info = data.get("pulse_info", {})
            return {
                "provider": "otx",
                "status": "success",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "reputation": data.get("reputation"),
                "pulse_count": pulse_info.get("count", 0),
                "pulses": [
                    {
                        "name": pulse.get("name"),
                        "author": pulse.get("author_name"),
                        "created": pulse.get("created"),
                    }
                    for pulse in pulse_info.get("pulses", [])[:10]
                ],
            }
        except requests.Timeout:
            return {
                "provider": "otx",
                "status": "error",
                "message": "OTX request timed out.",
            }
        except requests.RequestException as exc:
            status_code = exc.response.status_code if exc.response is not None else None
            return {
                "provider": "otx",
                "status": "error",
                "message": "OTX API request failed.",
                "http_status": status_code,
            }
        except ValueError:
            return {
                "provider": "otx",
                "status": "error",
                "message": "OTX returned invalid JSON.",
            }

    def lookup_ip(self, ip_address, version=4):
        if version not in (4, 6):
            return {
                "provider": "otx",
                "status": "error",
                "message": "IP version must be 4 or 6.",
            }
        return self._lookup(f"IPv{version}", ip_address)

    def lookup_domain(self, domain):
        return self._lookup("domain", domain)
