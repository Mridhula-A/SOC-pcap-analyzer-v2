"""VirusTotal API v3 integration."""

import requests


class VirusTotalProvider:
    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key=None, timeout=15):
        # Credentials are supplied by ThreatIntelligenceManager.
        self.api_key = api_key
        self.timeout = timeout

    @property
    def enabled(self):
        return bool(self.api_key)

    def _headers(self):
        return {"x-apikey": self.api_key, "Accept": "application/json"}

    def _lookup(self, endpoint):
        if not self.enabled:
            return {
                "provider": "virustotal",
                "status": "disabled",
                "message": "VirusTotal API key is not configured.",
            }

        try:
            response = requests.get(
                f"{self.BASE_URL}/{endpoint}",
                headers=self._headers(),
                timeout=self.timeout,
            )
            if response.status_code == 404:
                return {"provider": "virustotal", "status": "not_found"}

            response.raise_for_status()
            data = response.json()
            attributes = data.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            return {
                "provider": "virustotal",
                "status": "success",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "reputation": attributes.get("reputation"),
                "last_analysis_date": attributes.get("last_analysis_date"),
            }
        except requests.Timeout:
            return {
                "provider": "virustotal",
                "status": "error",
                "message": "VirusTotal request timed out.",
            }
        except requests.RequestException as exc:
            status_code = exc.response.status_code if exc.response is not None else None
            return {
                "provider": "virustotal",
                "status": "error",
                "message": "VirusTotal API request failed.",
                "http_status": status_code,
            }
        except ValueError:
            return {
                "provider": "virustotal",
                "status": "error",
                "message": "VirusTotal returned invalid JSON.",
            }

    def lookup_ip(self, ip_address):
        return self._lookup(f"ip_addresses/{ip_address}")

    def lookup_domain(self, domain):
        return self._lookup(f"domains/{domain}")
