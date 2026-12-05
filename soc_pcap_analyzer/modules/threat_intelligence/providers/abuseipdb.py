"""AbuseIPDB API v2 integration."""

import requests


class AbuseIPDBProvider:
    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key=None, timeout=15):
        # Credentials are supplied by ThreatIntelligenceManager.
        # Keeping this class free of dotenv loading makes provider tests isolated.
        self.api_key = api_key
        self.timeout = timeout

    @property
    def enabled(self):
        return bool(self.api_key)

    def lookup_ip(self, ip_address, max_age_days=90):
        """Check an IP address against AbuseIPDB."""
        if not self.enabled:
            return {
                "provider": "abuseipdb",
                "status": "disabled",
                "message": "AbuseIPDB API key is not configured.",
            }

        try:
            response = requests.get(
                f"{self.BASE_URL}/check",
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": ip_address, "maxAgeInDays": max_age_days},
                timeout=self.timeout,
            )
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "provider": "abuseipdb",
                "status": "success",
                "ip_address": data.get("ipAddress"),
                "is_public": data.get("isPublic"),
                "abuse_confidence_score": data.get("abuseConfidenceScore"),
                "country_code": data.get("countryCode"),
                "usage_type": data.get("usageType"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "total_reports": data.get("totalReports"),
                "num_distinct_users": data.get("numDistinctUsers"),
                "last_reported_at": data.get("lastReportedAt"),
            }
        except requests.Timeout:
            return {
                "provider": "abuseipdb",
                "status": "error",
                "message": "AbuseIPDB request timed out.",
            }
        except requests.RequestException as exc:
            status_code = exc.response.status_code if exc.response is not None else None
            return {
                "provider": "abuseipdb",
                "status": "error",
                "message": "AbuseIPDB API request failed.",
                "http_status": status_code,
            }
        except ValueError:
            return {
                "provider": "abuseipdb",
                "status": "error",
                "message": "AbuseIPDB returned invalid JSON.",
            }
