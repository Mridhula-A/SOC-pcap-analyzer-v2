
"""Offline MITRE ATT&CK mapping for SOC PCAP Analyzer."""

from copy import deepcopy


ATTACK_TECHNIQUES = {
    "T1046": {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactics": ["Discovery"],
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "T1498.001": {
        "technique_id": "T1498.001",
        "name": "Direct Network Flood",
        "tactics": ["Impact"],
        "url": "https://attack.mitre.org/techniques/T1498/001/",
    },
    "T1110": {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1557.002": {
        "technique_id": "T1557.002",
        "name": "ARP Cache Poisoning",
        "tactics": ["Credential Access"],
        "url": "https://attack.mitre.org/techniques/T1557/002/",
    },
    "T1595.002": {
        "technique_id": "T1595.002",
        "name": "Vulnerability Scanning",
        "tactics": ["Reconnaissance"],
        "url": "https://attack.mitre.org/techniques/T1595/002/",
    },
    "T1071.004": {
        "technique_id": "T1071.004",
        "name": "DNS",
        "tactics": ["Command and Control"],
        "url": "https://attack.mitre.org/techniques/T1071/004/",
    },
}


RULE_MAPPINGS = {
    "TD-001": {
        "techniques": ["T1046"],
        "confidence": "high",
        "rationale": (
            "Contacting many destination ports can be consistent "
            "with network service discovery."
        ),
        "limitation": (
            "Observed port diversity does not prove that a scan "
            "was intentional or successful."
        ),
    },
    "TD-002": {
        "techniques": ["T1046"],
        "confidence": "high",
        "rationale": (
            "Contacting many destination hosts can be consistent "
            "with network service discovery."
        ),
        "limitation": (
            "Multiple destination connections alone do not prove "
            "malicious scanning."
        ),
    },
    "TD-003": {
        "techniques": ["T1498.001"],
        "confidence": "medium",
        "rationale": (
            "A large volume of TCP SYN packets directed at one "
            "destination can be consistent with a direct network flood."
        ),
        "limitation": (
            "Packet observations alone do not establish service "
            "unavailability or attacker intent."
        ),
    },
    "TD-004": {
        "techniques": ["T1110"],
        "confidence": "medium",
        "rationale": (
            "Repeated connections to authentication services can "
            "be associated with brute-force activity."
        ),
        "limitation": (
            "The PCAP does not establish failed authentication "
            "attempts or successful account compromise."
        ),
    },
    "TD-005": {
        "techniques": ["T1557.002"],
        "confidence": "medium",
        "rationale": (
            "One IP address associated with multiple MAC addresses "
            "can be consistent with ARP cache poisoning."
        ),
        "limitation": (
            "Legitimate network changes, redundancy, or failover "
            "can also produce multiple IP-to-MAC observations."
        ),
    },
    "TD-006": {
        "techniques": [],
        "confidence": "none",
        "rationale": (
            "Suspicious DNS naming patterns alone do not establish "
            "DNS-based command and control."
        ),
        "limitation": (
            "A domain pattern is not sufficient evidence to assign "
            "a specific ATT&CK technique."
        ),
    },
    "TD-007": {
        "techniques": ["T1595.002"],
        "confidence": "low",
        "rationale": (
            "HTTP probing patterns can be consistent with "
            "vulnerability scanning activity."
        ),
        "limitation": (
            "A suspicious HTTP request does not prove vulnerability "
            "scanning or successful exploitation."
        ),
    },
    "TD-008": {
        "techniques": [],
        "confidence": "none",
        "rationale": (
            "A known malicious IP match is an indicator-of-compromise "
            "observation, not a specific adversary technique."
        ),
        "limitation": (
            "Additional behavioral evidence is needed for ATT&CK "
            "technique attribution."
        ),
    },
    "TD-009": {
        "techniques": [],
        "confidence": "none",
        "rationale": (
            "A known malicious domain match is an indicator-of-compromise "
            "observation, not a specific adversary technique."
        ),
        "limitation": (
            "Additional behavioral evidence is needed for ATT&CK "
            "technique attribution."
        ),
    },
}


class MitreAttackMapper:
    """Map deterministic threat detection rules to ATT&CK techniques."""

    def __init__(self):
        self.techniques = deepcopy(ATTACK_TECHNIQUES)
        self.rule_mappings = deepcopy(RULE_MAPPINGS)

    def get_technique(self, technique_id):
        """Return one technique by its ATT&CK ID."""

        technique = self.techniques.get(technique_id)

        if technique is None:
            return None

        return deepcopy(technique)

    def get_rule_mapping(self, rule_id):
        """Return the ATT&CK mapping for one detection rule."""

        mapping = self.rule_mappings.get(rule_id)

        if mapping is None:
            return None

        result = deepcopy(mapping)

        result["rule_id"] = rule_id
        result["mapped_techniques"] = [
            self.get_technique(technique_id)
            for technique_id in result["techniques"]
        ]

        return result

    def map_alert(self, alert):
        """Add ATT&CK mapping information to one detection alert."""

        if not isinstance(alert, dict):
            raise ValueError("Alert must be a dictionary.")

        rule_id = alert.get("rule_id")

        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("Alert must contain a valid rule_id.")

        mapping = self.get_rule_mapping(rule_id)

        if mapping is None:
            return {
                **deepcopy(alert),
                "mitre_attack": {
                    "status": "unmapped",
                    "rule_id": rule_id,
                    "techniques": [],
                    "confidence": "none",
                    "reason": "No ATT&CK mapping is defined for this rule.",
                },
            }

        result = deepcopy(alert)

        result["mitre_attack"] = {
            "status": (
                "mapped"
                if mapping["mapped_techniques"]
                else "not_applicable"
            ),
            "rule_id": rule_id,
            "techniques": mapping["mapped_techniques"],
            "confidence": mapping["confidence"],
            "rationale": mapping["rationale"],
            "limitation": mapping["limitation"],
        }

        return result

    def map_alerts(self, alerts):
        """Map a list of detection alerts to ATT&CK."""

        if not isinstance(alerts, list):
            raise ValueError("Alerts must be provided as a list.")

        return [
            self.map_alert(alert)
            for alert in alerts
        ]

    def map_analysis(self, analysis):
        """Map all alerts in a threat detection analysis result."""

        if not isinstance(analysis, dict):
            raise ValueError("Analysis result must be a dictionary.")

        if not isinstance(analysis.get("alerts"), list):
            raise ValueError("Analysis result must contain an alerts list.")

        result = deepcopy(analysis)
        result["alerts"] = self.map_alerts(analysis["alerts"])

        mapped_count = sum(
            1
            for alert in result["alerts"]
            if alert["mitre_attack"]["status"] == "mapped"
        )

        not_applicable_count = sum(
            1
            for alert in result["alerts"]
            if alert["mitre_attack"]["status"] == "not_applicable"
        )

        unmapped_count = sum(
            1
            for alert in result["alerts"]
            if alert["mitre_attack"]["status"] == "unmapped"
        )

        result["mitre_attack_summary"] = {
            "total_alerts": len(result["alerts"]),
            "mapped_alerts": mapped_count,
            "not_applicable_alerts": not_applicable_count,
            "unmapped_alerts": unmapped_count,
        }

        return result

    def list_techniques(self):
        """Return all techniques used by the configured mappings."""

        return [
            deepcopy(technique)
            for technique in self.techniques.values()
        ]

    def list_mappings(self):
        """Return all configured detection-rule mappings."""

        return [
            self.get_rule_mapping(rule_id)
            for rule_id in self.rule_mappings
        ]
