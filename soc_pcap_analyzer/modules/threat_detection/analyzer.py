
"""Deterministic, rule-based PCAP threat detection."""

from collections import defaultdict

from scapy.all import (
    rdpcap, IP, IPv6, TCP, UDP, DNS, DNSQR, ARP, Raw
)

from . import rules
from ..mitre_attack import MitreAttackMapper


class ThreatDetectionAnalyzer:
    """Detect possible threats using configurable packet-level rules."""

    def __init__(self):
        self.alerts = []
        self.mitre_mapper = MitreAttackMapper()

    def _add_alert(self, rule_id, severity, title, description, evidence):
        self.alerts.append({
            "rule_id": rule_id,
            "severity": severity,
            "title": title,
            "description": description,
            "evidence": evidence,
        })

    @staticmethod
    def _get_ip_pair(packet):
        if IP in packet:
            return packet[IP].src, packet[IP].dst

        if IPv6 in packet:
            return packet[IPv6].src, packet[IPv6].dst

        return None, None

    def analyze(self, pcap_file):
        """Analyze a PCAP and return detected alerts with ATT&CK mappings."""

        self.alerts = []
        packets = rdpcap(str(pcap_file))

        source_ports = defaultdict(set)
        source_destinations = defaultdict(set)
        syn_counts = defaultdict(int)
        auth_attempts = defaultdict(int)
        arp_ip_macs = defaultdict(set)

        suspicious_dns = []
        suspicious_http = []
        malicious_ip_hits = set()
        malicious_domain_hits = set()

        for packet in packets:
            src_ip, dst_ip = self._get_ip_pair(packet)

            # Known malicious IP indicators
            for ip_address in (src_ip, dst_ip):
                if ip_address in rules.KNOWN_MALICIOUS_IPS:
                    malicious_ip_hits.add(ip_address)

            # ARP IP-to-MAC observations
            if ARP in packet and packet[ARP].op == 2:
                arp_ip_macs[packet[ARP].psrc].add(
                    packet[ARP].hwsrc.lower()
                )

            # TCP observations
            if TCP in packet and src_ip and dst_ip:
                tcp = packet[TCP]
                source_ports[src_ip].add(int(tcp.dport))
                source_destinations[src_ip].add(dst_ip)

                # SYN without ACK: possible connection attempt
                if tcp.flags & 0x02 and not tcp.flags & 0x10:
                    syn_counts[(src_ip, dst_ip, int(tcp.dport))] += 1

                # Repeated attempts to common authentication ports
                if int(tcp.dport) in rules.AUTHENTICATION_PORTS:
                    auth_attempts[
                        (src_ip, dst_ip, int(tcp.dport))
                    ] += 1

            # DNS observations
            if DNS in packet and packet[DNS].qd is not None:
                try:
                    query_name = packet[DNS].qd.qname.decode(
                        "utf-8", errors="ignore"
                    ).rstrip(".").lower()

                    if query_name in rules.KNOWN_MALICIOUS_DOMAINS:
                        malicious_domain_hits.add(query_name)

                    if any(
                        pattern in query_name
                        for pattern in rules.SUSPICIOUS_DOMAIN_PATTERNS
                    ):
                        suspicious_dns.append({
                            "domain": query_name,
                            "source_ip": src_ip,
                        })
                except (AttributeError, UnicodeDecodeError):
                    pass

            # HTTP request observations
            if TCP in packet and Raw in packet:
                try:
                    payload = bytes(packet[Raw].load).decode(
                        "utf-8", errors="ignore"
                    ).lower()

                    if payload.startswith(
                        ("get ", "post ", "put ", "delete ", "head ")
                    ):
                        matched_patterns = [
                            pattern
                            for pattern in rules.SUSPICIOUS_HTTP_PATTERNS
                            if pattern in payload
                        ]

                        if matched_patterns:
                            suspicious_http.append({
                                "source_ip": src_ip,
                                "destination_ip": dst_ip,
                                "matched_patterns": matched_patterns,
                            })
                except Exception:
                    pass

        # Rule 1: Possible port scanning
        for src_ip, ports in source_ports.items():
            if len(ports) >= rules.PORT_SCAN_UNIQUE_PORTS:
                self._add_alert(
                    "TD-001",
                    "HIGH",
                    "Possible Port Scan",
                    "One source contacted many distinct destination ports.",
                    {
                        "source_ip": src_ip,
                        "unique_destination_ports": len(ports),
                        "sample_ports": sorted(ports)[:30],
                    },
                )

        # Rule 2: Possible network scanning
        for src_ip, destinations in source_destinations.items():
            if len(destinations) >= rules.NETWORK_SCAN_UNIQUE_HOSTS:
                self._add_alert(
                    "TD-002",
                    "MEDIUM",
                    "Possible Network Scan",
                    "One source contacted many distinct destination IP addresses.",
                    {
                        "source_ip": src_ip,
                        "unique_destinations": len(destinations),
                        "sample_destinations": sorted(destinations)[:30],
                    },
                )

        # Rule 3: Possible SYN flood
        for (src_ip, dst_ip, dst_port), count in syn_counts.items():
            if count >= rules.SYN_FLOOD_PACKETS:
                self._add_alert(
                    "TD-003",
                    "HIGH",
                    "Possible SYN Flood",
                    "Many TCP SYN packets targeted the same destination and port.",
                    {
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "destination_port": dst_port,
                        "syn_packet_count": count,
                    },
                )

        # Rule 4: Repeated authentication connection attempts
        for (src_ip, dst_ip, dst_port), count in auth_attempts.items():
            if count >= rules.BRUTE_FORCE_ATTEMPTS:
                service = rules.AUTHENTICATION_PORTS[dst_port]

                self._add_alert(
                    "TD-004",
                    "MEDIUM",
                    "Possible Brute-Force Activity",
                    "Repeated connections to a common authentication service were observed. "
                    "The PCAP does not prove that login attempts failed.",
                    {
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "destination_port": dst_port,
                        "service": service,
                        "observed_attempts": count,
                    },
                )

        # Rule 5: Possible ARP spoofing indicator
        for ip_address, mac_addresses in arp_ip_macs.items():
            if len(mac_addresses) > 1:
                self._add_alert(
                    "TD-005",
                    "HIGH",
                    "Possible ARP Spoofing",
                    "The same ARP sender IP was observed with multiple MAC addresses.",
                    {
                        "ip_address": ip_address,
                        "observed_mac_addresses": sorted(mac_addresses),
                    },
                )

        # Rule 6: Suspicious DNS domain pattern
        if suspicious_dns:
            self._add_alert(
                "TD-006",
                "LOW",
                "Suspicious DNS Domain Pattern",
                "DNS queries matched configured domain patterns. Manual review is required.",
                {
                    "match_count": len(suspicious_dns),
                    "observations": suspicious_dns[:50],
                },
            )

        # Rule 7: Suspicious HTTP request patterns
        if suspicious_http:
            self._add_alert(
                "TD-007",
                "MEDIUM",
                "Suspicious HTTP Request Pattern",
                "HTTP requests contained patterns commonly associated with probing.",
                {
                    "match_count": len(suspicious_http),
                    "observations": suspicious_http[:50],
                },
            )

        # Rule 8: Known malicious IP indicator
        for ip_address in sorted(malicious_ip_hits):
            self._add_alert(
                "TD-008",
                "CRITICAL",
                "Known Malicious IP Indicator",
                "A packet matched an IP address configured in the local indicator list.",
                {"ip_address": ip_address},
            )

        # Rule 9: Known malicious domain indicator
        for domain in sorted(malicious_domain_hits):
            self._add_alert(
                "TD-009",
                "CRITICAL",
                "Known Malicious Domain Indicator",
                "A DNS query matched a domain configured in the local indicator list.",
                {"domain": domain},
            )

        # Build the original analysis result
        analysis_result = {
            "pcap_file": str(pcap_file),
            "total_packets": len(packets),
            "total_alerts": len(self.alerts),
            "severity_counts": {
                severity: sum(
                    1 for alert in self.alerts
                    if alert["severity"] == severity
                )
                for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            },
            "alerts": self.alerts,
        }

        # Enrich alerts with MITRE ATT&CK information
        enriched_result = self.mitre_mapper.map_analysis(
            analysis_result
        )

        return enriched_result
