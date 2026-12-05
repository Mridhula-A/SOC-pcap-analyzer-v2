
from collections import Counter, defaultdict

from scapy.all import IP, IPv6, TCP, UDP, rdpcap


class PortAnalyzer:
    """Analyze TCP and UDP port activity in PCAP files."""

    WELL_KNOWN_PORTS = {
        20: "FTP-DATA",
        21: "FTP",
        22: "SSH",
        23: "TELNET",
        25: "SMTP",
        53: "DNS",
        67: "DHCP-SERVER",
        68: "DHCP-CLIENT",
        69: "TFTP",
        80: "HTTP",
        110: "POP3",
        123: "NTP",
        135: "MS-RPC",
        137: "NETBIOS-NS",
        139: "NETBIOS-SSN",
        143: "IMAP",
        161: "SNMP",
        162: "SNMP-TRAP",
        389: "LDAP",
        443: "HTTPS",
        445: "SMB",
        465: "SMTPS",
        514: "SYSLOG",
        587: "SMTP-SUBMISSION",
        636: "LDAPS",
        993: "IMAPS",
        995: "POP3S",
        1433: "MSSQL",
        1521: "ORACLE-DB",
        3306: "MYSQL",
        3389: "RDP",
        5432: "POSTGRESQL",
        5900: "VNC",
        6379: "REDIS",
        8080: "HTTP-ALT",
        8443: "HTTPS-ALT",
        27017: "MONGODB",
    }

    @staticmethod
    def _get_addresses(packet):
        if packet.haslayer(IP):
            layer = packet[IP]
            return layer.src, layer.dst

        if packet.haslayer(IPv6):
            layer = packet[IPv6]
            return layer.src, layer.dst

        return None, None

    def analyze(self, capture_path: str) -> dict:
        """Analyze observed TCP and UDP ports."""

        packets = rdpcap(capture_path)

        port_counts = Counter()
        protocol_counts = Counter()
        service_counts = Counter()
        source_port_counts = Counter()
        destination_port_counts = Counter()

        port_details = defaultdict(
            lambda: {
                "packets": 0,
                "bytes": 0,
                "source_ips": set(),
                "destination_ips": set(),
            }
        )

        total_tcp_packets = 0
        total_udp_packets = 0

        for packet in packets:

            if packet.haslayer(TCP):
                transport = packet[TCP]
                protocol = "TCP"
                total_tcp_packets += 1

            elif packet.haslayer(UDP):
                transport = packet[UDP]
                protocol = "UDP"
                total_udp_packets += 1

            else:
                continue

            source_ip, destination_ip = self._get_addresses(packet)

            if not source_ip or not destination_ip:
                continue

            source_port = int(transport.sport)
            destination_port = int(transport.dport)

            packet_size = len(packet)

            protocol_counts[protocol] += 1

            source_port_counts[
                f"{protocol}/{source_port}"
            ] += 1

            destination_port_counts[
                f"{protocol}/{destination_port}"
            ] += 1

            # Count each observed source and destination port.
            for port in {source_port, destination_port}:

                key = f"{protocol}/{port}"

                port_counts[key] += 1

                service = self.WELL_KNOWN_PORTS.get(
                    port, "UNKNOWN"
                )

                service_counts[service] += 1

                detail = port_details[key]

                detail["packets"] += 1
                detail["bytes"] += packet_size
                detail["source_ips"].add(source_ip)
                detail["destination_ips"].add(destination_ip)

        port_summary = []

        for key, details in sorted(port_details.items()):

            protocol, port_number = key.split("/")
            port_number = int(port_number)

            port_summary.append({
                "protocol": protocol,
                "port": port_number,
                "service": self.WELL_KNOWN_PORTS.get(
                    port_number, "UNKNOWN"
                ),
                "packets": details["packets"],
                "bytes": details["bytes"],
                "unique_source_ips": len(details["source_ips"]),
                "unique_destination_ips": len(
                    details["destination_ips"]
                ),
            })

        return {
            "total_tcp_packets": total_tcp_packets,
            "total_udp_packets": total_udp_packets,
            "total_transport_packets": (
                total_tcp_packets + total_udp_packets
            ),
            "unique_observed_ports": len(port_details),
            "protocol_counts": dict(protocol_counts),
            "service_counts": dict(service_counts),
            "source_port_counts": dict(source_port_counts),
            "destination_port_counts": dict(
                destination_port_counts
            ),
            "port_counts": dict(port_counts),
            "ports": port_summary,
        }
