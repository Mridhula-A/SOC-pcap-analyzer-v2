
from collections import defaultdict

from scapy.all import IP, IPv6, TCP, UDP, rdpcap


class FlowAnalyzer:
    """Extract and summarize TCP and UDP network flows."""

    @staticmethod
    def _get_ip_addresses(packet):
        if packet.haslayer(IP):
            layer = packet[IP]
            return layer.src, layer.dst

        if packet.haslayer(IPv6):
            layer = packet[IPv6]
            return layer.src, layer.dst

        return None, None

    def analyze(self, capture_path: str) -> dict:
        """Analyze bidirectional TCP and UDP flows in a PCAP."""

        packets = rdpcap(capture_path)

        flows = {}
        tcp_packets = 0
        udp_packets = 0
        total_bytes = 0

        for packet in packets:

            if not (packet.haslayer(TCP) or packet.haslayer(UDP)):
                continue

            src_ip, dst_ip = self._get_ip_addresses(packet)

            if not src_ip or not dst_ip:
                continue

            if packet.haslayer(TCP):
                transport = packet[TCP]
                protocol = "TCP"
                tcp_packets += 1
            else:
                transport = packet[UDP]
                protocol = "UDP"
                udp_packets += 1

            src_port = int(transport.sport)
            dst_port = int(transport.dport)

            source = (src_ip, src_port)
            destination = (dst_ip, dst_port)

            # Create a direction-independent flow key.
            endpoint_a, endpoint_b = sorted(
                [source, destination]
            )

            flow_key = (protocol, endpoint_a, endpoint_b)

            packet_size = len(packet)
            timestamp = float(packet.time)

            total_bytes += packet_size

            if flow_key not in flows:
                flows[flow_key] = {
                    "protocol": protocol,
                    "source_ip": src_ip,
                    "source_port": src_port,
                    "destination_ip": dst_ip,
                    "destination_port": dst_port,
                    "endpoint_a": {
                        "ip": endpoint_a[0],
                        "port": endpoint_a[1],
                    },
                    "endpoint_b": {
                        "ip": endpoint_b[0],
                        "port": endpoint_b[1],
                    },
                    "packets_ab": 0,
                    "packets_ba": 0,
                    "bytes_ab": 0,
                    "bytes_ba": 0,
                    "total_packets": 0,
                    "total_bytes": 0,
                    "start_time": timestamp,
                    "end_time": timestamp,
                    "tcp_flags": [],
                }

            flow = flows[flow_key]

            if source == endpoint_a:
                flow["packets_ab"] += 1
                flow["bytes_ab"] += packet_size
            else:
                flow["packets_ba"] += 1
                flow["bytes_ba"] += packet_size

            flow["total_packets"] += 1
            flow["total_bytes"] += packet_size

            flow["start_time"] = min(
                flow["start_time"], timestamp
            )

            flow["end_time"] = max(
                flow["end_time"], timestamp
            )

            if protocol == "TCP":
                flags = str(transport.flags)

                if flags not in flow["tcp_flags"]:
                    flow["tcp_flags"].append(flags)

        flow_list = []

        for flow in flows.values():

            flow["duration_seconds"] = (
                flow["end_time"] - flow["start_time"]
            )

            flow_list.append(flow)

        return {
            "total_flows": len(flow_list),
            "total_tcp_packets": tcp_packets,
            "total_udp_packets": udp_packets,
            "total_packets_analyzed": tcp_packets + udp_packets,
            "total_bytes_analyzed": total_bytes,
            "tcp_flows": sum(
                1 for flow in flow_list
                if flow["protocol"] == "TCP"
            ),
            "udp_flows": sum(
                1 for flow in flow_list
                if flow["protocol"] == "UDP"
            ),
            "flows": flow_list,
        }

