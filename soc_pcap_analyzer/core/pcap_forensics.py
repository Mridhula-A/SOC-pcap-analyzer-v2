from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP

def analyze_capture(path: str | Path) -> dict:
    """Read a capture and return a deterministic first-pass forensic summary."""
    path = Path(path)
    protocols = Counter()
    src_ips = Counter()
    dst_ips = Counter()
    packet_count = 0
    first_ts = None
    last_ts = None
    total_bytes = 0

    with PcapReader(str(path)) as reader:
        for packet in reader:
            packet_count += 1
            total_bytes += len(packet)
            ts = float(packet.time)
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)

            if IP in packet:
                ip = packet[IP]
                src_ips[ip.src] += 1
                dst_ips[ip.dst] += 1
                if TCP in packet:
                    protocols["TCP"] += 1
                elif UDP in packet:
                    protocols["UDP"] += 1
                elif ICMP in packet:
                    protocols["ICMP"] += 1
                else:
                    protocols["IPv4_OTHER"] += 1
            elif IPv6 in packet:
                ip6 = packet[IPv6]
                src_ips[ip6.src] += 1
                dst_ips[ip6.dst] += 1
                protocols["IPv6"] += 1
            elif ARP in packet:
                protocols["ARP"] += 1
            else:
                protocols["OTHER"] += 1

    def iso(ts):
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts is not None else None

    return {
        "input_file": path.name,
        "file_size_bytes": path.stat().st_size,
        "packet_count": packet_count,
        "total_packet_bytes": total_bytes,
        "capture_start_utc": iso(first_ts),
        "capture_end_utc": iso(last_ts),
        "duration_seconds": round(last_ts - first_ts, 6) if first_ts is not None else 0,
        "protocol_counts": dict(protocols.most_common()),
        "top_source_ips": [{"ip": ip, "packets": count} for ip, count in src_ips.most_common(10)],
        "top_destination_ips": [{"ip": ip, "packets": count} for ip, count in dst_ips.most_common(10)],
        "note": "This is a summary only; it does not establish that traffic is malicious."
    }
