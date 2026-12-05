
from collections import Counter

from scapy.all import TCP, Raw, rdpcap


class HTTPAnalyzer:
    """Extract visible HTTP requests and responses from PCAP files."""

    REQUEST_METHODS = {
        "GET", "POST", "PUT", "DELETE",
        "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
    }

    @staticmethod
    def _decode_payload(payload: bytes) -> str:
        return payload.decode("utf-8", errors="replace")

    @staticmethod
    def _parse_headers(lines: list[str]) -> dict:
        headers = {}

        for line in lines:
            if ":" not in line:
                continue

            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()

        return headers

    def analyze(self, capture_path: str) -> dict:
        """Extract HTTP messages from TCP payloads."""

        packets = rdpcap(capture_path)

        requests = []
        responses = []

        method_counts = Counter()
        status_counts = Counter()
        host_counts = Counter()

        for packet in packets:

            if not packet.haslayer(TCP) or not packet.haslayer(Raw):
                continue

            payload = bytes(packet[Raw].load)

            if not payload:
                continue

            text = self._decode_payload(payload)
            lines = text.split("\r\n")

            if not lines:
                continue

            first_line = lines[0].strip()
            headers = self._parse_headers(lines[1:])

            # HTTP request detection
            parts = first_line.split()

            if (
                len(parts) == 3
                and parts[0].upper() in self.REQUEST_METHODS
                and parts[2].startswith("HTTP/")
            ):
                method = parts[0].upper()
                host = headers.get("host", "")
                path = parts[1]

                method_counts[method] += 1

                if host:
                    host_counts[host] += 1

                requests.append({
                    "source_ip": packet[0][1].src if hasattr(packet[0][1], "src") else None,
                    "destination_ip": packet[0][1].dst if hasattr(packet[0][1], "dst") else None,
                    "method": method,
                    "host": host,
                    "path": path,
                    "http_version": parts[2],
                    "user_agent": headers.get("user-agent"),
                    "content_type": headers.get("content-type"),
                    "content_length": headers.get("content-length"),
                })

            # HTTP response detection
            elif first_line.startswith("HTTP/"):

                response_parts = first_line.split()

                if len(response_parts) < 2:
                    continue

                try:
                    status_code = int(response_parts[1])
                except ValueError:
                    continue

                status_counts[status_code] += 1

                responses.append({
                    "status_code": status_code,
                    "reason": " ".join(response_parts[2:]),
                    "http_version": response_parts[0],
                    "server": headers.get("server"),
                    "content_type": headers.get("content-type"),
                    "content_length": headers.get("content-length"),
                })

        return {
            "total_http_requests": len(requests),
            "total_http_responses": len(responses),
            "unique_hosts": len(host_counts),
            "request_method_counts": dict(method_counts),
            "response_status_counts": dict(status_counts),
            "host_counts": dict(host_counts),
            "requests": requests,
            "responses": responses,
        }
