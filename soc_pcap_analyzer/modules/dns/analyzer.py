
from collections import Counter

from scapy.all import DNS, DNSQR, DNSRR, rdpcap


class DNSAnalyzer:
    """Extract and normalize DNS queries and responses from PCAP files."""

    RECORD_TYPES = {
        1: "A",
        2: "NS",
        5: "CNAME",
        6: "SOA",
        12: "PTR",
        15: "MX",
        16: "TXT",
        28: "AAAA",
        33: "SRV",
        255: "ANY",
    }

    RESPONSE_CODES = {
        0: "NOERROR",
        1: "FORMERR",
        2: "SERVFAIL",
        3: "NXDOMAIN",
        4: "NOTIMP",
        5: "REFUSED",
    }

    @staticmethod
    def _normalize(value):
        """Convert DNS values into readable strings."""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace").rstrip(".")

        return str(value).rstrip(".")

    def analyze(self, capture_path: str) -> dict:
        """Analyze DNS queries, responses, record types and response codes."""

        packets = rdpcap(capture_path)

        queries = []
        responses = []

        query_types = Counter()
        response_codes = Counter()

        for packet in packets:

            if not packet.haslayer(DNS):
                continue

            dns = packet[DNS]

            # DNS query
            if dns.qr == 0 and packet.haslayer(DNSQR):

                question = packet[DNSQR]

                record_type = int(question.qtype)
                domain = self._normalize(question.qname)

                type_name = self.RECORD_TYPES.get(
                    record_type, str(record_type)
                )

                query_types[type_name] += 1

                queries.append({
                    "domain": domain,
                    "query_type": type_name,
                    "transaction_id": int(dns.id),
                })

            # DNS response
            elif dns.qr == 1:

                code = int(dns.rcode)

                status = self.RESPONSE_CODES.get(
                    code, "UNKNOWN"
                )

                response_codes[status] += 1

                answers = []
                answer = dns.an

                for _ in range(int(dns.ancount)):

                    if not isinstance(answer, DNSRR):
                        break

                    answers.append({
                        "name": self._normalize(answer.rrname),
                        "type": self.RECORD_TYPES.get(
                            int(answer.type),
                            str(answer.type)
                        ),
                        "data": self._normalize(answer.rdata),
                    })

                    answer = answer.payload

                responses.append({
                    "transaction_id": int(dns.id),
                    "response_code": code,
                    "response_status": status,
                    "answers": answers,
                })

        return {
            "total_dns_queries": len(queries),
            "total_dns_responses": len(responses),
            "unique_domains": len({
                item["domain"] for item in queries
            }),
            "queries": queries,
            "responses": responses,
            "query_type_counts": dict(query_types),
            "response_code_counts": dict(response_codes),
        }
