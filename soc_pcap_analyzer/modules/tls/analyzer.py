
from collections import Counter

from scapy.all import TCP, Raw, rdpcap
from scapy.layers.tls.all import (
    TLS,
    TLSClientHello,
    TLSServerHello,
    TLS_Ext_ServerName,
)


class TLSAnalyzer:
    """Extract TLS handshake metadata from PCAP files."""

    TLS_VERSIONS = {
        0x0300: "SSL 3.0",
        0x0301: "TLS 1.0",
        0x0302: "TLS 1.1",
        0x0303: "TLS 1.2",
        0x0304: "TLS 1.3",
    }

    @staticmethod
    def _get_version(version):
        if version is None:
            return "UNKNOWN"

        return TLSAnalyzer.TLS_VERSIONS.get(
            int(version), f"UNKNOWN (0x{int(version):04x})"
        )

    @staticmethod
    def _get_sni(extensions):
        """Extract Server Name Indication from Client Hello."""

        if not extensions:
            return []

        server_names = []

        for extension in extensions:
            if not isinstance(extension, TLS_Ext_ServerName):
                continue

            for name in getattr(extension, "servernames", []) or []:
                value = getattr(name, "servername", None)

                if isinstance(value, bytes):
                    value = value.decode(
                        "utf-8", errors="replace"
                    )

                if value:
                    server_names.append(str(value))

        return server_names

    @staticmethod
    def _get_extension_types(extensions):
        if not extensions:
            return []

        result = []

        for extension in extensions:
            extension_type = getattr(extension, "type", None)

            if extension_type is not None:
                result.append(int(extension_type))

        return result

    @staticmethod
    def _get_cipher_suites(message):
        ciphers = getattr(message, "ciphers", None) or []

        return [
            int(cipher)
            for cipher in ciphers
        ]

    def analyze(self, capture_path: str) -> dict:
        """Analyze TLS records and extract handshake metadata."""

        packets = rdpcap(capture_path)

        client_hellos = []
        server_hellos = []

        version_counts = Counter()
        sni_counts = Counter()

        tls_records = 0
        malformed_records = 0

        for packet in packets:

            if not packet.haslayer(TCP):
                continue

            if not packet.haslayer(Raw):
                continue

            payload = bytes(packet[Raw].load)

            if len(payload) < 5:
                continue

            # TLS record content types: ChangeCipherSpec,
            # Alert, Handshake and Application Data.
            if payload[0] not in (20, 21, 22, 23):
                continue

            # Validate the TLS record version.
            record_version = int.from_bytes(
                payload[1:3], byteorder="big"
            )

            if record_version not in self.TLS_VERSIONS:
                continue

            record_length = int.from_bytes(
                payload[3:5], byteorder="big"
            )

            if record_length == 0:
                continue

            tls_records += 1

            try:
                tls_packet = TLS(payload)
            except Exception:
                malformed_records += 1
                continue

            messages = getattr(tls_packet, "msg", None) or []

            for message in messages:

                if isinstance(message, TLSClientHello):

                    version = self._get_version(
                        getattr(message, "version", None)
                    )

                    extensions = getattr(
                        message, "ext", None
                    ) or []

                    server_names = self._get_sni(extensions)

                    ciphers = self._get_cipher_suites(message)

                    for name in server_names:
                        sni_counts[name] += 1

                    version_counts[version] += 1

                    client_hellos.append({
                        "source_ip": packet[0][1].src,
                        "destination_ip": packet[0][1].dst,
                        "source_port": int(packet[TCP].sport),
                        "destination_port": int(packet[TCP].dport),
                        "legacy_version": version,
                        "server_names": server_names,
                        "cipher_suites": ciphers,
                        "extension_types": (
                            self._get_extension_types(extensions)
                        ),
                    })

                elif isinstance(message, TLSServerHello):

                    version = self._get_version(
                        getattr(message, "version", None)
                    )

                    selected_cipher = getattr(
                        message, "cipher", None
                    )

                    version_counts[version] += 1

                    server_hellos.append({
                        "source_ip": packet[0][1].src,
                        "destination_ip": packet[0][1].dst,
                        "source_port": int(packet[TCP].sport),
                        "destination_port": int(packet[TCP].dport),
                        "legacy_version": version,
                        "selected_cipher": (
                            int(selected_cipher)
                            if selected_cipher is not None
                            else None
                        ),
                        "extension_types": (
                            self._get_extension_types(
                                getattr(message, "ext", None)
                            )
                        ),
                    })

        return {
            "total_tls_records": tls_records,
            "malformed_tls_records": malformed_records,
            "total_client_hellos": len(client_hellos),
            "total_server_hellos": len(server_hellos),
            "unique_server_names": len(sni_counts),
            "tls_version_counts": dict(version_counts),
            "server_name_counts": dict(sni_counts),
            "client_hellos": client_hellos,
            "server_hellos": server_hellos,
        }
