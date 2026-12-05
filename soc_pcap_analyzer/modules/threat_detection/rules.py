
"""Configurable thresholds and indicators for threat detection."""

# Number of distinct destination ports from one source IP
# within the capture before raising a possible port-scan alert.
PORT_SCAN_UNIQUE_PORTS = 15

# Number of distinct destination IPs contacted by one source
# before raising a possible network-scan alert.
NETWORK_SCAN_UNIQUE_HOSTS = 20

# Repeated TCP SYN packets to one destination and port.
SYN_FLOOD_PACKETS = 100

# Repeated connections to common authentication services.
BRUTE_FORCE_ATTEMPTS = 10

AUTHENTICATION_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    3389: "RDP",
}

# DNS names containing these patterns are flagged for review.
# These are heuristics, not proof of malicious activity.
SUSPICIOUS_DOMAIN_PATTERNS = (
    ".tk",
    ".top",
    ".xyz",
    ".click",
    ".work",
    ".gq",
)

# HTTP request indicators commonly associated with probing.
SUSPICIOUS_HTTP_PATTERNS = (
    "../",
    "/etc/passwd",
    "wp-admin",
    "phpmyadmin",
    "cmd=",
    "union select",
    "<script",
)

# Add verified indicators here when available.
# Do not add random or unverified addresses.
KNOWN_MALICIOUS_IPS = set()
KNOWN_MALICIOUS_DOMAINS = set()
