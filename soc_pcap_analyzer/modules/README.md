# Module development map

Create each module as an independent package with a stable input/output contract.
The first milestone implements the shared capture reader and evidence hashing.

Planned packages:
- `pcap_forensics`
- `protocol_session`
- `threat_detection`
- `threat_intelligence`
- `evidence_management`
- `mitre_mapping`
- `reporting`

Do not add opaque machine-learning/anomaly detection. Detection rules should be explicit,
explainable, and tested against labelled sample captures.
