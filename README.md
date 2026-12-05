# SOC PCAP Analyzer v2.0

A modular Python network-forensics toolkit with a shared analysis engine and CLI/desktop frontends.

## Current implementation (Milestone 1)
- PCAP/PCAPNG ingestion using Scapy
- Packet, protocol, endpoint and capture-time summary
- SHA-256 evidence hashing
- JSON output
- Initial automated tests

The seven planned modules are being built incrementally. This starter is **not yet the complete v2.0 product**.

## Windows setup (PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

If PowerShell blocks activation, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## Linux setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

## Run

```bash
soc-pcap analyze path/to/capture.pcap --output reports/summary.json
soc-pcap hash path/to/capture.pcap
pytest
```

You can also run without installing the command:
```bash
python -m soc_pcap_analyzer analyze path/to/capture.pcap
```

## Planned modules
1. PCAP Forensics
2. Protocol & Session Analysis
3. Advanced Threat Detection
4. Threat Intelligence (optional online enrichment)
5. Network Evidence Management
6. MITRE ATT&CK Mapping
7. Reporting Engine

Original capture files are read-only inputs; analysis results are written separately.
