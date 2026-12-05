# 🛡️ SOC PCAP ANALYZER V2.0
### Advanced Network Threat Intelligence & Investigation Toolkit

<p align="center">
  <strong>🔍 Analyze Traffic · Detect Threats · Investigate Incidents · Preserve Evidence</strong>
</p>

<p align="center">
  A modular cybersecurity investigation platform designed to transform raw network packet captures into actionable security intelligence.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.14-blue?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/GUI-PySide6-41CD52?style=for-the-badge&logo=qt&logoColor=white" />
  <img src="https://img.shields.io/badge/Network%20Analysis-Scapy-orange?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Threat%20Intelligence-Multi--Provider-red?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Status-Active%20Development-success?style=for-the-badge" />
</p>

---

## 📌 Table of Contents

- [🚀 About the Project](#-about-the-project)
- [💡 Why SOC PCAP Analyzer?](#-why-soc-pcap-analyzer)
- [✨ Key Features](#-key-features)
- [🖥️ Desktop Application](#️-desktop-application)
- [🔬 Network Analysis Modules](#-network-analysis-modules)
- [🧠 Threat Intelligence Integration](#-threat-intelligence-integration)
- [🎯 MITRE ATT&CK Mapping](#-mitre-attck-mapping)
- [🗂️ Digital Evidence Management](#️-digital-evidence-management)
- [📊 Investigation Reporting](#-investigation-reporting)
- [🏗️ System Architecture](#️-system-architecture)
- [⚙️ Technology Stack](#️-technology-stack)
- [📥 Installation](#-installation)
- [🔑 API Configuration](#-api-configuration)
- [▶️ Running the Application](#️-running-the-application)
- [🧪 Testing](#-testing)
- [🔐 Security and Privacy](#-security-and-privacy)
- [🛣️ Future Enhancements](#️-future-enhancements)
- [🤝 Contributing](#-contributing)
- [📜 License](#-license)
- [👩‍💻 Author](#-author)

---

## 🚀 About the Project

**SOC PCAP Analyzer** is an advanced network security analysis and digital investigation toolkit developed to support Security Operations Center (SOC) workflows.

The platform analyzes PCAP files and extracts meaningful network intelligence through specialized analysis modules, threat detection capabilities, external threat intelligence providers, MITRE ATT&CK mapping, and digital evidence management.

Instead of manually examining packet captures using multiple disconnected tools, investigators can use one integrated desktop application to explore network activity and organize investigation results.

### 🎯 Project Mission

To simplify network threat investigation by combining packet analysis, threat intelligence, security detection, and digital evidence preservation in one modular platform.

---

## 💡 Why SOC PCAP Analyzer?

Modern network investigations involve several challenges:

- Large volumes of network traffic.
- Suspicious DNS and HTTP activity.
- Unusual communication patterns.
- Potentially malicious IP addresses.
- Difficulties correlating findings with known threats.
- Maintaining evidence integrity during investigations.
- Preparing structured investigation reports.

SOC PCAP Analyzer brings these investigation activities together in one workflow.

**Core investigation workflow:**

`PCAP Input → Packet Analysis → Threat Detection → Intelligence Enrichment → Investigation → Evidence Management → Reporting`

---

## ✨ Key Features

| Feature | Description |
|---|---|
| PCAP Forensics | Analyze packet capture files and calculate SHA-256 hashes |
| DNS Analysis | Extract and investigate DNS activity |
| TCP/UDP Flow Analysis | Examine network conversations and traffic statistics |
| HTTP Analysis | Inspect HTTP-related network activity |
| TLS Analysis | Extract TLS-related connection information |
| Port Analysis | Identify network services and port activity |
| Threat Detection | Detect suspicious network behavior using detection rules |
| Threat Intelligence | Enrich indicators using external intelligence providers |
| MITRE ATT&CK | Map relevant findings to ATT&CK techniques |
| Evidence Management | Create investigation cases and register evidence |
| Chain of Custody | Track evidence handling and verify custody integrity |
| Report Generation | Generate structured JSON and HTML reports |

---

## 🖥️ Desktop Application

SOC PCAP Analyzer includes a graphical desktop interface built with PySide6.

The dashboard provides access to the major investigation modules through a centralized navigation interface.

### Application modules

- Dashboard
- PCAP Analysis
- DNS Analysis
- TCP/UDP Flows
- HTTP Analysis
- TLS Analysis
- Port Analysis
- Threat Detection
- Threat Intelligence
- MITRE ATT&CK
- Evidence Management
- Reports

> 📸 Application screenshots will be added here as the project documentation is expanded.

---

## 🔬 Network Analysis Modules

### 1. PCAP Forensics
- Load packet capture files.
- Analyze network packet information.
- Calculate SHA-256 evidence hashes.
- Support investigation evidence workflows.

### 2. DNS Analysis
- Extract DNS queries and responses.
- Identify requested domains.
- Examine DNS activity for investigation.

### 3. TCP/UDP Flow Analysis
- Analyze network flows.
- Identify source and destination endpoints.
- Examine ports, protocols, packet counts, and traffic volumes.

### 4. HTTP Analysis
- Extract HTTP-related information.
- Examine web communication metadata.
- Support suspicious web traffic investigation.

### 5. TLS Analysis
- Extract available TLS connection information.
- Examine encrypted network communication metadata.

### 6. Port Analysis
- Identify active network ports.
- Examine service-related activity.
- Support network reconnaissance investigation.

---

## 🧠 Threat Intelligence Integration

The platform integrates three external threat intelligence providers:

| Provider | Purpose |
|---|---|
| VirusTotal | Indicator reputation and threat intelligence |
| AbuseIPDB | IP address abuse reputation |
| AlienVault OTX | Open threat intelligence and indicator enrichment |

### Intelligence workflow

1. Extract an indicator from network analysis.
2. Submit the indicator to configured providers.
3. Collect available intelligence responses.
4. Normalize provider results.
5. Present the results for investigation.

**API keys are optional.** Providers require their own valid API credentials to perform authenticated lookups.

---

## 🎯 MITRE ATT&CK Mapping

The platform includes a MITRE ATT&CK mapping module to help investigators connect relevant security findings with the ATT&CK knowledge base.

This provides a structured way to organize observed behavior in a recognized adversary-technique framework.

---

## 🗂️ Digital Evidence Management

Digital evidence handling is an important part of security investigations.

SOC PCAP Analyzer includes:

- Investigation case creation.
- Evidence registration.
- Evidence metadata management.
- SHA-256 integrity verification.
- Chain-of-custody event tracking.
- Custody-chain verification.
- Evidence manifest export.

### Evidence investigation workflow

`Create Case → Register Evidence → Verify Integrity → Track Custody → Export Manifest`

These capabilities support organized evidence handling and integrity checks. They do not independently establish legal admissibility or replace an organization's forensic procedures.

---

## 📊 Investigation Reporting

Generate structured investigation reports in:

- **JSON** – machine-readable investigation results.
- **HTML** – browser-friendly investigation reports.

Reports can help organize network analysis findings, threat detection results, and evidence information.

---

## 🏗️ System Architecture

The project follows a modular Python architecture.

```text
SOC-PCAP-Analyzer-v2/
│
├── src/
│   └── soc_pcap_analyzer/
│       │
│       ├── core/
│       │   ├── evidence.py
│       │   ├── evidence_manager.py
│       │   ├── evidence_manifest.py
│       │   └── pcap_forensics.py
│       │
│       ├── gui/
│       │   └── main.py
│       │
│       ├── modules/
│       │   ├── dns/
│       │   ├── flows/
│       │   ├── http/
│       │   ├── tls/
│       │   ├── ports/
│       │   ├── reporting/
│       │   ├── threat_detection/
│       │   ├── threat_intelligence/
│       │   └── mitre_attack/
│       │
│       ├── cli.py
│       └── __main__.py
│
├── tests/
├── run_gui.py
├── pyproject.toml
├── README.md
└── SOC-PCAP-Analyzer.spec
```

---

## ⚙️ Technology Stack

| Technology | Usage |
|---|---|
| Python | Core programming language |
| PySide6 | Desktop GUI |
| Scapy | Packet analysis |
| Requests | External API communication |
| Pytest | Automated testing |
| PyInstaller | Standalone application packaging |
| JSON | Structured investigation data |
| HTML | Investigation reports |
| SQLite | Evidence and case data where configured |
| MITRE ATT&CK | Adversary behavior framework |

---

## 📥 Installation

### Prerequisites

- Windows, or another supported Python environment.
- Python 3.14 or a compatible version.
- pip.
- Internet connectivity for external threat intelligence lookups.

### Clone the repository

```bash
git clone https://github.com/Mridhula-A/SOC-pcap-analyzer-v2.git
```

```bash
cd SOC-pcap-analyzer-v2
```

### Create a virtual environment

```bash
python -m venv .venv
```

### Activate the environment

**Windows PowerShell:**

```powershell
.\.venv\Scripts\Activate.ps1
```

### Install the project

```bash
pip install -e .
```

---

## 🔑 API Configuration

Create a `.env` file in the project root.

Use `.env.example` as your template:

```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key
OTX_API_KEY=your_otx_api_key
```

Replace the placeholder values with your own API keys.

Restart the application after configuration.

**Security reminder:** Never commit your real `.env` file or publish API credentials.

---

## ▶️ Running the Application

### Launch the desktop GUI

```bash
python run_gui.py
```

### Launch the CLI

```bash
python -m soc_pcap_analyzer --help
```

---

## 🧪 Testing

The project has an automated test suite covering major components.

<blockquote>
  <h3>115 Tests Passed</h3>
  The full test suite was successfully executed during project integration testing.
</blockquote>

Run the tests using:

```bash
pytest -v
```

---

## 🔐 Security and Privacy

- API credentials should remain in local environment configuration.
- Sensitive investigation data should not be committed to the public repository.
- Analyze only PCAP files you are authorized to examine.
- Validate external intelligence results before making security decisions.
- Protect investigation reports and evidence databases.

---

## 🛣️ Future Enhancements

Potential development directions include:

- Advanced network traffic visualization.
- Interactive threat investigation timelines.
- Enhanced detection rule management.
- Additional threat intelligence integrations.
- Advanced correlation between network indicators.
- More detailed investigation dashboards.
- Expanded forensic export capabilities.
- Improved deployment and distribution workflows.

---

## 🤝 Contributing

Contributions, suggestions, and improvements are welcome.

If you find a bug or have an enhancement idea:

1. Open an issue.
2. Describe the problem or proposed improvement.
3. Include relevant reproduction details.
4. Submit a contribution for review.

---

## 📜 License

No license has been specified for this repository yet. All rights are reserved by default unless a license is added. Please contact the repository owner before redistributing or reusing this project.

---

## 👩‍💻 Author

**Mridhula A.**

Cybersecurity Project Developer

### Project

**SOC PCAP Analyzer – Advanced Network Threat Intelligence & Investigation Toolkit**

<p align="center">
  <strong>🔍 Analyze. Detect. Investigate. Protect.</strong>
</p>

<p align="center">
  Built to support smarter and more structured network security investigations.
</p>

---

<p align="center">
  ⭐ If you find this project interesting, consider starring the repository!
</p>
