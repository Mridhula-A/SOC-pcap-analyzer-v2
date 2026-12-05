
"""JSON and HTML reporting engine."""

import hashlib
import html
import json

from datetime import datetime, timezone
from pathlib import Path

from ...core.evidence_manifest import EvidenceManifestExporter


class ReportGenerator:
    """Generate structured JSON and HTML investigation reports."""

    REPORT_VERSION = "1.0"

    @staticmethod
    def _validate_analysis(analysis):
        if not isinstance(analysis, dict):
            raise ValueError("Analysis result must be a dictionary.")

        if not isinstance(analysis.get("alerts"), list):
            raise ValueError("Analysis result must contain an alerts list.")

        for alert in analysis["alerts"]:
            if not isinstance(alert, dict):
                raise ValueError("Every alert must be a dictionary.")

    @staticmethod
    def _calculate_file_hash(file_path):
        path = Path(file_path)

        if not path.is_file():
            return None

        digest = hashlib.sha256()

        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)

        return digest.hexdigest()

    @staticmethod
    def _get_severity_summary(alerts):
        severities = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

        return {
            severity: sum(
                1 for alert in alerts
                if alert.get("severity") == severity
            )
            for severity in severities
        }

    @staticmethod
    def _get_mitre_summary(alerts):
        summary = {
            "mapped_alerts": 0,
            "not_applicable_alerts": 0,
            "unmapped_alerts": 0,
            "techniques": {},
        }

        for alert in alerts:
            mapping = alert.get("mitre_attack", {})
            status = mapping.get("status")

            if status == "mapped":
                summary["mapped_alerts"] += 1
            elif status == "not_applicable":
                summary["not_applicable_alerts"] += 1
            elif status == "unmapped":
                summary["unmapped_alerts"] += 1

            for technique in mapping.get("techniques", []):
                technique_id = technique.get("technique_id")

                if not technique_id:
                    continue

                if technique_id not in summary["techniques"]:
                    summary["techniques"][technique_id] = {
                        "name": technique.get("name"),
                        "tactics": technique.get("tactics", []),
                        "alert_count": 0,
                    }

                summary["techniques"][technique_id]["alert_count"] += 1

        return summary

    @staticmethod
    def _get_evidence_manifest_info(manifest_path):
        if manifest_path is None:
            return {
                "provided": False,
                "verification": None,
                "case": None,
                "evidence_count": 0,
            }

        path = Path(manifest_path).expanduser()

        verification = EvidenceManifestExporter.verify_manifest(path)

        manifest = json.loads(path.read_text(encoding="utf-8"))
        payload = manifest["payload"]

        return {
            "provided": True,
            "manifest_path": str(path.resolve()),
            "manifest_sha256": verification["current_sha256"],
            "verification": verification,
            "case": payload.get("case"),
            "evidence_count": payload.get("evidence_count", 0),
        }

    def build_report(self, analysis, evidence_manifest_path=None):
        """Build a complete structured investigation report."""

        self._validate_analysis(analysis)

        alerts = analysis["alerts"]
        pcap_file = analysis.get("pcap_file")

        pcap_metadata = {
            "file_path": pcap_file,
            "sha256": None,
            "exists": False,
        }

        if pcap_file:
            path = Path(pcap_file).expanduser()

            if path.is_file():
                pcap_metadata["exists"] = True
                pcap_metadata["sha256"] = self._calculate_file_hash(path)
                pcap_metadata["file_size_bytes"] = path.stat().st_size

        report = {
            "report_version": self.REPORT_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "report_type": "SOC PCAP Investigation Report",
            "summary": {
                "pcap_file": pcap_file,
                "total_packets": analysis.get("total_packets", 0),
                "total_alerts": len(alerts),
                "severity_counts": self._get_severity_summary(alerts),
                "mitre_attack": self._get_mitre_summary(alerts),
            },
            "pcap_metadata": pcap_metadata,
            "evidence_manifest": self._get_evidence_manifest_info(
                evidence_manifest_path
            ),
            "alerts": alerts,
        }

        return report

    def generate_json_report(
        self,
        analysis,
        output_path,
        evidence_manifest_path=None,
    ):
        """Generate a JSON investigation report."""

        report = self.build_report(
            analysis,
            evidence_manifest_path,
        )

        output = Path(output_path).expanduser()
        output.parent.mkdir(parents=True, exist_ok=True)

        output.write_text(
            json.dumps(report, indent=4, ensure_ascii=False),
            encoding="utf-8",
        )

        return {
            "status": "success",
            "format": "json",
            "output_path": str(output.resolve()),
            "total_alerts": report["summary"]["total_alerts"],
        }

    def generate_html_report(
        self,
        analysis,
        output_path,
        evidence_manifest_path=None,
    ):
        """Generate a readable HTML investigation report."""

        report = self.build_report(
            analysis,
            evidence_manifest_path,
        )

        summary = report["summary"]
        severity_counts = summary["severity_counts"]
        mitre = summary["mitre_attack"]

        alert_rows = []

        for alert in report["alerts"]:
            mapping = alert.get("mitre_attack", {})
            techniques = mapping.get("techniques", [])

            technique_names = ", ".join(
                f"{item.get('technique_id', 'Unknown')} - "
                f"{item.get('name', 'Unknown')}"
                for item in techniques
            ) or "Not mapped"

            alert_rows.append(
                "<tr>"
                f"<td>{html.escape(str(alert.get('rule_id', '')))}</td>"
                f"<td>{html.escape(str(alert.get('severity', '')))}</td>"
                f"<td>{html.escape(str(alert.get('title', '')))}</td>"
                f"<td>{html.escape(str(alert.get('description', '')))}</td>"
                f"<td>{html.escape(technique_names)}</td>"
                "</tr>"
            )

        evidence = report["evidence_manifest"]
        evidence_status = "Not provided"

        if evidence["provided"]:
            evidence_status = evidence["verification"]["status"]

        technique_rows = []

        for technique_id, item in mitre["techniques"].items():
            technique_rows.append(
                "<tr>"
                f"<td>{html.escape(technique_id)}</td>"
                f"<td>{html.escape(str(item['name']))}</td>"
                f"<td>{html.escape(', '.join(item['tactics']))}</td>"
                f"<td>{item['alert_count']}</td>"
                "</tr>"
            )

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SOC PCAP Investigation Report</title>
<style>
body {{
    font-family: Arial, sans-serif;
    margin: 35px;
    background: #f4f6f9;
    color: #202938;
}}
header {{
    background: #172554;
    color: white;
    padding: 25px;
    border-radius: 8px;
}}
section {{
    background: white;
    padding: 20px;
    margin-top: 20px;
    border-radius: 8px;
}}
table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 12px;
}}
th, td {{
    border: 1px solid #dce2ea;
    padding: 10px;
    text-align: left;
    overflow-wrap: anywhere;
}}
th {{
    background: #e9eef7;
}}
.metric {{
    display: inline-block;
    padding: 12px 18px;
    margin: 5px;
    background: #edf2f7;
    border-radius: 6px;
}}
footer {{
    margin-top: 25px;
    color: #667085;
    font-size: 12px;
}}
</style>
</head>
<body>
<header>
<h1>SOC PCAP Investigation Report</h1>
<p>Generated: {html.escape(report['generated_at'])}</p>
<p>Report Version: {self.REPORT_VERSION}</p>
</header>

<section>
<h2>Executive Summary</h2>
<div class="metric">Packets: {summary['total_packets']}</div>
<div class="metric">Alerts: {summary['total_alerts']}</div>
<p>PCAP: {html.escape(str(summary['pcap_file'] or 'Not specified'))}</p>
</section>

<section>
<h2>Threat Severity Summary</h2>
<table>
<tr><th>Severity</th><th>Alert Count</th></tr>
{''.join(
    f'<tr><td>{severity}</td><td>{count}</td></tr>'
    for severity, count in severity_counts.items()
)}
</table>
</section>

<section>
<h2>MITRE ATT&CK Summary</h2>
<p>Mapped alerts: {mitre['mapped_alerts']}</p>
<p>Not applicable: {mitre['not_applicable_alerts']}</p>
<p>Unmapped alerts: {mitre['unmapped_alerts']}</p>
<table>
<tr><th>Technique ID</th><th>Name</th><th>Tactics</th><th>Alert Count</th></tr>
{''.join(technique_rows) or '<tr><td colspan="4">No mapped techniques</td></tr>'}
</table>
</section>

<section>
<h2>Detection Findings</h2>
<table>
<tr>
<th>Rule ID</th>
<th>Severity</th>
<th>Title</th>
<th>Description</th>
<th>ATT&CK Techniques</th>
</tr>
{''.join(alert_rows) or '<tr><td colspan="5">No alerts detected</td></tr>'}
</table>
</section>

<section>
<h2>PCAP Integrity</h2>
<p>File exists: {report['pcap_metadata']['exists']}</p>
<p>SHA-256: {html.escape(str(report['pcap_metadata']['sha256'] or 'Unavailable'))}</p>
</section>

<section>
<h2>Evidence Manifest</h2>
<p>Manifest verification: {html.escape(str(evidence_status))}</p>
<p>Evidence count: {evidence['evidence_count']}</p>
</section>

<footer>
<p>Generated by SOC PCAP Analyzer. Detection findings are indicators
for investigation and do not independently prove malicious intent.</p>
</footer>
</body>
</html>
"""

        output = Path(output_path).expanduser()
        output.parent.mkdir(parents=True, exist_ok=True)

        output.write_text(html_content, encoding="utf-8")

        return {
            "status": "success",
            "format": "html",
            "output_path": str(output.resolve()),
            "total_alerts": report["summary"]["total_alerts"],
        }
