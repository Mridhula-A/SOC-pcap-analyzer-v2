
import hashlib
import json

from datetime import datetime, timezone
from pathlib import Path

from .evidence_manager import EvidenceManager


class EvidenceManifestExporter:
    """Export and verify portable investigation evidence manifests."""

    def __init__(self, evidence_manager):
        if not isinstance(evidence_manager, EvidenceManager):
            raise TypeError("An EvidenceManager instance is required")

        self.manager = evidence_manager

    @staticmethod
    def _canonical_json(data):
        return json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    @classmethod
    def _calculate_manifest_hash(cls, payload):
        return hashlib.sha256(
            cls._canonical_json(payload)
        ).hexdigest()

    def export_case_manifest(self, case_id, output_path):
        """Export a case and its complete evidence history to JSON."""

        case = self.manager.get_case(case_id)

        if case is None:
            raise ValueError("Investigation case does not exist")

        evidence_records = self.manager.list_evidence(case_id)

        evidence_items = []

        for evidence in evidence_records:
            evidence_id = evidence["evidence_id"]

            custody_events = self.manager.list_custody_events(
                evidence_id
            )

            evidence_items.append({
                "metadata": evidence,
                "integrity": self.manager.verify_evidence(evidence_id),
                "custody_events": custody_events,
                "custody_chain_verification": (
                    self.manager.verify_custody_chain(evidence_id)
                ),
            })

        payload = {
            "manifest_version": "1.0",
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "case": case,
            "evidence_count": len(evidence_items),
            "evidence": evidence_items,
        }

        manifest = {
            "payload": payload,
            "manifest_sha256": self._calculate_manifest_hash(payload),
        }

        output = Path(output_path).expanduser()
        output.parent.mkdir(parents=True, exist_ok=True)

        output.write_text(
            json.dumps(manifest, indent=4, ensure_ascii=False),
            encoding="utf-8",
        )

        return {
            "output_path": str(output.resolve()),
            "manifest_sha256": manifest["manifest_sha256"],
            "evidence_count": len(evidence_items),
        }

    @classmethod
    def verify_manifest(cls, manifest_path):
        """Verify that the exported manifest payload has not changed."""

        path = Path(manifest_path)

        if not path.is_file():
            raise FileNotFoundError(
                f"Manifest not found: {path}"
            )

        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("Invalid JSON evidence manifest") from exc

        if not isinstance(manifest, dict):
            raise ValueError("Invalid evidence manifest structure")

        payload = manifest.get("payload")
        original_hash = manifest.get("manifest_sha256")

        if not isinstance(payload, dict):
            raise ValueError("Manifest payload is missing or invalid")

        if not isinstance(original_hash, str):
            raise ValueError("Manifest checksum is missing or invalid")

        calculated_hash = cls._calculate_manifest_hash(payload)

        verified = calculated_hash == original_hash

        return {
            "status": "verified" if verified else "modified",
            "integrity_verified": verified,
            "original_sha256": original_hash,
            "current_sha256": calculated_hash,
        }
