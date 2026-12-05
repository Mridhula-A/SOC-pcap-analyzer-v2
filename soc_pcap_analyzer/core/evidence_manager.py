
import hashlib
import json
import sqlite3
import uuid

from datetime import datetime, timezone
from pathlib import Path


class EvidenceManager:
    """Manage investigation cases, digital evidence and custody records."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db_path="data/evidence.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_database()

    def _connect(self):
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @staticmethod
    def _current_timestamp():
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def calculate_sha256(file_path):
        file_path = Path(file_path)

        if not file_path.is_file():
            raise FileNotFoundError(f"Evidence file not found: {file_path}")

        digest = hashlib.sha256()

        with file_path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)

        return digest.hexdigest()

    def _initialize_database(self):
        with self._connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    case_name TEXT NOT NULL,
                    description TEXT,
                    examiner TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    registered_by TEXT NOT NULL,
                    registered_at TEXT NOT NULL,
                    FOREIGN KEY (case_id)
                        REFERENCES cases(case_id)
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS custody_events (
                    event_id TEXT PRIMARY KEY,
                    evidence_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    handled_by TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    UNIQUE (evidence_id, sequence),
                    FOREIGN KEY (evidence_id)
                        REFERENCES evidence(evidence_id)
                )
            """)

    def create_case(self, case_name, examiner, description=""):
        if not isinstance(case_name, str) or not case_name.strip():
            raise ValueError("Case name cannot be empty")

        if not isinstance(examiner, str) or not examiner.strip():
            raise ValueError("Examiner cannot be empty")

        if not isinstance(description, str):
            raise ValueError("Description must be a string")

        case_id = f"CASE-{uuid.uuid4().hex[:12].upper()}"

        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO cases
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    case_name.strip(),
                    description.strip(),
                    examiner.strip(),
                    self._current_timestamp(),
                ),
            )

        return self.get_case(case_id)

    def get_case(self, case_id):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM cases WHERE case_id = ?",
                (case_id,),
            ).fetchone()

        return dict(row) if row else None

    def list_cases(self):
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM cases ORDER BY created_at DESC"
            ).fetchall()

        return [dict(row) for row in rows]

    @staticmethod
    def _calculate_custody_hash(record):
        """Calculate a deterministic hash for one custody event."""

        contents = {
            "event_id": record["event_id"],
            "evidence_id": record["evidence_id"],
            "sequence": record["sequence"],
            "action": record["action"],
            "handled_by": record["handled_by"],
            "notes": record["notes"],
            "timestamp": record["timestamp"],
            "previous_hash": record["previous_hash"],
        }

        serialized = json.dumps(
            contents,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        return hashlib.sha256(serialized).hexdigest()

    def _append_custody_event(
        self,
        connection,
        evidence_id,
        action,
        handled_by,
        notes="",
    ):
        """Append an event while the caller holds a database transaction."""

        previous = connection.execute(
            """
            SELECT sequence, record_hash
            FROM custody_events
            WHERE evidence_id = ?
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (evidence_id,),
        ).fetchone()

        sequence = previous["sequence"] + 1 if previous else 1
        previous_hash = (
            previous["record_hash"]
            if previous
            else self.GENESIS_HASH
        )

        record = {
            "event_id": f"EVT-{uuid.uuid4().hex[:12].upper()}",
            "evidence_id": evidence_id,
            "sequence": sequence,
            "action": action.strip(),
            "handled_by": handled_by.strip(),
            "notes": notes.strip(),
            "timestamp": self._current_timestamp(),
            "previous_hash": previous_hash,
        }

        record["record_hash"] = self._calculate_custody_hash(record)

        connection.execute(
            """
            INSERT INTO custody_events (
                event_id,
                evidence_id,
                sequence,
                action,
                handled_by,
                notes,
                timestamp,
                previous_hash,
                record_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            tuple(record.values()),
        )

        return record

    def register_evidence(
        self,
        case_id,
        file_path,
        registered_by,
    ):
        """Register evidence and automatically record its collection."""

        if not isinstance(registered_by, str) or not registered_by.strip():
            raise ValueError("Registered by cannot be empty")

        if self.get_case(case_id) is None:
            raise ValueError("Investigation case does not exist")

        path = Path(file_path).expanduser()

        if not path.is_file():
            raise FileNotFoundError(f"Evidence file not found: {path}")

        path = path.resolve()
        file_hash = self.calculate_sha256(path)

        evidence_id = f"EVD-{uuid.uuid4().hex[:12].upper()}"

        record = {
            "evidence_id": evidence_id,
            "case_id": case_id,
            "filename": path.name,
            "file_path": str(path),
            "file_size": path.stat().st_size,
            "sha256": file_hash,
            "registered_by": registered_by.strip(),
            "registered_at": self._current_timestamp(),
        }

        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO evidence (
                    evidence_id, case_id, filename, file_path,
                    file_size, sha256, registered_by, registered_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                tuple(record.values()),
            )

            self._append_custody_event(
                connection,
                evidence_id,
                "registered",
                registered_by,
                "Evidence initially registered in the investigation case.",
            )

        return record

    def get_evidence(self, evidence_id):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()

        return dict(row) if row else None

    def list_evidence(self, case_id):
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM evidence
                WHERE case_id = ?
                ORDER BY registered_at DESC
                """,
                (case_id,),
            ).fetchall()

        return [dict(row) for row in rows]

    def verify_evidence(self, evidence_id):
        """Compare the current file hash with its registered hash."""

        evidence = self.get_evidence(evidence_id)

        if evidence is None:
            raise ValueError("Evidence record does not exist")

        path = Path(evidence["file_path"])

        if not path.is_file():
            return {
                "evidence_id": evidence_id,
                "status": "missing",
                "integrity_verified": False,
            }

        current_hash = self.calculate_sha256(path)
        verified = current_hash == evidence["sha256"]

        return {
            "evidence_id": evidence_id,
            "original_sha256": evidence["sha256"],
            "current_sha256": current_hash,
            "status": "verified" if verified else "modified",
            "integrity_verified": verified,
        }

    def add_custody_event(
        self,
        evidence_id,
        action,
        handled_by,
        notes="",
    ):
        """Record a new evidence handling or transfer event."""

        for value, field in (
            (action, "Action"),
            (handled_by, "Handler"),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} cannot be empty")

        if not isinstance(notes, str):
            raise ValueError("Notes must be a string")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")

            exists = connection.execute(
                """
                SELECT evidence_id FROM evidence
                WHERE evidence_id = ?
                """,
                (evidence_id,),
            ).fetchone()

            if exists is None:
                raise ValueError("Evidence record does not exist")

            return self._append_custody_event(
                connection,
                evidence_id,
                action,
                handled_by,
                notes,
            )

    def list_custody_events(self, evidence_id):
        """Return custody history in chronological order."""

        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM custody_events
                WHERE evidence_id = ?
                ORDER BY sequence ASC
                """,
                (evidence_id,),
            ).fetchall()

        return [dict(row) for row in rows]

    def verify_custody_chain(self, evidence_id):
        """Verify event hashes, sequence numbers and hash links."""

        if self.get_evidence(evidence_id) is None:
            raise ValueError("Evidence record does not exist")

        events = self.list_custody_events(evidence_id)

        expected_previous_hash = self.GENESIS_HASH

        for expected_sequence, event in enumerate(events, start=1):
            if event["sequence"] != expected_sequence:
                return {
                    "evidence_id": evidence_id,
                    "status": "invalid",
                    "integrity_verified": False,
                    "reason": "Invalid event sequence",
                }

            if event["previous_hash"] != expected_previous_hash:
                return {
                    "evidence_id": evidence_id,
                    "status": "invalid",
                    "integrity_verified": False,
                    "reason": "Previous hash link mismatch",
                }

            calculated_hash = self._calculate_custody_hash(event)

            if calculated_hash != event["record_hash"]:
                return {
                    "evidence_id": evidence_id,
                    "status": "invalid",
                    "integrity_verified": False,
                    "reason": "Event hash mismatch",
                }

            expected_previous_hash = event["record_hash"]

        if not events:
            return {
                "evidence_id": evidence_id,
                "status": "invalid",
                "integrity_verified": False,
                "reason": "No custody events found",
            }

        return {
            "evidence_id": evidence_id,
            "status": "verified",
            "integrity_verified": True,
            "event_count": len(events),
        }
