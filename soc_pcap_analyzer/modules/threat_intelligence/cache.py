
"""SQLite-based cache for threat intelligence lookups."""

import json
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta, timezone


class ThreatIntelCache:

    def __init__(self, db_path="data/threat_intelligence.db", expiry_hours=24):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.expiry_hours = expiry_hours

        self._initialize_database()

    def _connect(self):
        return sqlite3.connect(self.db_path)

    def _initialize_database(self):
        with self._connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS intelligence_cache (
                    indicator TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    result TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (indicator, provider)
                )
            """)

    def set(self, indicator, provider, result):
        """Save an intelligence result in the cache."""

        created_at = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:
            connection.execute("""
                INSERT INTO intelligence_cache
                (indicator, provider, result, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(indicator, provider)
                DO UPDATE SET
                    result = excluded.result,
                    created_at = excluded.created_at
            """, (
                indicator.lower(),
                provider.lower(),
                json.dumps(result),
                created_at,
            ))

    def get(self, indicator, provider):
        """Return a cached result if it has not expired."""

        with self._connect() as connection:
            row = connection.execute("""
                SELECT result, created_at
                FROM intelligence_cache
                WHERE indicator = ? AND provider = ?
            """, (
                indicator.lower(),
                provider.lower(),
            )).fetchone()

        if row is None:
            return None

        result_json, created_at = row

        try:
            cached_time = datetime.fromisoformat(created_at)
            expiry_time = cached_time + timedelta(
                hours=self.expiry_hours
            )

            if datetime.now(timezone.utc) >= expiry_time:
                return None

            return json.loads(result_json)

        except (ValueError, json.JSONDecodeError):
            return None

    def delete_expired(self):
        """Remove expired cache entries."""

        expiry_time = datetime.now(timezone.utc) - timedelta(
            hours=self.expiry_hours
        )

        with self._connect() as connection:
            cursor = connection.execute("""
                DELETE FROM intelligence_cache
                WHERE created_at < ?
            """, (expiry_time.isoformat(),))

            return cursor.rowcount
