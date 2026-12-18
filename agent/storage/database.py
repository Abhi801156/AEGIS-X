import sqlite3
from pathlib import Path

from agent.config.settings import DATABASE_PATH
from agent.events.event_model import SecurityEvent


class Database:
    """
    SQLite database used for storing AEGIS-X security events.
    """

    def __init__(self, database_path: Path = DATABASE_PATH):
        self.database_path = database_path

        # Make sure the parent directory exists
        self.database_path.parent.mkdir(parents=True, exist_ok=True)

        self._initialize_database()

    def _connect(self):
        """Create a new database connection."""
        return sqlite3.connect(self.database_path)

    def _initialize_database(self):
        """Create required database tables."""

        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    data TEXT NOT NULL
                )
                """
            )

            connection.commit()

    def save_event(self, event: SecurityEvent):
        """Save a security event to the database."""

        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO events
                (event_id, timestamp, event_type, source, data)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.timestamp.isoformat(),
                    event.event_type,
                    event.source,
                    str(event.data),
                ),
            )

            connection.commit()

    def get_event_count(self) -> int:
        """Return the total number of stored events."""

        with self._connect() as connection:
            cursor = connection.execute(
                "SELECT COUNT(*) FROM events"
            )

            return cursor.fetchone()[0]