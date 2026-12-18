from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid


@dataclass
class SecurityEvent:
    """
    Standard event structure used throughout AEGIS-X.
    """

    event_type: str
    source: str

    timestamp: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    event_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """
        Convert the event into a dictionary.
        """

        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "source": self.source,
            "data": self.data,
        }