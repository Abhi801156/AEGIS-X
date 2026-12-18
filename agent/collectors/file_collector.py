from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from agent.events.event_model import SecurityEvent


class FileEventHandler(FileSystemEventHandler):
    """
    Converts filesystem changes into AEGIS-X security events.
    """

    def __init__(self, event_queue, logger):
        super().__init__()

        self.event_queue = event_queue
        self.logger = logger

    def _create_event(self, event_type, path, extra_data=None):
        """Create and send a filesystem security event."""

        data = {
            "path": str(path),
        }

        if extra_data:
            data.update(extra_data)

        event = SecurityEvent(
            event_type=event_type,
            source="FILE_COLLECTOR",
            data=data,
        )

        self.event_queue.put(event)

        self.logger.info(
            f"File event detected: {event_type} | {path}"
        )

    def on_created(self, event):
        if event.is_directory:
            return

        self._create_event(
            "FILE_CREATED",
            event.src_path,
        )

    def on_modified(self, event):
        if event.is_directory:
            return

        self._create_event(
            "FILE_MODIFIED",
            event.src_path,
        )

    def on_deleted(self, event):
        if event.is_directory:
            return

        self._create_event(
            "FILE_DELETED",
            event.src_path,
        )

    def on_moved(self, event):
        if event.is_directory:
            return

        self._create_event(
            "FILE_MOVED",
            event.src_path,
            {
                "destination_path": event.dest_path,
            },
        )


class FileCollector:
    """
    Monitors selected user directories for filesystem changes.
    """

    def __init__(self, event_queue, logger, paths):
        self.event_queue = event_queue
        self.logger = logger
        self.paths = paths

        self.observer = Observer()
        self.handler = FileEventHandler(
            event_queue,
            logger,
        )

    def start(self):
        """Start filesystem monitoring."""

        for path in self.paths:

            path = Path(path)

            if not path.exists():
                self.logger.warning(
                    f"Monitored path does not exist: {path}"
                )
                continue

            self.observer.schedule(
                self.handler,
                str(path),
                recursive=True,
            )

            self.logger.info(
                f"File monitoring enabled: {path}"
            )

        self.observer.start()

        self.logger.info(
            "File collector started."
        )

        try:
            while self.observer.is_alive():
                self.observer.join(1)

        finally:
            self.stop()

    def stop(self):
        """Stop filesystem monitoring."""

        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join(timeout=3)

        self.logger.info(
            "File collector stopped."
        )