
import time
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from database.db import initialize_database, save_realtime_event


class IntegrityEventHandler(FileSystemEventHandler):

    def __init__(self, callback=None):
        self.callback = callback
        initialize_database()

    def process_event(self, event_type, path):
        event = {
            "event": event_type,
            "file": str(path),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }

        print(f"[FIVS ALERT] {event}")
        save_realtime_event(event)

        if self.callback:
            self.callback(event)

    def on_created(self, event):
        if not event.is_directory:
            self.process_event("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.process_event("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.process_event("DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.process_event("RENAMED", event.dest_path)


def start_monitoring(root, callback=None):
    root = Path(root).resolve()

    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")

    handler = IntegrityEventHandler(callback)
    observer = Observer()

    observer.schedule(handler, str(root), recursive=True)
    observer.start()

    print(f"[FIVS] Real-time monitoring started: {root}")

    return observer
