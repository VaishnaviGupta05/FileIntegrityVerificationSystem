
import time
from pathlib import Path

from core.monitor import start_monitoring


def wait_for_event(events, event_type, timeout=5):
    start = time.time()

    while time.time() - start < timeout:
        if any(event["event"] == event_type for event in events):
            return True
        time.sleep(0.1)

    return False


def test_monitor_detects_file_creation(tmp_path):
    events = []

    observer = start_monitoring(
        tmp_path,
        callback=events.append
    )

    try:
        test_file = Path(tmp_path) / "monitor_test.txt"
        test_file.write_text("FIVS test")

        assert wait_for_event(events, "CREATED")
    finally:
        observer.stop()
        observer.join(timeout=5)
