
import sqlite3
from pathlib import Path
from datetime import datetime, timezone


# Database location
# Database location
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DB_PATH = DATA_DIR / "integrity.db"

def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(DB_PATH))
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():
    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                monitored_directory TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                total_files INTEGER NOT NULL,
                unchanged INTEGER NOT NULL,
                modified INTEGER NOT NULL,
                added INTEGER NOT NULL,
                deleted INTEGER NOT NULL,
                errors INTEGER NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS file_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                status TEXT NOT NULL,
                old_hash TEXT,
                current_hash TEXT,
                error_message TEXT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS realtime_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        connection.commit()

    finally:
        connection.close()


def save_scan_result(result):
    initialize_database()

    connection = get_connection()

    try:
        summary = result["summary"]

        cursor = connection.execute("""
            INSERT INTO scan_history (
                scan_time,
                monitored_directory,
                algorithm,
                total_files,
                unchanged,
                modified,
                added,
                deleted,
                errors
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            datetime.now(timezone.utc).isoformat(),
            result["root"],
            result["algorithm"],
            summary["total"],
            summary["unchanged"],
            summary["modified"],
            summary["added"],
            summary["deleted"],
            summary["errors"]
        ))

        scan_id = cursor.lastrowid

        for item in result.get("results", []):
            connection.execute("""
                INSERT INTO file_events (
                    scan_id,
                    file_path,
                    status,
                    old_hash,
                    current_hash,
                    error_message
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                scan_id,
                item.get("file", ""),
                item.get("status", "UNKNOWN"),
                item.get("old_hash"),
                item.get("current_hash"),
                item.get("error_message") or item.get("error")
            ))

        connection.commit()
        return scan_id

    finally:
        connection.close()


def get_scan_history(limit=20):
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT *
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def get_scan_events(scan_id):
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT *
            FROM file_events
            WHERE scan_id = ?
           ORDER BY id ASC
        """, (scan_id,)).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def save_realtime_event(event):
    initialize_database()

    connection = get_connection()

    try:
        connection.execute("""
            INSERT INTO realtime_events (
                event_type,
                file_path,
                timestamp
            )
            VALUES (?, ?, ?)
        """, (
            event["event"],
            event["file"],
            event["timestamp"]
        ))

        connection.commit()

    finally:
        connection.close()


def get_realtime_events(limit=50):
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT *
            FROM realtime_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()
