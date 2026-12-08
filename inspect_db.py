
import sqlite3
from pathlib import Path

db_path = Path("data/integrity.db")

print("Database exists:", db_path.exists())

if db_path.exists():
    connection = sqlite3.connect(str(db_path))

    tables = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()

    print("\nDATABASE TABLES:")

    for table in tables:
        table_name = table[0]
        print("\nTable:", table_name)

        columns = connection.execute(
            f"PRAGMA table_info({table_name})"
        ).fetchall()

        for column in columns:
            print(column)

    connection.close()
