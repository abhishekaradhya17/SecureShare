import sqlite3
from pathlib import Path

db_path = Path("secureshare.db").resolve()

if not db_path.is_file():
    raise SystemExit(f"Database not found: {db_path}")

connection = sqlite3.connect(db_path)

try:
    columns = {
        row[1]
        for row in connection.execute("PRAGMA table_info(files)").fetchall()
    }

    if not columns:
        raise SystemExit("The files table was not found.")

    migrations = {
        "scan_status": (
            "ALTER TABLE files ADD COLUMN "
            "scan_status VARCHAR NOT NULL DEFAULT 'pending'"
        ),
        "scan_result": (
            "ALTER TABLE files ADD COLUMN scan_result TEXT"
        ),
        "scanned_at": (
            "ALTER TABLE files ADD COLUMN scanned_at DATETIME"
        ),
    }

    for column_name, statement in migrations.items():
        if column_name not in columns:
            connection.execute(statement)
            print(f"Added column: {column_name}")
        else:
            print(f"Already exists: {column_name}")

    connection.commit()

    print("\nMigration successful.")
    print("Database:", db_path)

finally:
    connection.close()
