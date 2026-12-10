import sqlite3

DATABASE_PATH = "secureshare.db"

connection = sqlite3.connect(DATABASE_PATH)
cursor = connection.cursor()

columns = [
    row[1]
    for row in cursor.execute("PRAGMA table_info(files)").fetchall()
]

if "deleted_at" not in columns:
    cursor.execute(
        "ALTER TABLE files ADD COLUMN deleted_at DATETIME"
    )
    connection.commit()
    print("SUCCESS: deleted_at column added.")
else:
    print("INFO: deleted_at column already exists.")

connection.close()