import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.abspath(
    os.path.join(BASE_DIR, "..", "database", "soc.db")
)


def create_database():

    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)

    with sqlite3.connect(DATABASE_PATH) as connection:
        cursor = connection.cursor()

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            status TEXT,
            date TEXT
        )
        """)

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS systems (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            ip TEXT NOT NULL UNIQUE,
            role TEXT DEFAULT 'Unknown',
            status TEXT DEFAULT 'Not monitored',
            last_seen TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """)


def insert_log(ip, status, date):

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            "INSERT INTO logs (ip, status, date) VALUES (?, ?, ?)",
            (ip, status, date)
        )
def add_system(name, ip, role="Unknown"):

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            INSERT INTO systems (name, ip, role)
            VALUES (?, ?, ?)
            """,
            (name, ip, role)
        )


def get_systems():

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            "SELECT * FROM systems ORDER BY id DESC"
        ).fetchall()

        return [dict(row) for row in rows]