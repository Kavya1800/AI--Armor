import sqlite3
from datetime import datetime
import hashlib

DB_NAME = "shieldscan.db"


def get_connection():
    return sqlite3.connect(
        DB_NAME,
        timeout=30
    )


def init_db():

    conn = get_connection()

    try:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                filename TEXT,
                timestamp TEXT,
                vuln_count INTEGER,
                policy_status TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        conn.commit()

        print("✅ Database initialized successfully")

    finally:
        conn.close()


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def create_user(username: str, password: str):

    conn = get_connection()

    try:

        conn.execute(
            """
            INSERT INTO users
            (username, password_hash, created_at)
            VALUES (?, ?, ?)
            """,
            (
                username,
                hash_password(password),
                datetime.utcnow().isoformat()
            )
        )

        conn.commit()

        print(f"✅ User created: {username}")

        return True

    except sqlite3.IntegrityError:

        print(f"⚠️ User already exists: {username}")
        return False

    except Exception as e:

        print("❌ REGISTER ERROR:", e)
        return False

    finally:
        conn.close()


def verify_user(username: str, password: str):

    conn = get_connection()

    try:

        row = conn.execute(
            """
            SELECT id
            FROM users
            WHERE username = ?
            AND password_hash = ?
            """,
            (
                username,
                hash_password(password)
            )
        ).fetchone()

        return row[0] if row else None

    except Exception as e:

        print("❌ LOGIN ERROR:", e)
        return None

    finally:
        conn.close()


def log_scan(
    user_id: int,
    filename: str,
    vuln_count: int,
    policy_status: str
):

    conn = get_connection()

    try:

        conn.execute(
            """
            INSERT INTO scans
            (
                user_id,
                filename,
                timestamp,
                vuln_count,
                policy_status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                user_id,
                filename,
                datetime.utcnow().isoformat(),
                vuln_count,
                policy_status
            )
        )

        conn.commit()

    except Exception as e:

        print("❌ LOG SCAN ERROR:", e)

    finally:
        conn.close()


def get_user_audit_logs(user_id: int):

    conn = get_connection()

    try:

        rows = conn.execute(
            """
            SELECT
                filename,
                timestamp,
                vuln_count,
                policy_status
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 30
            """,
            (user_id,)
        ).fetchall()

        return [
            {
                "filename": row[0],
                "timestamp": row[1],
                "vuln_count": row[2],
                "policy_status": row[3]
            }
            for row in rows
        ]

    except Exception as e:

        print("❌ AUDIT LOG ERROR:", e)
        return []

    finally:
        conn.close()


init_db()