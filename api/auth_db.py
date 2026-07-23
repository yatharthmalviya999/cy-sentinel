"""
CyberSentinel — Authentication Database Layer
Handles user storage, password hashing, and token management using SQLite.
"""

import os
import sys
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')
import sqlite3
import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional



# ─── Database Path ────────────────────────────────────────────────────────────

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_DIR = os.path.join(PROJECT_ROOT, "data")
DB_PATH = os.path.join(DB_DIR, "cybersentinel.db")


# ─── Database Connection ─────────────────────────────────────────────────────

def get_db():
    """Get a database connection with row factory enabled."""
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """Create the users table if it doesn't exist."""
    conn = get_db()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name   TEXT NOT NULL,
                email       TEXT UNIQUE NOT NULL COLLATE NOCASE,
                username    TEXT UNIQUE NOT NULL COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role        TEXT NOT NULL DEFAULT 'analyst',
                created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login  TIMESTAMP,
                reset_token TEXT,
                reset_token_expiry TIMESTAMP
            )
        """)
        conn.commit()
        print("✅ Auth database initialized")
    finally:
        conn.close()


# ─── Password Hashing ────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with 600 000 iterations."""
    salt = os.urandom(32)
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 600_000)
    return salt.hex() + ':' + hashed.hex()


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against its PBKDF2-HMAC-SHA256 hash."""
    try:
        salt_hex, hash_hex = password_hash.split(':')
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        actual = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 600_000)
        return secrets.compare_digest(actual, expected)
    except Exception:
        return False


# ─── User CRUD ────────────────────────────────────────────────────────────────

def create_user(full_name: str, email: str, username: str, password: str, role: str = "analyst") -> dict:
    """
    Create a new user.
    Returns the user dict on success.
    Raises ValueError if email or username already exists.
    """
    conn = get_db()
    try:
        # Check for duplicate email
        existing = conn.execute(
            "SELECT id FROM users WHERE email = ?", (email,)
        ).fetchone()
        if existing:
            raise ValueError("An account with this email already exists.")

        # Check for duplicate username
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            raise ValueError("This username is already taken.")

        # Hash password and insert
        pw_hash = hash_password(password)
        cursor = conn.execute(
            """INSERT INTO users (full_name, email, username, password_hash, role)
               VALUES (?, ?, ?, ?, ?)""",
            (full_name, email, username, pw_hash, role)
        )
        conn.commit()

        return get_user_by_id(cursor.lastrowid)

    finally:
        conn.close()


def get_user_by_id(user_id: int) -> Optional[dict]:
    """Fetch a user by ID. Returns None if not found."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT id, full_name, email, username, role, created_at, last_login FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_email(email: str) -> Optional[dict]:
    """Fetch a user by email (case-insensitive). Returns full row including hash."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_username(username: str) -> Optional[dict]:
    """Fetch a user by username (case-insensitive). Returns full row including hash."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def authenticate_user(identifier: str, password: str) -> Optional[dict]:
    """
    Authenticate by email or username + password.
    Returns user dict (without hash) on success, None on failure.
    """
    # Try email first, then username
    user = get_user_by_email(identifier) or get_user_by_username(identifier)

    if not user:
        return None

    if not verify_password(password, user['password_hash']):
        return None

    # Update last_login
    update_last_login(user['id'])

    # Return user without sensitive fields
    return {
        'id': user['id'],
        'full_name': user['full_name'],
        'email': user['email'],
        'username': user['username'],
        'role': user['role'],
        'created_at': user['created_at'],
        'last_login': datetime.now(timezone.utc).isoformat(),
    }


def update_last_login(user_id: int):
    """Update the last_login timestamp for a user."""
    conn = get_db()
    try:
        conn.execute(
            "UPDATE users SET last_login = ? WHERE id = ?",
            (datetime.now(timezone.utc).isoformat(), user_id)
        )
        conn.commit()
    finally:
        conn.close()


# ─── Password Reset ──────────────────────────────────────────────────────────

def generate_reset_token(email: str) -> Optional[str]:
    """
    Generate a password reset token for a user.
    Returns the token string, or None if user not found.
    Token expires in 1 hour.
    """
    conn = get_db()
    try:
        user = conn.execute(
            "SELECT id FROM users WHERE email = ?", (email,)
        ).fetchone()

        if not user:
            return None

        token = secrets.token_urlsafe(32)
        expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

        conn.execute(
            "UPDATE users SET reset_token = ?, reset_token_expiry = ? WHERE id = ?",
            (token, expiry, user['id'])
        )
        conn.commit()
        return token

    finally:
        conn.close()


def reset_password(token: str, new_password: str) -> bool:
    """
    Reset a user's password using a valid reset token.
    Returns True on success, False if token is invalid or expired.
    """
    conn = get_db()
    try:
        user = conn.execute(
            "SELECT id, reset_token_expiry FROM users WHERE reset_token = ?",
            (token,)
        ).fetchone()

        if not user:
            return False

        # Check expiry
        expiry = datetime.fromisoformat(user['reset_token_expiry'])
        if datetime.now(timezone.utc) > expiry:
            # Clear expired token
            conn.execute(
                "UPDATE users SET reset_token = NULL, reset_token_expiry = NULL WHERE id = ?",
                (user['id'],)
            )
            conn.commit()
            return False

        # Update password and clear token
        pw_hash = hash_password(new_password)
        conn.execute(
            """UPDATE users SET password_hash = ?, reset_token = NULL, reset_token_expiry = NULL
               WHERE id = ?""",
            (pw_hash, user['id'])
        )
        conn.commit()
        return True

    finally:
        conn.close()


def check_username_available(username: str) -> bool:
    """Check if a username is available."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        return row is None
    finally:
        conn.close()
