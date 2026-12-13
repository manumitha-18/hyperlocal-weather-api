
import sqlite3
import uuid
from datetime import datetime, timezone


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id TEXT PRIMARY KEY,
    phone TEXT UNIQUE,
    email TEXT,
    name TEXT,
    role TEXT,
    pw TEXT,
    language TEXT DEFAULT 'en',
    status TEXT DEFAULT 'pending',
    otp TEXT,
    otp_expires_at TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS consents(
    user_id TEXT,
    channel TEXT,
    granted INT,
    quiet_override INT DEFAULT 0,
    ts TEXT,
    PRIMARY KEY(user_id, channel)
);

CREATE TABLE IF NOT EXISTS farms(
    id TEXT PRIMARY KEY,
    owner_id TEXT,
    name TEXT,
    lat REAL,
    lon REAL,
    precision_m INT,
    captured_via TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS crop_profiles(
    id TEXT PRIMARY KEY,
    farm_id TEXT,
    crop TEXT,
    variety TEXT,
    stage TEXT,
    sowing_date TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS forecasts(
    cell TEXT PRIMARY KEY,
    provider TEXT,
    issued_at TEXT,
    retrieved_at TEXT,
    periods TEXT,
    warnings TEXT,
    hail_coverage TEXT
);

CREATE TABLE IF NOT EXISTS providers(
    name TEXT PRIMARY KEY,
    status TEXT,
    last_success TEXT,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS rules(
    id TEXT PRIMARY KEY,
    rule_id TEXT,
    version INT,
    hazard TEXT,
    crop TEXT,
    stage TEXT,
    status TEXT,
    definition TEXT,
    created_by TEXT,
    approved_by TEXT,
    UNIQUE(rule_id, version)
);

CREATE TABLE IF NOT EXISTS assessments(
    id TEXT PRIMARY KEY,
    farm_id TEXT,
    hazard TEXT,
    severity TEXT,
    status TEXT,
    reasons TEXT,
    rule_id TEXT,
    rule_version INT,
    source TEXT,
    valid_from TEXT,
    valid_to TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS alerts(
    id TEXT PRIMARY KEY,
    farm_id TEXT,
    hazard TEXT,
    severity TEXT,
    state TEXT,
    revision INT,
    valid_from TEXT,
    valid_to TEXT,
    source_type TEXT,
    rule_version INT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS alert_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT,
    revision INT,
    state TEXT,
    severity TEXT,
    valid_from TEXT,
    valid_to TEXT,
    ts TEXT
);

CREATE TABLE IF NOT EXISTS notifications(
    id TEXT PRIMARY KEY,
    alert_id TEXT,
    revision INT,
    user_id TEXT,
    channel TEXT,
    text TEXT,
    status TEXT,
    retries INT DEFAULT 0,
    idem_key TEXT UNIQUE,
    detail TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS acks(
    alert_id TEXT,
    user_id TEXT,
    action TEXT,
    ts TEXT
);

CREATE TABLE IF NOT EXISTS settings(
    k TEXT PRIMARY KEY,
    v TEXT
);

CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT,
    action TEXT,
    target TEXT,
    detail TEXT,
    reason TEXT,
    ts TEXT
);

CREATE TRIGGER IF NOT EXISTS audit_nou
BEFORE UPDATE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_nod
BEFORE DELETE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only');
END;
"""


def connect(path):
    c = sqlite3.connect(path, check_same_thread=False)
    c.row_factory = sqlite3.Row

    # Create tables
    c.executescript(SCHEMA)

    # Check existing users table columns
    columns = {
        row["name"]
        for row in c.execute("PRAGMA table_info(users)")
    }

    # Safely migrate existing databases
    if "email" not in columns:
        c.execute("ALTER TABLE users ADD COLUMN email TEXT")

    if "otp_expires_at" not in columns:
        c.execute("ALTER TABLE users ADD COLUMN otp_expires_at TEXT")

    # Ensure email addresses are unique (case-insensitive)
    c.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique
        ON users(email COLLATE NOCASE)
        WHERE email IS NOT NULL
    """)

    c.commit()
    return c


def uid(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat()


def parse(s):
    return datetime.fromisoformat(s)


def rows(db, sql, a=()):
    return [
        dict(r)
        for r in db.execute(sql, a).fetchall()
    ]


def one(db, sql, a=()):
    r = db.execute(sql, a).fetchone()
    return dict(r) if r else None


def run(db, sql, a=()):
    db.execute(sql, a)
    db.commit()
