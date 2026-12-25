"""Settings. Change them here, or set environment variables with the same names."""
import os
import secrets

BASE = os.path.dirname(os.path.abspath(__file__))

# "auto" uses MySQL when it is running and SQLite otherwise. Use "mysql" or "sqlite" to force one.
DB_ENGINE = os.environ.get("DB_ENGINE", "auto")
DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
DB_PORT = int(os.environ.get("DB_PORT", "3306"))
DB_USER = os.environ.get("DB_USER", "root")          # XAMPP default
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")      # XAMPP default is empty
DB_NAME = os.environ.get("DB_NAME", "cybersentinel")
SQLITE_FILE = os.environ.get("SQLITE_FILE", os.path.join(BASE, "database", "cybersentinel.db"))

MAX_UPLOAD_MB = 32


def secret_key():
    """Session key: created once, kept outside the code."""
    path = os.path.join(BASE, "database", "secret.key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read()
