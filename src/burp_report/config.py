"""Application configuration."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(os.environ.get("BURP_REPORT_DATA_DIR", BASE_DIR / "data"))
DB_PATH = DATA_DIR / "burp_report.db"
DATABASE_URL = f"sqlite:///{DB_PATH}"

HOST = os.environ.get("BURP_REPORT_HOST", "127.0.0.1")
PORT = int(os.environ.get("BURP_REPORT_PORT", "8000"))
SECRET_KEY = os.environ.get("BURP_REPORT_SECRET_KEY", "change-me-in-production")
ADMIN_PASSWORD = os.environ.get("BURP_REPORT_ADMIN_PASSWORD", "admin")

TEMPLATES_DIR = Path(__file__).resolve().parent / "web" / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "web" / "static"
REPORT_TEMPLATES_DIR = TEMPLATES_DIR / "report"

# Truncate large HTTP responses at 50KB to keep DB manageable
MAX_RESPONSE_SIZE = 50 * 1024
