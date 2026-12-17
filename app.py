import os
from pathlib import Path
from datetime import date, timedelta
from functools import wraps

import mysql.connector
from flask import (
    Flask, render_template, render_template_string, request, redirect,
    url_for, flash, session, g, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-this-secret-key")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

# TiDB Online Database Configuration
BASE_DIR = Path(__file__).resolve().parent
CA_PATH = Path(os.environ.get("TIDB_CA_PATH", str(BASE_DIR / "ca.pem")))

DB_CONFIG = {
    "host": os.environ.get("TIDB_HOST", "gateway01.ap-southeast-1.prod.aws.tidbcloud.com"),
    "port": int(os.environ.get("TIDB_PORT", "4000")),
    "user": os.environ.get("TIDB_USER", "fDD576J9SicgHMi.root"),
    "password": os.environ.get("TIDB_PASSWORD", ""),
    "database": os.environ.get("TIDB_DATABASE", "post_office_db"),
    "ssl_ca": str(CA_PATH),
    "ssl_verify_cert": True,
    "ssl_verify_identity": True,
    "connection_timeout": 20,
}
