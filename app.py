import os
import secrets
from pathlib import Path
from datetime import date
from functools import wraps
from html import escape

import mysql.connector

from flask import (
    Flask, request, redirect, url_for, flash,
    session, g, abort, render_template_string
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from authlib.integrations.flask_client import OAuth


# ---------------- FLASK CONFIGURATION ----------------

app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "smartship-change-this-secret-key"
)

app.config["PERMANENT_SESSION_LIFETIME"] = 3600 * 8
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "false").lower() == "true"
)

BASE_DIR = Path(__file__).resolve().parent
CA_PATH = Path(
    os.environ.get("TIDB_CA_PATH", str(BASE_DIR / "ca.pem"))
)


# ---------------- GOOGLE LOGIN ----------------

oauth = OAuth(app)

oauth.register(
    name="google",
    client_id=os.environ.get("GOOGLE_CLIENT_ID"),
    client_secret=os.environ.get("GOOGLE_CLIENT_SECRET"),
    server_metadata_url=(
        "https://accounts.google.com/.well-known/openid-configuration"
    ),
    client_kwargs={"scope": "openid email profile"}
)


# ---------------- DATABASE CONFIGURATION ----------------

DB_CONFIG = {
    "host": os.environ.get("TIDB_HOST", ""),
    "port": int(os.environ.get("TIDB_PORT", "4000")),
    "user": os.environ.get("TIDB_USER", ""),
    "password": os.environ.get("TIDB_PASSWORD", ""),
    "database": os.environ.get("TIDB_DATABASE", "post_office_db"),
    "ssl_ca": str(CA_PATH),
    "ssl_verify_cert": True,
    "ssl_verify_identity": True
}


def get_db():

    if not DB_CONFIG["host"] or not DB_CONFIG["user"]:
        raise RuntimeError("TiDB database settings are missing.")

    if not DB_CONFIG["password"]:
        raise RuntimeError("TiDB password is missing.")

    if not CA_PATH.exists():
        raise RuntimeError("ca.pem file was not found.")

    return mysql.connector.connect(**DB_CONFIG)


def query(sql, params=(), fetch=False):

    connection = get_db()
    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute(sql, params)

        if fetch:
            result = cursor.fetchall()
            return result

        connection.commit()
        return cursor.lastrowid

    except Exception:
        connection.rollback()
        raise

    finally:
        cursor.close()
        connection.close()


# ---------------- AUTHENTICATION TABLES ----------------

def ensure_auth_tables():

    query("""
        CREATE TABLE IF NOT EXISTS app_users (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(150) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(20) NOT NULL,
            customer_id BIGINT NULL,
            is_active TINYINT(1) DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    query("""
        CREATE TABLE IF NOT EXISTS login_history (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(150),
            role VARCHAR(20),
            login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    admin_username = os.environ.get("ADMIN_USERNAME")
    admin_password = os.environ.get("ADMIN_PASSWORD")

    if admin_username and admin_password:

        existing = query(
            "SELECT id FROM app_users WHERE username=%s LIMIT 1",
            (admin_username,),
            True
        )

        if not existing:
            query("""
                INSERT INTO app_users
                (username, password_hash, role, is_active)
                VALUES (%s, %s, 'admin', 1)
            """, (
                admin_username,
                generate_password_hash(admin_password)
            ))


# ---------------- PROJECT TABLES ----------------

def ensure_project_tables():

    query("""
        CREATE TABLE IF NOT EXISTS parcels (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            parcel_no VARCHAR(50) NOT NULL UNIQUE,
            sender_name VARCHAR(150) NOT NULL,
            receiver_name VARCHAR(150) NOT NULL,
            destination VARCHAR(255) NOT NULL,
            parcel_type VARCHAR(100) NOT NULL,
            weight DECIMAL(10,2) NOT NULL,
            charge DECIMAL(10,2) NOT NULL,
            status VARCHAR(50) DEFAULT 'Booked',
            booking_date DATE,
            customer_id BIGINT NULL
        )
    """)

    query("""
        CREATE TABLE IF NOT EXISTS savings_accounts (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            account_no VARCHAR(50) NOT NULL UNIQUE,
            customer_name VARCHAR(150) NOT NULL,
            balance DECIMAL(12,2) DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            customer_id BIGINT NULL
        )
    """)

    query("""
        CREATE TABLE IF NOT EXISTS payments (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            customer_name VARCHAR(150) NOT NULL,
            service VARCHAR(150) NOT NULL,
            amount DECIMAL(12,2) NOT NULL,
            payment_mode VARCHAR(50) NOT NULL,
            payment_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            customer_id BIGINT NULL
        )
    """)

    # Add customer_id to old tables if the column is missing.
    # Existing records are not deleted.

    for table in ("parcels", "savings_accounts", "payments"):

        columns = query("""
            SELECT COLUMN_NAME
            FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA=%s
              AND TABLE_NAME=%s
              AND COLUMN_NAME='customer_id'
        """, (
            DB_CONFIG["database"],
            table
        ), True)

        if not columns:
            query(
                f"ALTER TABLE `{table}` ADD COLUMN customer_id BIGINT NULL"
            )

    # Link old records only when the customer name is unique.
    # Ambiguous records are left unlinked to avoid exposing another
    # customer's information.

    query("""
        UPDATE parcels p
        JOIN (
            SELECT name, MIN(id) AS customer_id
            FROM customers
            GROUP BY name
            HAVING COUNT(*) = 1
        ) c ON c.name = p.sender_name
        SET p.customer_id = c.customer_id
        WHERE p.customer_id IS NULL
    """)

    query("""
        UPDATE savings_accounts s
        JOIN (
            SELECT name, MIN(id) AS customer_id
            FROM customers
            GROUP BY name
            HAVING COUNT(*) = 1
        ) c ON c.name = s.customer_name
        SET s.customer_id = c.customer_id
        WHERE s.customer_id IS NULL
    """)

    query("""
        UPDATE payments p
        JOIN (
            SELECT name, MIN(id) AS customer_id
            FROM customers
            GROUP BY name
            HAVING COUNT(*) = 1
        ) c ON c.name = p.customer_name
        SET p.customer_id = c.customer_id
        WHERE p.customer_id IS NULL
    """)


def record_login(user):

    query("""
        INSERT INTO login_history
        (user_id, username, role)
        VALUES (%s, %s, %s)
    """, (
        user["id"],
        user["username"],
        user["role"]
    ))


# ---------------- LOGIN HELPERS ----------------

@app.before_request
def load_user():

    g.current_user = None

    user_id = session.get("user_id")

    if user_id:

        users = query("""
            SELECT *
            FROM app_users
            WHERE id=%s AND is_active=1
            LIMIT 1
        """, (user_id,), True)

        if users:
            g.current_user = users[0]
        else:
            session.clear()


@app.context_processor
def inject_user():

    return {
        "current_user": g.get("current_user")
    }


def login_required(view):

    @wraps(view)
    def wrapped(*args, **kwargs):

        if not g.current_user:
            flash("Please login first.", "warning")
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped


def roles_required(*roles):

    def decorator(view):

        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):

            if g.current_user["role"] not in roles:
                abort(403)

            return view(*args, **kwargs)

        return wrapped

    return decorator


def get_logged_in_customer():

    if not g.current_user:
        return None

    if g.current_user["role"] != "customer":
        return None

    customer_id = g.current_user.get("customer_id")

    if not customer_id:
        return None

    rows = query("""
        SELECT id, name, phone, email, address
        FROM customers
        WHERE id=%s
        LIMIT 1
    """, (customer_id,), True)

    return rows[0] if rows else None
PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} | SmartShip</title>

<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"
rel="stylesheet">

<style>
body {
    background: #f3f6fc;
    font-family: Segoe UI, sans-serif;
    color: #172b4d;
}
.navbar {
    background: #071b42;
}
.navbar-brand {
    font-weight: 800;
    letter-spacing: 1px;
}
.hero {
    background: linear-gradient(120deg,#0a2857,#1769aa,#1685d5);
    color: white;
    padding: 35px;
}
.card {
    border: 0;
    border-radius: 15px;
    box-shadow: 0 5px 20px #102b5010;
}
.btn-primary {
    background: #1769aa;
    border-color: #1769aa;
}
footer {
    background: #071b42;
    color: white;
    text-align: center;
    padding: 18px;
    margin-top: 45px;
}
</style>
</head>

<body>
<nav class="navbar navbar-expand-lg navbar-dark px-4">
<a class="navbar-brand" href="{{ url_for('home') }}">📦 SMARTSHIP</a>

<button class="navbar-toggler" data-bs-toggle="collapse"
data-bs-target="#nav">
<span class="navbar-toggler-icon"></span>
</button>

<div class="collapse navbar-collapse" id="nav">
<div class="navbar-nav ms-auto">

<a class="nav-link" href="{{ url_for('home') }}">Home</a>
<a class="nav-link" href="{{ url_for('services') }}">Services</a>
<a class="nav-link" href="{{ url_for('tracking') }}">Track Parcel</a>

{% if current_user %}

{% if current_user.role == 'admin' %}
<a class="nav-link" href="{{ url_for('dashboard') }}">Dashboard</a>
<a class="nav-link" href="{{ url_for('customers') }}">Customer Management</a>
<a class="nav-link" href="{{ url_for('manage_users') }}">Manage Users</a>
{% endif %}

{% if current_user.role in ['admin','staff','customer'] %}
<a class="nav-link" href="{{ url_for('parcels') }}">Parcel Booking</a>
<a class="nav-link" href="{{ url_for('accounts') }}">Saving Accounts</a>
<a class="nav-link" href="{{ url_for('payments') }}">Payments</a>
<a class="nav-link" href="{{ url_for('dashboard') }}">Dashboard</a>
{% endif %}

{% if current_user.role == 'customer' %}
<a class="nav-link" href="{{ url_for('my_account') }}">My Account</a>
<a class="nav-link" href="{{ url_for('my_parcels') }}">My Parcels</a>
<a class="nav-link" href="{{ url_for('my_saving_account') }}">My Savings</a>
<a class="nav-link" href="{{ url_for('customer_directory') }}">Directory</a>
{% endif %}

<a class="nav-link" href="{{ url_for('logout') }}">Logout</a>

{% else %}
<a class="nav-link" href="{{ url_for('login') }}">Login</a>
{% endif %}

</div>
</div>
</nav>

{% with messages = get_flashed_messages(with_categories=true) %}
{% for category, message in messages %}
<div class="container mt-3">
<div class="alert alert-{{ category }}">{{ message }}</div>
</div>
{% endfor %}
{% endwith %}

<main class="container py-4">
<h2 class="mb-4">{{ title }}</h2>
{{ content|safe }}
</main>

<footer>© 2026 SmartShip. All Rights Reserved.</footer>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
"""


def page(title, content):
    return render_template_string(
        PAGE,
        title=title,
        content=content,
        current_user=g.get("current_user")
    )


def table_html(rows):
    if not rows:
        return "<p class='alert alert-info'>No records found.</p>"

    columns = list(rows[0].keys())
    html = "<div class='table-responsive'><table class='table table-bordered table-striped'>"
    html += "<thead><tr>"

    for column in columns:
        html += f"<th>{escape(str(column))}</th>"

    html += "</tr></thead><tbody>"

    for row in rows:
        html += "<tr>"

        for column in columns:
            value = row.get(column, "")
            html += f"<td>{escape(str(value if value is not None else ''))}</td>"

        html += "</tr>"

    html += "</tbody></table></div>"
    return html
@app.route("/")
def home():

    content = """
    <div class="hero rounded-4 mb-4">
        <h1>Welcome to SmartShip</h1>
        <p>Post Office Management System</p>
        <p>Fast, Secure and Reliable Postal Services</p>
    </div>

    <div class="row g-4">
        <div class="col-md-6">
            <div class="card p-4 h-100">
                <h4>Admin Login</h4>
                <p>Login to manage post office services.</p>
                <a class="btn btn-primary" href="/admin/login">Admin Login</a>
            </div>
        </div>

        <div class="col-md-6">
            <div class="card p-4 h-100">
                <h4>Customer Login</h4>
                <p>Login using your Google account.</p>
                <a class="btn btn-primary" href="/user/login">Customer Login</a>
            </div>
        </div>
    </div>
    """

    return page("Home", content)


@app.route("/login")
def login():
    return redirect(url_for("home"))


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        users = query("""
            SELECT *
            FROM app_users
            WHERE username=%s AND role='admin'
            LIMIT 1
        """, (username,), True)

        if users and check_password_hash(
            users[0]["password_hash"], password
        ) and users[0]["is_active"]:

            session.clear()
            session["user_id"] = users[0]["id"]
            session.permanent = True

            record_login(users[0])

            flash("Admin login successful.", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid admin username or password.", "danger")

    content = """
    <div class="card p-4 mx-auto" style="max-width:450px">
        <h3 class="mb-3">Admin Login</h3>

        <form method="POST">
            <label class="form-label">Username</label>
            <input class="form-control mb-3" name="username" required>

            <label class="form-label">Password</label>
            <input class="form-control mb-3" type="password"
                   name="password" required>

            <button class="btn btn-primary w-100">Login</button>
        </form>
    </div>
    """

    return page("Admin Login", content)


@app.route("/user/login")
def user_login():

    if not os.environ.get("GOOGLE_CLIENT_ID") or not os.environ.get(
        "GOOGLE_CLIENT_SECRET"
    ):
        return page(
            "Customer Login",
            """
            <div class="alert alert-warning">
                Google Login is not configured.
                Please set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.
            </div>
            """
        )

    redirect_uri = url_for(
        "google_callback",
        _external=True
    )

    return oauth.google.authorize_redirect(redirect_uri)


@app.route("/auth/google/callback")
def google_callback():

    try:
        token = oauth.google.authorize_access_token()
        user_info = token.get("userinfo")

        if not user_info:
            user_info = oauth.google.userinfo()

        email = user_info.get("email", "").strip().lower()
        name = user_info.get("name", "Customer").strip()

        if not email or not user_info.get("email_verified"):
            flash("Google email verification failed.", "danger")
            return redirect(url_for("home"))

        users = query("""
            SELECT *
            FROM app_users
            WHERE username=%s
            LIMIT 1
        """, (email,), True)

        if users:

            user = users[0]

            if user["role"] != "customer" or not user["is_active"]:
                flash("This account cannot be used for customer login.", "danger")
                return redirect(url_for("home"))

            if not user["customer_id"]:
                flash("Customer profile is not linked.", "danger")
                return redirect(url_for("home"))

        else:

            customer_id = query("""
                INSERT INTO customers
                (name, email, phone, address)
                VALUES (%s, %s, %s, %s)
            """, (
                name,
                email,
                "Not provided",
                "Not provided"
            ))

            query("""
                INSERT INTO app_users
                (username, password_hash, role, customer_id)
                VALUES (%s, %s, 'customer', %s)
            """, (
                email,
                generate_password_hash(secrets.token_urlsafe(32)),
                customer_id
            ))

            users = query("""
                SELECT *
                FROM app_users
                WHERE username=%s
                LIMIT 1
            """, (email,), True)

            user = users[0]

        session.clear()
        session["user_id"] = user["id"]
        session.permanent = True

        record_login(user)

        flash("Customer login successful.", "success")
        return redirect(url_for("dashboard"))

    except Exception as error:

        app.logger.exception("Google login failed")
        flash("Google login failed. Please try again.", "danger")
        return redirect(url_for("home"))


@app.route("/register", methods=["GET", "POST"])
def register():

    return page(
        "Registration",
        """
        <div class="alert alert-info">
            Customer registration is available through Google Login.
        </div>
        <a class="btn btn-primary" href="/user/login">
            Continue with Google
        </a>
        """
    )


@app.route("/logout")
def logout():

    session.clear()
    flash("You have been logged out.", "success")

    return redirect(url_for("home"))
@app.route("/services")
def services():

    content = """
    <div class="row g-3">

        <div class="col-md-4">
            <div class="card p-3 h-100">
                <h5>Parcel Booking</h5>
                <p>Book and manage postal parcels.</p>
                <a href="/parcels" class="btn btn-primary">Open</a>
            </div>
        </div>

        <div class="col-md-4">
            <div class="card p-3 h-100">
                <h5>Parcel Tracking</h5>
                <p>Check the current parcel status.</p>
                <a href="/tracking" class="btn btn-primary">Track</a>
            </div>
        </div>

        <div class="col-md-4">
            <div class="card p-3 h-100">
                <h5>Saving Accounts</h5>
                <p>View savings account information.</p>
                <a href="/accounts" class="btn btn-primary">Open</a>
            </div>
        </div>

        <div class="col-md-4">
            <div class="card p-3 h-100">
                <h5>Payments</h5>
                <p>View payment information.</p>
                <a href="/payments" class="btn btn-primary">Open</a>
            </div>
        </div>

    </div>
    """

    return page("Our Services", content)


@app.route("/tracking", methods=["GET", "POST"])
def tracking():

    parcel = None

    if request.method == "POST":

        parcel_no = request.form.get("parcel_no", "").strip()

        if parcel_no:

            result = query("""
                SELECT
                    parcel_no,
                    sender_name,
                    receiver_name,
                    destination,
                    parcel_type,
                    weight,
                    charge,
                    status,
                    booking_date
                FROM parcels
                WHERE parcel_no=%s
                LIMIT 1
            """, (parcel_no,), True)

            if result:
                parcel = result[0]
            else:
                flash("Parcel number not found.", "warning")

    result_html = ""

    if parcel:

        result_html = f"""
        <div class="card p-4 mt-4">
            <h4>Parcel Details</h4>
            <p><b>Parcel Number:</b> {escape(str(parcel['parcel_no']))}</p>
            <p><b>Sender:</b> {escape(str(parcel['sender_name']))}</p>
            <p><b>Receiver:</b> {escape(str(parcel['receiver_name']))}</p>
            <p><b>Destination:</b> {escape(str(parcel['destination']))}</p>
            <p><b>Parcel Type:</b> {escape(str(parcel['parcel_type']))}</p>
            <p><b>Status:</b> {escape(str(parcel['status']))}</p>
            <p><b>Booking Date:</b> {escape(str(parcel['booking_date']))}</p>
        </div>
        """

    content = f"""
    <div class="card p-4">
        <h4>Track Your Parcel</h4>

        <form method="POST">
            <label class="form-label">Enter Parcel Number</label>

            <input class="form-control mb-3"
                   name="parcel_no"
                   placeholder="Enter parcel number"
                   required>

            <button class="btn btn-primary">Track Parcel</button>
        </form>
    </div>

    {result_html}
    """

    return page("Parcel Tracking", content)
@app.route("/dashboard")
@login_required
def dashboard():

    if g.current_user["role"] == "customer":

        customer = get_logged_in_customer()

        if not customer:
            abort(403)

        customer_name = customer["name"]

        parcel_count = query("""
            SELECT COUNT(*) AS total
            FROM parcels
            WHERE sender_name=%s
        """, (customer_name,), True)[0]["total"]

        account_count = query("""
            SELECT COUNT(*) AS total
            FROM savings_accounts
            WHERE customer_name=%s
        """, (customer_name,), True)[0]["total"]

        payment_count = query("""
            SELECT COUNT(*) AS total
            FROM payments
            WHERE customer_name=%s
        """, (customer_name,), True)[0]["total"]

        content = f"""
        <div class="alert alert-info">
            Welcome, {escape(customer_name)}!
        </div>

        <div class="row g-3">
            <div class="col-md-4">
                <div class="card p-4">
                    <h5>My Parcels</h5>
                    <h2>{parcel_count}</h2>
                    <a href="/parcels">View Parcels</a>
                </div>
            </div>

            <div class="col-md-4">
                <div class="card p-4">
                    <h5>My Savings Accounts</h5>
                    <h2>{account_count}</h2>
                    <a href="/accounts">View Accounts</a>
                </div>
            </div>

            <div class="col-md-4">
                <div class="card p-4">
                    <h5>My Payments</h5>
                    <h2>{payment_count}</h2>
                    <a href="/payments">View Payments</a>
                </div>
            </div>
        </div>
        """

        return page("Customer Dashboard", content)

    if g.current_user["role"] not in ("admin", "staff"):
        abort(403)

    customers = query(
        "SELECT COUNT(*) AS total FROM customers",
        fetch=True
    )[0]["total"]

    parcels = query(
        "SELECT COUNT(*) AS total FROM parcels",
        fetch=True
    )[0]["total"]

    accounts = query(
        "SELECT COUNT(*) AS total FROM savings_accounts",
        fetch=True
    )[0]["total"]

    payments = query(
        "SELECT COUNT(*) AS total FROM payments",
        fetch=True
    )[0]["total"]

    content = f"""
    <div class="row g-3">

        <div class="col-md-3">
            <div class="card p-4">
                <h5>Total Customers</h5>
                <h2>{customers}</h2>
            </div>
        </div>

        <div class="col-md-3">
            <div class="card p-4">
                <h5>Total Parcels</h5>
                <h2>{parcels}</h2>
            </div>
        </div>

        <div class="col-md-3">
            <div class="card p-4">
                <h5>Savings Accounts</h5>
                <h2>{accounts}</h2>
            </div>
        </div>

        <div class="col-md-3">
            <div class="card p-4">
                <h5>Total Payments</h5>
                <h2>{payments}</h2>
            </div>
        </div>

    </div>
    """

    return page("Admin Dashboard", content)


@app.route("/customers")
@roles_required("admin")
def customers():

    rows = query("""
        SELECT id, name, phone, email, address, created_at
        FROM customers
        ORDER BY id DESC
    """, fetch=True)

    content = f"""
    <div class="alert alert-info">
        Customer Management is available only to Admin.
    </div>

    {table_html(rows)}
    """

    return page("Customer Management", content)


@app.route("/customers/delete/<int:customer_id>", methods=["POST"])
@roles_required("admin")
def delete_customer(customer_id):

    query(
        "DELETE FROM customers WHERE id=%s",
        (customer_id,)
    )

    flash("Customer deleted successfully.", "success")
    return redirect(url_for("customers"))
@app.route("/parcels", methods=["GET", "POST"])
@roles_required("admin", "staff", "customer")
def parcels():

    customer = None

    if g.current_user["role"] == "customer":
        customer = get_logged_in_customer()

        if not customer:
            abort(403)

    if request.method == "POST":

        sender_name = request.form.get("sender_name", "").strip()
        receiver_name = request.form.get("receiver_name", "").strip()
        destination = request.form.get("destination", "").strip()
        parcel_type = request.form.get("parcel_type", "").strip()

        try:
            weight = float(request.form.get("weight", "0"))
            charge = float(request.form.get("charge", "0"))
        except ValueError:
            flash("Enter valid weight and charge.", "danger")
            return redirect(url_for("parcels"))

        if customer:
            sender_name = customer["name"]

        if (
            not sender_name
            or not receiver_name
            or not destination
            or not parcel_type
            or weight <= 0
            or charge < 0
        ):
            flash("Please enter valid parcel details.", "danger")
            return redirect(url_for("parcels"))

        parcel_no = "SS" + secrets.token_hex(4).upper()

        try:
            query("""
                INSERT INTO parcels (
                    parcel_no, sender_name, receiver_name,
                    destination, parcel_type, weight,
                    charge, status, booking_date
                )
                VALUES (%s,%s,%s,%s,%s,%s,%s,'Booked',%s)
            """, (
                parcel_no,
                sender_name,
                receiver_name,
                destination,
                parcel_type,
                weight,
                charge,
                date.today()
            ))

            flash(
                f"Parcel booked successfully. Parcel Number: {parcel_no}",
                "success"
            )

        except Exception:
            app.logger.exception("Parcel booking failed")
            flash("Parcel booking failed. Please try again.", "danger")

        return redirect(url_for("parcels"))

    if customer:

        rows = query("""
            SELECT parcel_no, sender_name, receiver_name,
                   destination, parcel_type, weight,
                   charge, status, booking_date
            FROM parcels
            WHERE sender_name=%s
            ORDER BY id DESC
        """, (customer["name"],), True)

        form_html = f"""
        <div class="card p-4 mb-4">
            <h4>Book New Parcel</h4>

            <form method="POST">

                <label class="form-label">Sender Name</label>
                <input class="form-control mb-3"
                       value="{escape(customer['name'])}"
                       readonly>

                <input type="hidden" name="sender_name"
                       value="{escape(customer['name'])}">

                <label class="form-label">Receiver Name</label>
                <input class="form-control mb-3"
                       name="receiver_name" required>

                <label class="form-label">Destination</label>
                <input class="form-control mb-3"
                       name="destination" required>

                <label class="form-label">Parcel Type</label>
                <select class="form-select mb-3"
                        name="parcel_type" required>
                    <option value="Document">Document</option>
                    <option value="Speed Post">Speed Post</option>
                    <option value="Registered Post">Registered Post</option>
                    <option value="Parcel">Parcel</option>
                </select>

                <label class="form-label">Weight (kg)</label>
                <input class="form-control mb-3"
                       type="number" step="0.01" min="0.01"
                       name="weight" required>

                <label class="form-label">Charge</label>
                <input class="form-control mb-3"
                       type="number" step="0.01" min="0"
                       name="charge" required>

                <button class="btn btn-primary">Book Parcel</button>
            </form>
        </div>
        """

    else:

        rows = query("""
            SELECT *
            FROM parcels
            ORDER BY id DESC
        """, fetch=True)

        form_html = """
        <div class="card p-4 mb-4">
            <h4>Book New Parcel</h4>

            <form method="POST">

                <label class="form-label">Sender Name</label>
                <input class="form-control mb-3"
                       name="sender_name" required>

                <label class="form-label">Receiver Name</label>
                <input class="form-control mb-3"
                       name="receiver_name" required>

                <label class="form-label">Destination</label>
                <input class="form-control mb-3"
                       name="destination" required>

                <label class="form-label">Parcel Type</label>
                <select class="form-select mb-3"
                        name="parcel_type" required>
                    <option value="Document">Document</option>
                    <option value="Speed Post">Speed Post</option>
                    <option value="Registered Post">Registered Post</option>
                    <option value="Parcel">Parcel</option>
                </select>

                <label class="form-label">Weight (kg)</label>
                <input class="form-control mb-3"
                       type="number" step="0.01" min="0.01"
                       name="weight" required>

                <label class="form-label">Charge</label>
                <input class="form-control mb-3"
                       type="number" step="0.01" min="0"
                       name="charge" required>

                <button class="btn btn-primary">Book Parcel</button>
            </form>
        </div>
        """

    content = form_html + "<h4>Parcel Records</h4>" + table_html(rows)

    return page("Parcel Booking", content)


@app.route("/parcels/status/<int:parcel_id>", methods=["POST"])
@roles_required("admin", "staff")
def update_parcel_status(parcel_id):

    status = request.form.get("status", "").strip()

    allowed_statuses = [
        "Booked",
        "Dispatched",
        "In Transit",
        "Out for Delivery",
        "Delivered",
        "Returned"
    ]

    if status not in allowed_statuses:
        flash("Invalid parcel status.", "danger")
        return redirect(url_for("parcels"))

    query("""
        UPDATE parcels
        SET status=%s
        WHERE id=%s
    """, (status, parcel_id))

    flash("Parcel status updated.", "success")
    return redirect(url_for("parcels"))


@app.route("/parcels/delete/<int:parcel_id>", methods=["POST"])
@roles_required("admin")
def delete_parcel(parcel_id):

    query(
        "DELETE FROM parcels WHERE id=%s",
        (parcel_id,)
    )

    flash("Parcel deleted successfully.", "success")
    return redirect(url_for("parcels"))
@app.route("/accounts", methods=["GET", "POST"])
@roles_required("admin", "staff", "customer")
def accounts():

    customer = None

    if g.current_user["role"] == "customer":
        customer = get_logged_in_customer()

        if not customer:
            abort(403)

    if request.method == "POST":

        if customer:
            abort(403)

        customer_name = request.form.get(
            "customer_name", ""
        ).strip()

        balance_text = request.form.get("balance", "0")

        try:
            balance = float(balance_text)
        except ValueError:
            flash("Enter a valid balance.", "danger")
            return redirect(url_for("accounts"))

        if not customer_name or balance < 0:
            flash("Enter valid account details.", "danger")
            return redirect(url_for("accounts"))

        account_no = "SA" + secrets.token_hex(4).upper()

        try:
            query("""
                INSERT INTO savings_accounts
                (account_no, customer_name, balance)
                VALUES (%s, %s, %s)
            """, (account_no, customer_name, balance))

            flash(
                f"Savings account created. Account Number: {account_no}",
                "success"
            )

        except Exception:
            app.logger.exception("Account creation failed")
            flash("Could not create savings account.", "danger")

        return redirect(url_for("accounts"))

    if customer:

        rows = query("""
            SELECT account_no, customer_name, balance, created_at
            FROM savings_accounts
            WHERE customer_name=%s
            ORDER BY id DESC
        """, (customer["name"],), True)

        form_html = """
        <div class="alert alert-info">
            You can view your own savings account details here.
        </div>
        """

    else:

        rows = query("""
            SELECT id, account_no, customer_name, balance, created_at
            FROM savings_accounts
            ORDER BY id DESC
        """, fetch=True)

        form_html = """
        <div class="card p-4 mb-4">
            <h4>Create Savings Account</h4>

            <form method="POST">

                <label class="form-label">Customer Name</label>
                <input class="form-control mb-3"
                       name="customer_name" required>

                <label class="form-label">Opening Balance</label>
                <input class="form-control mb-3"
                       type="number" step="0.01" min="0"
                       name="balance" required>

                <button class="btn btn-primary">
                    Create Account
                </button>
            </form>
        </div>
        """

    return page(
        "Saving Accounts",
        form_html + table_html(rows)
    )


@app.route("/payments", methods=["GET", "POST"])
@roles_required("admin", "staff", "customer")
def payments():

    customer = None

    if g.current_user["role"] == "customer":
        customer = get_logged_in_customer()

        if not customer:
            abort(403)

    if request.method == "POST":

        customer_name = request.form.get(
            "customer_name", ""
        ).strip()

        service = request.form.get("service", "").strip()
        payment_mode = request.form.get("payment_mode", "").strip()

        try:
            amount = float(request.form.get("amount", "0"))
        except ValueError:
            flash("Enter a valid payment amount.", "danger")
            return redirect(url_for("payments"))

        if customer:
            customer_name = customer["name"]

        if (
            not customer_name
            or not service
            or amount <= 0
            or payment_mode not in ["Cash", "UPI", "Card", "Online"]
        ):
            flash("Please enter valid payment details.", "danger")
            return redirect(url_for("payments"))

        try:
            query("""
                INSERT INTO payments
                (customer_name, service, amount, payment_mode)
                VALUES (%s, %s, %s, %s)
            """, (
                customer_name,
                service,
                amount,
                payment_mode
            ))

            flash("Payment recorded successfully.", "success")

        except Exception:
            app.logger.exception("Payment recording failed")
            flash("Payment could not be recorded.", "danger")

        return redirect(url_for("payments"))

    if customer:

        rows = query("""
            SELECT customer_name, service, amount,
                   payment_mode, payment_date
            FROM payments
            WHERE customer_name=%s
            ORDER BY payment_date DESC
        """, (customer["name"],), True)

        form_html = f"""
        <div class="card p-4 mb-4">
            <h4>Make Payment</h4>

            <form method="POST">

                <label class="form-label">Customer Name</label>
                <input class="form-control mb-3"
                       value="{escape(customer['name'])}"
                       readonly>

                <input type="hidden" name="customer_name"
                       value="{escape(customer['name'])}">

                <label class="form-label">Service</label>
                <select class="form-select mb-3"
                        name="service" required>
                    <option value="Parcel Booking">Parcel Booking</option>
                    <option value="Speed Post">Speed Post</option>
                    <option value="Registered Post">Registered Post</option>
                    <option value="Other">Other</option>
                </select>

                <label class="form-label">Amount</label>
                <input class="form-control mb-3"
                       type="number" step="0.01" min="0.01"
                       name="amount" required>

                <label class="form-label">Payment Mode</label>
                <select class="form-select mb-3"
                        name="payment_mode" required>
                    <option value="Cash">Cash</option>
                    <option value="UPI">UPI</option>
                    <option value="Card">Card</option>
                    <option value="Online">Online</option>
                </select>

                <button class="btn btn-primary">Submit Payment</button>
            </form>
        </div>
        """

    else:

        rows = query("""
            SELECT id, customer_name, service, amount,
                   payment_mode, payment_date
            FROM payments
            ORDER BY payment_date DESC
        """, fetch=True)

        form_html = """
        <div class="card p-4 mb-4">
            <h4>Record Payment</h4>

            <form method="POST">

                <label class="form-label">Customer Name</label>
                <input class="form-control mb-3"
                       name="customer_name" required>

                <label class="form-label">Service</label>
                <input class="form-control mb-3"
                       name="service" required>

                <label class="form-label">Amount</label>
                <input class="form-control mb-3"
                       type="number" step="0.01" min="0.01"
                       name="amount" required>

                <label class="form-label">Payment Mode</label>
                <select class="form-select mb-3"
                        name="payment_mode" required>
                    <option value="Cash">Cash</option>
                    <option value="UPI">UPI</option>
                    <option value="Card">Card</option>
                    <option value="Online">Online</option>
                </select>

                <button class="btn btn-primary">Record Payment</button>
            </form>
        </div>
        """

    return page(
        "Payments",
        form_html + table_html(rows)
    )


@app.route("/payments/delete/<int:payment_id>", methods=["POST"])
@roles_required("admin")
def delete_payment(payment_id):

    query(
        "DELETE FROM payments WHERE id=%s",
        (payment_id,)
    )

    flash("Payment deleted successfully.", "success")
    return redirect(url_for("payments"))
@app.route("/my-account")
@roles_required("customer")
def my_account():

    customer = get_logged_in_customer()

    if not customer:
        abort(403)

    content = f"""
    <div class="card p-4">
        <h4>My Account Details</h4>
        <p><b>Name:</b> {escape(str(customer['name']))}</p>
        <p><b>Email:</b> {escape(str(customer['email']))}</p>
        <p><b>Phone:</b> {escape(str(customer['phone']))}</p>
        <p><b>Address:</b> {escape(str(customer['address']))}</p>
    </div>
    """

    return page("My Account", content)


@app.route("/my-parcels")
@roles_required("customer")
def my_parcels():

    customer = get_logged_in_customer()

    if not customer:
        abort(403)

    rows = query("""
        SELECT parcel_no, sender_name, receiver_name,
               destination, parcel_type, weight,
               charge, status, booking_date
        FROM parcels
        WHERE sender_name=%s
        ORDER BY id DESC
    """, (customer["name"],), True)

    return page("My Parcels", table_html(rows))


@app.route("/my-savings")
@roles_required("customer")
def my_saving_account():

    customer = get_logged_in_customer()

    if not customer:
        abort(403)

    rows = query("""
        SELECT account_no, customer_name, balance, created_at
        FROM savings_accounts
        WHERE customer_name=%s
        ORDER BY id DESC
    """, (customer["name"],), True)

    return page("My Savings Accounts", table_html(rows))


@app.route("/customer-directory")
@roles_required("customer")
def customer_directory():

    customer = get_logged_in_customer()

    if not customer:
        abort(403)

    content = f"""
    <div class="card p-4">
        <h4>My Registered Details</h4>
        <p><b>Name:</b> {escape(str(customer['name']))}</p>
        <p><b>Email:</b> {escape(str(customer['email']))}</p>
        <p><b>Phone:</b> {escape(str(customer['phone']))}</p>
    </div>
    """

    return page("Customer Details", content)


@app.route("/admin/users")
@roles_required("admin")
def manage_users():

    rows = query("""
        SELECT id, username, role, customer_id,
               is_active, created_at
        FROM app_users
        ORDER BY id DESC
    """, fetch=True)

    content = table_html(rows)

    return page("Manage Users", content)


@app.route("/admin/users/toggle/<int:user_id>", methods=["POST"])
@roles_required("admin")
def toggle_user(user_id):

    if user_id == g.current_user["id"]:
        flash("You cannot deactivate your own account.", "warning")
        return redirect(url_for("manage_users"))

    users = query("""
        SELECT id, is_active
        FROM app_users
        WHERE id=%s
        LIMIT 1
    """, (user_id,), True)

    if not users:
        flash("User not found.", "danger")
        return redirect(url_for("manage_users"))

    new_status = 0 if users[0]["is_active"] else 1

    query("""
        UPDATE app_users
        SET is_active=%s
        WHERE id=%s
    """, (new_status, user_id))

    flash("User status updated.", "success")
    return redirect(url_for("manage_users"))
@app.errorhandler(403)
def forbidden_page(error):

    return page(
        "Access Denied",
        """
        <div class="card p-4 text-center">
            <h3>Access Denied</h3>
            <p>You do not have permission to access this page.</p>
            <a href="/" class="btn btn-primary">
                Go to Home
            </a>
        </div>
        """
    ), 403


@app.errorhandler(404)
def not_found_page(error):

    return page(
        "Page Not Found",
        """
        <div class="card p-4 text-center">
            <h3>404 - Page Not Found</h3>
            <p>The requested page does not exist.</p>
            <a href="/" class="btn btn-primary">
                Go to Home
            </a>
        </div>
        """
    ), 404


if __name__ == "__main__":

    try:
        ensure_auth_tables()
        ensure_project_tables()

        print("SmartShip database tables checked successfully.")

    except Exception as error:
        print("Database initialization error:", error)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )