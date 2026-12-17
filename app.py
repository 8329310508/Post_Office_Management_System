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


def get_db():
    if not DB_CONFIG["password"]:
        raise RuntimeError("TIDB_PASSWORD environment variable is not set.")
    if not CA_PATH.is_file():
        raise FileNotFoundError(f"CA certificate not found at: {CA_PATH}")
    return mysql.connector.connect(**DB_CONFIG)


def query(sql, params=(), fetch=False):
    conn = None
    cur = None
    try:
        conn = get_db()
        cur = conn.cursor(dictionary=True)
        cur.execute(sql, params)
        if fetch:
            return cur.fetchall()
        conn.commit()
        return None
    except Exception:
        if conn and conn.is_connected():
            conn.rollback()
        raise
    finally:
        if cur:
            cur.close()
        if conn and conn.is_connected():
            conn.close()


# -------------------- Authentication --------------------
# User accounts are stored separately from customer records. Passwords are
# stored as Werkzeug password hashes, never as plain text.
def ensure_auth_table():
    query(
        """CREATE TABLE IF NOT EXISTS app_users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(100) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(20) NOT NULL,
            customer_id INT NULL,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )"""
    )

    # Create the first Admin account from Render Environment Variables.
    admin_username = os.environ.get("ADMIN_USERNAME", "").strip()
    admin_password = os.environ.get("ADMIN_PASSWORD", "")
    if admin_username and admin_password:
        existing = query(
            "SELECT id FROM app_users WHERE username=%s LIMIT 1",
            (admin_username,), fetch=True
        )
        if not existing:
            query(
                "INSERT INTO app_users(username, password_hash, role) VALUES(%s, %s, 'admin')",
                (admin_username, generate_password_hash(admin_password))
            )


@app.before_request
def load_logged_in_user():
    g.current_user = None
    user_id = session.get("user_id")
    if user_id:
        try:
            users = query(
                """SELECT id, username, role, customer_id, is_active
                   FROM app_users WHERE id=%s LIMIT 1""",
                (user_id,), fetch=True
            )
            if users and users[0]["is_active"]:
                g.current_user = users[0]
            else:
                session.clear()
        except Exception:
            # Do not silently grant access when the account cannot be checked.
            session.clear()
            raise


@app.context_processor
def inject_current_user():
    return {"current_user": getattr(g, "current_user", None)}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.current_user:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*allowed_roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.current_user["role"] not in allowed_roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


LOGIN_PAGE = """
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Staff Login - Post Office</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
</head><body class="bg-light"><main class="container py-5" style="max-width:480px">
<div class="card shadow-sm"><div class="card-body p-4">
<h2 class="mb-2">Post Office Staff Login</h2><p class="text-muted">Admin and authorized staff only.</p>
{% with messages=get_flashed_messages(with_categories=true) %}{% for category,message in messages %}
<div class="alert alert-{{ category }}">{{ message }}</div>{% endfor %}{% endwith %}
<form method="post"><div class="mb-3"><label class="form-label">Username</label>
<input class="form-control" name="username" required autocomplete="username"></div>
<div class="mb-3"><label class="form-label">Password</label>
<input class="form-control" type="password" name="password" required autocomplete="current-password"></div>
<button class="btn btn-primary w-100" type="submit">Log In</button></form>
<a class="d-inline-block mt-3" href="{{ url_for('home') }}">Back to public website</a>
</div></div></main></body></html>
"""


@app.route("/login", methods=["GET", "POST"])
def login():
    ensure_auth_table()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        users = query(
            """SELECT id, username, password_hash, role, is_active
               FROM app_users WHERE username=%s LIMIT 1""",
            (username,), fetch=True
        )
        if users and users[0]["is_active"] and check_password_hash(users[0]["password_hash"], password):
            session.clear()
            session.permanent = True
            session["user_id"] = users[0]["id"]
            if users[0]["role"] == "customer":
                return redirect(url_for("my_account"))
            destination = request.args.get("next", "")
            if destination.startswith("/") and not destination.startswith("//"):
                return redirect(destination)
            return redirect(url_for("dashboard"))
        flash("Incorrect username or password, or account is inactive.", "danger")
    return render_template_string(LOGIN_PAGE)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))


# -------------------- Public Pages --------------------
@app.route("/")
def home():
    return render_template_string("""
    <!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Post Office Management System</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    </head><body class="bg-light"><nav class="navbar navbar-dark bg-primary"><div class="container">
    <a class="navbar-brand" href="{{ url_for('home') }}">📮 Post Office</a>
    <a class="btn btn-outline-light btn-sm" href="{{ url_for('login') }}">Admin / Staff Login</a>
    </div></nav><main class="container py-5"><div class="p-4 p-md-5 bg-white rounded-4 shadow-sm">
    <h1>Post Office Management System</h1>
    <p class="lead">Public parcel tracking and Post Office service information.</p>
    <a class="btn btn-primary" href="{{ url_for('tracking') }}">Track a Parcel</a>
    <a class="btn btn-outline-primary ms-2" href="{{ url_for('services') }}">View Services</a>
    </div></main></body></html>
    """)


@app.route("/services")
def services():
    return render_template_string("""
    <!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Post Office Services</title><link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    </head><body class="bg-light"><main class="container py-5"><div class="card card-body">
    <h1>Available Services</h1><ul><li>Speed Post and Registered Parcel</li><li>Parcel Tracking</li>
    <li>Savings Account Services</li><li>Post Office Payments</li></ul>
    <a href="{{ url_for('home') }}">Back to Home</a></div></main></body></html>
    """)


@app.route("/tracking", methods=["GET", "POST"])
def tracking():
    parcel = None
    searched = False
    if request.method == "POST":
        searched = True
        parcel_no = request.form.get("parcel_no", "").strip()
        if parcel_no:
            rows = query(
                """SELECT parcel_no, destination, parcel_type, status, booking_date
                   FROM parcels WHERE parcel_no=%s LIMIT 1""",
                (parcel_no,), fetch=True
            )
            parcel = rows[0] if rows else None
    return render_template_string("""
    <!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Track Parcel</title><link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    </head><body class="bg-light"><main class="container py-5" style="max-width:720px">
    <div class="card shadow-sm"><div class="card-body p-4"><h1>Track Your Parcel</h1>
    <form method="post" class="row g-2"><div class="col"><input class="form-control" name="parcel_no" placeholder="Enter parcel number" required></div>
    <div class="col-auto"><button class="btn btn-primary">Track</button></div></form>
    {% if searched %}{% if parcel %}<hr><h4>Parcel Status</h4><dl class="row">
    <dt class="col-sm-4">Parcel No.</dt><dd class="col-sm-8">{{ parcel.parcel_no }}</dd>
    <dt class="col-sm-4">Destination</dt><dd class="col-sm-8">{{ parcel.destination }}</dd>
    <dt class="col-sm-4">Type</dt><dd class="col-sm-8">{{ parcel.parcel_type }}</dd>
    <dt class="col-sm-4">Status</dt><dd class="col-sm-8">{{ parcel.status }}</dd>
    <dt class="col-sm-4">Booking Date</dt><dd class="col-sm-8">{{ parcel.booking_date }}</dd>
    </dl>{% else %}<div class="alert alert-warning mt-3">No parcel found. Check the parcel number.</div>{% endif %}{% endif %}
    <a href="{{ url_for('home') }}">Back to Home</a></div></div></main></body></html>
    """, parcel=parcel, searched=searched)


# -------------------- Protected Admin / Staff Dashboard --------------------
@app.route("/dashboard")
@roles_required("admin", "staff")
def dashboard():
    stats = {}
    for key, table in [
        ("customers", "customers"), ("parcels", "parcels"),
        ("accounts", "savings_accounts"), ("payments", "payments")
    ]:
        stats[key] = query(f"SELECT COUNT(*) AS n FROM {table}", fetch=True)[0]["n"]

    recent = query(
        """SELECT parcel_no, sender_name, receiver_name, destination, status, booking_date
           FROM parcels ORDER BY id DESC LIMIT 5""", fetch=True
    )
    return render_template("dashboard.html", stats=stats, recent=recent)


# -------------------- Admin / Staff Operations --------------------
@app.route("/customers", methods=["GET", "POST"])
@roles_required("admin", "staff")
def customers():
    if request.method == "POST":
        d = request.form
        query(
            "INSERT INTO customers(name, phone, email, address) VALUES(%s, %s, %s, %s)",
            (d["name"], d["phone"], d.get("email"), d["address"])
        )
        flash("Customer added successfully.", "success")
        return redirect(url_for("customers"))
    rows = query("SELECT * FROM customers ORDER BY id DESC", fetch=True)
    return render_template("customers.html", rows=rows)


@app.route("/parcels", methods=["GET", "POST"])
@roles_required("admin", "staff")
def parcels():
    if request.method == "POST":
        d = request.form
        query(
            """INSERT INTO parcels(parcel_no, sender_name, receiver_name, destination,
               parcel_type, weight, charge, status, booking_date)
               VALUES(%s, %s, %s, %s, %s, %s, %s, 'Booked', %s)""",
            (d["parcel_no"], d["sender_name"], d["receiver_name"], d["destination"],
             d["parcel_type"], d["weight"], d["charge"], date.today())
        )
        flash("Parcel booked successfully.", "success")
        return redirect(url_for("parcels"))
    rows = query("SELECT * FROM parcels ORDER BY id DESC", fetch=True)
    return render_template("parcels.html", rows=rows)


@app.route("/update-status/<int:parcel_id>", methods=["POST"])
@roles_required("admin", "staff")
def update_status(parcel_id):
    allowed_statuses = {"Booked", "Dispatched", "In Transit", "Out for Delivery", "Delivered", "Returned"}
    status = request.form.get("status", "")
    if status not in allowed_statuses:
        abort(400)
    query("UPDATE parcels SET status=%s WHERE id=%s", (status, parcel_id))
    flash("Parcel status updated.", "success")
    return redirect(url_for("parcels"))


@app.route("/accounts", methods=["GET", "POST"])
@roles_required("admin")
def accounts():
    if request.method == "POST":
        d = request.form
        query(
            "INSERT INTO savings_accounts(account_no, customer_name, balance) VALUES(%s, %s, %s)",
            (d["account_no"], d["customer_name"], d["balance"])
        )
        flash("Savings account created.", "success")
        return redirect(url_for("accounts"))
    rows = query("SELECT * FROM savings_accounts ORDER BY id DESC", fetch=True)
    return render_template("accounts.html", rows=rows)


@app.route("/payments", methods=["GET", "POST"])
@roles_required("admin", "staff")
def payments():
    if request.method == "POST":
        d = request.form
        query(
            "INSERT INTO payments(customer_name, service, amount, payment_mode) VALUES(%s, %s, %s, %s)",
            (d["customer_name"], d["service"], d["amount"], d["payment_mode"])
        )
        flash("Payment recorded.", "success")
        return redirect(url_for("payments"))
    rows = query("SELECT * FROM payments ORDER BY id DESC", fetch=True)
    return render_template("payments.html", rows=rows)


@app.route("/delete-customer/<int:item_id>", methods=["POST"])
@roles_required("admin")
def delete_customer(item_id):
    query("DELETE FROM customers WHERE id=%s", (item_id,))
    flash("Customer deleted.", "success")
    return redirect(url_for("customers"))


@app.route("/delete-parcel/<int:item_id>", methods=["POST"])
@roles_required("admin")
def delete_parcel(item_id):
    query("DELETE FROM parcels WHERE id=%s", (item_id,))
    flash("Parcel deleted.", "success")
    return redirect(url_for("parcels"))


# Admin creates accounts. Customer accounts are linked to an existing customer ID.
@app.route("/admin/users", methods=["GET", "POST"])
@roles_required("admin")
def manage_users():
    ensure_auth_table()
    customer_rows = query("SELECT id, name, phone FROM customers ORDER BY name", fetch=True)
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "staff")
        customer_id = request.form.get("customer_id") or None
        if not username or len(password) < 10:
            flash("Enter a username and a password of at least 10 characters.", "danger")
        elif role not in {"admin", "staff", "customer"}:
            abort(400)
        elif role == "customer" and not customer_id:
            flash("Select the customer record to link to this login.", "danger")
        else:
            if customer_id:
                linked = query("SELECT id FROM customers WHERE id=%s LIMIT 1", (customer_id,), fetch=True)
                if not linked:
                    abort(400)
            query(
                "INSERT INTO app_users(username, password_hash, role, customer_id) VALUES(%s, %s, %s, %s)",
                (username, generate_password_hash(password), role, customer_id)
            )
            flash("User account created successfully.", "success")
            return redirect(url_for("manage_users"))

    users = query(
        "SELECT id, username, role, customer_id, is_active, created_at FROM app_users ORDER BY id DESC",
        fetch=True
    )
    return render_template_string("""
    <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Manage Users</title><link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet"></head>
    <body class="bg-light"><main class="container py-4"><h1>Manage Staff and Customer Logins</h1>
    {% with messages=get_flashed_messages(with_categories=true) %}{% for category,message in messages %}<div class="alert alert-{{category}}">{{message}}</div>{% endfor %}{% endwith %}
    <div class="card mb-4"><div class="card-body"><h4>Create Login</h4><form method="post" class="row g-3">
    <div class="col-md-4"><label class="form-label">Username</label><input class="form-control" name="username" required></div>
    <div class="col-md-4"><label class="form-label">Temporary password (min 10 chars)</label><input class="form-control" name="password" type="password" minlength="10" required></div>
    <div class="col-md-4"><label class="form-label">Role</label><select class="form-select" name="role"><option value="staff">Staff</option><option value="customer">Customer</option><option value="admin">Admin</option></select></div>
    <div class="col-md-6"><label class="form-label">Customer record (for Customer role)</label><select class="form-select" name="customer_id"><option value="">Not applicable</option>{% for c in customers %}<option value="{{c.id}}">{{c.name}} — {{c.phone}} (ID {{c.id}})</option>{% endfor %}</select></div>
    <div class="col-12"><button class="btn btn-primary">Create Account</button> <a class="btn btn-outline-secondary" href="{{url_for('dashboard')}}">Dashboard</a></div>
    </form></div></div><div class="card"><div class="card-body"><h4>Existing Accounts</h4><div class="table-responsive"><table class="table"><thead><tr><th>Username</th><th>Role</th><th>Customer ID</th><th>Active</th></tr></thead><tbody>
    {% for u in users %}<tr><td>{{u.username}}</td><td>{{u.role}}</td><td>{{u.customer_id or '-'}}</td><td>{{'Yes' if u.is_active else 'No'}}</td></tr>{% endfor %}
    </tbody></table></div></div></div></main></body></html>
    """, users=users, customers=customer_rows)


@app.route("/my-account")
@roles_required("customer")
def my_account():
    customer_id = g.current_user["customer_id"]
    if not customer_id:
        abort(403)
    rows = query(
        "SELECT id, name, phone, email, address, created_at FROM customers WHERE id=%s LIMIT 1",
        (customer_id,), fetch=True
    )
    if not rows:
        abort(404)
    customer = rows[0]
    return render_template_string("""
    <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>My Customer Details</title><link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet"></head>
    <body class="bg-light"><main class="container py-5"><div class="card card-body"><h1>My Details</h1>
    <p><b>Name:</b> {{c.name}}</p><p><b>Phone:</b> {{c.phone}}</p><p><b>Email:</b> {{c.email or '-'}}</p><p><b>Address:</b> {{c.address}}</p>
    <a href="{{url_for('my_parcels')}}">My Parcels</a> | <a href="{{url_for('logout')}}">Logout</a></div></main></body></html>
    """, c=customer)


@app.route("/my-parcels")
@roles_required("customer")
def my_parcels():
    customer_id = g.current_user["customer_id"]
    if not customer_id:
        abort(403)
    customer_rows = query("SELECT name FROM customers WHERE id=%s LIMIT 1", (customer_id,), fetch=True)
    if not customer_rows:
        abort(404)
    customer_name = customer_rows[0]["name"]
    rows = query(
        """SELECT parcel_no, destination, parcel_type, status, booking_date
           FROM parcels WHERE sender_name=%s OR receiver_name=%s ORDER BY id DESC""",
        (customer_name, customer_name), fetch=True
    )
    return render_template_string("""
    <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>My Parcels</title><link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet"></head>
    <body class="bg-light"><main class="container py-5"><div class="card card-body"><h1>My Parcels</h1>
    <div class="table-responsive"><table class="table"><thead><tr><th>Parcel No.</th><th>Destination</th><th>Type</th><th>Status</th><th>Booking Date</th></tr></thead><tbody>
    {% for p in rows %}<tr><td>{{p.parcel_no}}</td><td>{{p.destination}}</td><td>{{p.parcel_type}}</td><td>{{p.status}}</td><td>{{p.booking_date}}</td></tr>{% else %}<tr><td colspan="5">No parcels linked to your account.</td></tr>{% endfor %}
    </tbody></table></div><a href="{{url_for('my_account')}}">My Details</a> | <a href="{{url_for('logout')}}">Logout</a></div></main></body></html>
    """, rows=rows)


@app.errorhandler(403)
def forbidden(_error):
    return "Access denied: you do not have permission to view this page.", 403


@app.errorhandler(404)
def not_found(_error):
    return "Page or record not found.", 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
