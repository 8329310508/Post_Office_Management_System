
import os
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, flash
import mysql.connector
from datetime import date

app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "change-this-secret-key"
)

# TiDB Online Database Configuration
BASE_DIR = Path(__file__).resolve().parent
CA_PATH = Path(os.environ.get("TIDB_CA_PATH", str(BASE_DIR / "ca.pem")))

DB_CONFIG = {
    "host": "gateway01.ap-southeast-1.prod.aws.tidbcloud.com",
    "port": 4000,
    "user": "fDD576J9SicgHMi.root",
    "password": os.environ.get("TIDB_PASSWORD", ""),
    "database": "post_office_db",
    "ssl_ca": str(CA_PATH),
    "ssl_verify_cert": True,
    "ssl_verify_identity": True,
    "connection_timeout": 20
}


# Database Connection
def get_db():
    if not DB_CONFIG["password"]:
        raise RuntimeError(
            "TIDB_PASSWORD environment variable is not set."
        )

    if not CA_PATH.is_file():
        raise FileNotFoundError(
            "CA certificate ca.pem not found in project folder."
        )

    return mysql.connector.connect(**DB_CONFIG)


# Database Query Function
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


# Dashboard
@app.route("/")
def dashboard():
    stats = {}

    for key, table in [
        ("customers", "customers"),
        ("parcels", "parcels"),
        ("accounts", "savings_accounts"),
        ("payments", "payments")
    ]:
        stats[key] = query(
            f"SELECT COUNT(*) AS n FROM {table}",
            fetch=True
        )[0]["n"]

    recent = query(
        """SELECT parcel_no, sender_name, receiver_name, destination,
                  status, booking_date
           FROM parcels
           ORDER BY id DESC LIMIT 5""",
        fetch=True
    )

    return render_template(
        "dashboard.html",
        stats=stats,
        recent=recent
    )


# Customer Management
@app.route("/customers", methods=["GET", "POST"])
def customers():
    if request.method == "POST":
        d = request.form

        query(
            """INSERT INTO customers(name, phone, email, address)
               VALUES(%s, %s, %s, %s)""",
            (
                d["name"],
                d["phone"],
                d.get("email"),
                d["address"]
            )
        )

        flash("Customer added successfully.", "success")
        return redirect(url_for("customers"))

    rows = query(
        "SELECT * FROM customers ORDER BY id DESC",
        fetch=True
    )

    return render_template("customers.html", rows=rows)


# Parcel Booking
@app.route("/parcels", methods=["GET", "POST"])
def parcels():
    if request.method == "POST":
        d = request.form

        query(
            """INSERT INTO parcels(
                   parcel_no, sender_name, receiver_name, destination,
                   parcel_type, weight, charge, status, booking_date
               )
               VALUES(%s, %s, %s, %s, %s, %s, %s, 'Booked', %s)""",
            (
                d["parcel_no"],
                d["sender_name"],
                d["receiver_name"],
                d["destination"],
                d["parcel_type"],
                d["weight"],
                d["charge"],
                date.today()
            )
        )

        flash("Parcel booked successfully.", "success")
        return redirect(url_for("parcels"))

    rows = query(
        "SELECT * FROM parcels ORDER BY id DESC",
        fetch=True
    )

    return render_template("parcels.html", rows=rows)


# Parcel Tracking
@app.route("/tracking", methods=["GET", "POST"])
def tracking():
    result = None

    if request.method == "POST":
        result = query(
            "SELECT * FROM parcels WHERE parcel_no=%s",
            (request.form["parcel_no"],),
            fetch=True
        )

        result = result[0] if result else None

    return render_template("tracking.html", parcel=result)


# Update Parcel Status
@app.route("/update-status/<int:parcel_id>", methods=["POST"])
def update_status(parcel_id):
    query(
        "UPDATE parcels SET status=%s WHERE id=%s",
        (request.form["status"], parcel_id)
    )

    flash("Parcel status updated.", "success")
    return redirect(url_for("parcels"))


# Savings Account Management
@app.route("/accounts", methods=["GET", "POST"])
def accounts():
    if request.method == "POST":
        d = request.form

        query(
            """INSERT INTO savings_accounts(
                   account_no, customer_name, balance
               )
               VALUES(%s, %s, %s)""",
            (
                d["account_no"],
                d["customer_name"],
                d["balance"]
            )
        )

        flash("Savings account created.", "success")
        return redirect(url_for("accounts"))

    rows = query(
        "SELECT * FROM savings_accounts ORDER BY id DESC",
        fetch=True
    )

    return render_template("accounts.html", rows=rows)


# Service Payments
@app.route("/payments", methods=["GET", "POST"])
def payments():
    if request.method == "POST":
        d = request.form

        query(
            """INSERT INTO payments(
                   customer_name, service, amount, payment_mode
               )
               VALUES(%s, %s, %s, %s)""",
            (
                d["customer_name"],
                d["service"],
                d["amount"],
                d["payment_mode"]
            )
        )

        flash("Payment recorded.", "success")
        return redirect(url_for("payments"))

    rows = query(
        "SELECT * FROM payments ORDER BY id DESC",
        fetch=True
    )

    return render_template("payments.html", rows=rows)


# Delete Customer
@app.route("/delete-customer/<int:item_id>", methods=["POST"])
def delete_customer(item_id):
    query(
        "DELETE FROM customers WHERE id=%s",
        (item_id,)
    )

    flash("Customer deleted.", "success")
    return redirect(url_for("customers"))


# Delete Parcel
@app.route("/delete-parcel/<int:item_id>", methods=["POST"])
def delete_parcel(item_id):
    query(
        "DELETE FROM parcels WHERE id=%s",
        (item_id,)
    )

    flash("Parcel deleted.", "success")
    return redirect(url_for("parcels"))


# Run Flask Application
if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
