"""
AeroFuel Logistics - DEMO application with an intentional vulnerability.

!! FOR SCANNER / CI-CD DEMO USE ONLY. DO NOT DEPLOY TO THE INTERNET. !!

Intentional critical vulnerability
----------------------------------
CWE-89 SQL Injection. User input is concatenated directly into SQL strings in:
  1. POST /login            (authentication bypass)
  2. GET  /orders?q=...     (UNION-based data extraction)

THE FIX (for your demo): replace string-built queries with parameterized
queries. Both vulnerable spots are marked with  # VULNERABLE  and the
corrected version is shown in a  # FIX  comment directly below each one.
"""
import os
import sqlite3
from flask import Flask, g, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = "demo-only-secret"
DB_PATH = os.path.join(os.path.dirname(__file__), "aerofuel.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            full_name TEXT,
            role TEXT,
            api_key TEXT
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            order_ref TEXT,
            customer TEXT,
            airport TEXT,
            product TEXT,
            volume_gal INTEGER,
            status TEXT
        );
        """
    )
    db.executemany(
        "INSERT INTO users (username, password, full_name, role, api_key) VALUES (?,?,?,?,?)",
        [
            ("admin", "Sup3rS3cret!", "Dana Whitfield", "administrator", "AFK-9f3a-ADMIN-0001"),
            ("jlopez", "welcome123", "Jorge Lopez", "dispatcher", "AFK-77b2-DISP-0042"),
            ("mchen", "fuelup2026", "Mei Chen", "account_manager", "AFK-c10d-ACCT-0107"),
        ],
    )
    db.executemany(
        "INSERT INTO orders (order_ref, customer, airport, product, volume_gal, status) VALUES (?,?,?,?,?,?)",
        [
            ("AF-10231", "Meridian Air Cargo", "KMIA", "Jet A-1", 12500, "Delivered"),
            ("AF-10232", "Skyline Charter", "KFLL", "Jet A", 4200, "In Transit"),
            ("AF-10233", "Northwind Airlines", "KJFK", "Jet A-1", 48000, "Scheduled"),
            ("AF-10234", "Halcyon Aviation", "EGLL", "SAF Blend 30", 15800, "Delivered"),
            ("AF-10235", "Pacific Rim Freight", "RJTT", "Jet A-1", 36200, "In Transit"),
            ("AF-10236", "Meridian Air Cargo", "KORD", "Avgas 100LL", 1800, "Scheduled"),
            ("AF-10237", "Aurora Regional", "KDEN", "Jet A", 9400, "Delivered"),
            ("AF-10238", "Halcyon Aviation", "LFPG", "SAF Blend 30", 22000, "Scheduled"),
        ],
    )
    db.commit()
    db.close()


@app.context_processor
def inject_user():
    return {"current_user": session.get("user")}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # VULNERABLE: user input concatenated straight into the SQL statement (CWE-89)
        query = (
            "SELECT * FROM users WHERE username = '" + username
            + "' AND password = '" + password + "'"
        )
        # FIX:
        # query = "SELECT * FROM users WHERE username = ? AND password = ?"
        # user = get_db().execute(query, (username, password)).fetchone()

        try:
            user = get_db().execute(query).fetchone()
        except sqlite3.Error as exc:
            # Verbose DB errors also help an attacker; scanners flag this too.
            error = f"Database error: {exc}"
            user = None

        if user:
            session["user"] = {"name": user["full_name"], "role": user["role"]}
            return redirect(url_for("portal"))
        error = error or "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/portal")
def portal():
    if "user" not in session:
        return redirect(url_for("login"))
    db = get_db()
    stats = {
        "open": db.execute("SELECT COUNT(*) FROM orders WHERE status != 'Delivered'").fetchone()[0],
        "gallons": db.execute("SELECT COALESCE(SUM(volume_gal),0) FROM orders").fetchone()[0],
        "airports": db.execute("SELECT COUNT(DISTINCT airport) FROM orders").fetchone()[0],
    }
    return render_template("portal.html", stats=stats)


@app.route("/orders")
def orders():
    if "user" not in session:
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    error = None
    rows = []

    # VULNERABLE: search term concatenated into SQL (CWE-89, UNION-injectable)
    sql = (
        "SELECT order_ref, customer, airport, product, volume_gal, status "
        "FROM orders WHERE customer LIKE '%" + q + "%' OR airport LIKE '%" + q + "%'"
    )
    # FIX:
    # sql = ("SELECT order_ref, customer, airport, product, volume_gal, status "
    #        "FROM orders WHERE customer LIKE ? OR airport LIKE ?")
    # rows = get_db().execute(sql, (f"%{q}%", f"%{q}%")).fetchall()

    try:
        rows = get_db().execute(sql).fetchall()
    except sqlite3.Error as exc:
        error = f"Database error: {exc}"
    return render_template("orders.html", rows=rows, q=q, error=error)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
