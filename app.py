import csv
import io
import os
import random
import re
import sqlite3
import string
from contextlib import closing
from datetime import datetime, timedelta

from flask import (Flask, flash, g, redirect, render_template, request,
                    send_file, session, url_for)
from flask_wtf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-change-me")
app.config["SESSION_COOKIE_HTTPONLY"] = True

csrf = CSRFProtect(app)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "banking.db")

# ---------- CONFIG ----------
SESSION_TIMEOUT_MINUTES = 10
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
DEFAULT_DAILY_LIMIT = 50000.0
SAVINGS_ANNUAL_INTEREST_RATE = 0.04  # 4% per year, applied monthly
FD_ANNUAL_INTEREST_RATE = 0.065      # 6.5% per year on fixed deposits


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------- DATABASE ----------
def init_db():
    with closing(get_db()) as conn:
        cur = conn.cursor()

        cur.execute("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            is_admin INTEGER NOT NULL DEFAULT 0,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT
        )
        """)

        cur.execute("""
        CREATE TABLE IF NOT EXISTS accounts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            account_name TEXT NOT NULL,
            account_number TEXT UNIQUE NOT NULL,
            account_type TEXT NOT NULL DEFAULT 'Savings',
            balance REAL DEFAULT 1000,
            created_at TEXT NOT NULL,
            frozen INTEGER NOT NULL DEFAULT 0,
            daily_limit REAL NOT NULL DEFAULT 50000,
            last_interest_date TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """)

        cur.execute("""
        CREATE TABLE IF NOT EXISTS transactions(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_account TEXT,
            receiver_account TEXT,
            amount REAL NOT NULL,
            type TEXT NOT NULL DEFAULT 'transfer',
            date TEXT NOT NULL
        )
        """)

        cur.execute("""
        CREATE TABLE IF NOT EXISTS beneficiaries(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            nickname TEXT NOT NULL,
            account_number TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """)

        cur.execute("""
        CREATE TABLE IF NOT EXISTS loans(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            amount REAL NOT NULL,
            purpose TEXT,
            term_months INTEGER NOT NULL,
            interest_rate REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            applied_date TEXT NOT NULL,
            decided_date TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """)

        cur.execute("""
        CREATE TABLE IF NOT EXISTS fixed_deposits(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            account_number TEXT NOT NULL,
            amount REAL NOT NULL,
            rate REAL NOT NULL,
            term_months INTEGER NOT NULL,
            start_date TEXT NOT NULL,
            maturity_date TEXT NOT NULL,
            maturity_amount REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """)

        conn.commit()

        # Make sure there is always an admin demo account.
        cur.execute("SELECT id FROM users WHERE username='admin'")
        if not cur.fetchone():
            cur.execute(
                "INSERT INTO users(username, password, email, is_admin) VALUES(?, ?, ?, 1)",
                ("admin", generate_password_hash("Admin@123"), "admin@mybank.test")
            )
            conn.commit()


init_db()


# ---------- HELPERS ----------
def generate_account_number(cur):
    while True:
        account_number = str(random.randint(100000, 999999))
        cur.execute("SELECT id FROM accounts WHERE account_number=?", (account_number,))
        if not cur.fetchone():
            return account_number


def generate_otp():
    return "".join(random.choices(string.digits, k=6))


def clean_text(value):
    return value.strip() if value else ""


def login_required():
    return "user_id" in session


def admin_required():
    return session.get("is_admin") is True


def password_strength_ok(password):
    """Server-side minimum strength: 8+ chars, upper, lower, digit."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must include at least one digit."
    return True, ""


def send_email_notification(to_email, subject, body):
    """
    Email sending is simulated for this project (no SMTP credentials configured).
    In production, wire this up to Flask-Mail / an SMTP provider / SES etc.
    """
    print(f"[EMAIL SIMULATED] To: {to_email} | Subject: {subject}\n{body}\n")


def apply_savings_interest(cur, account):
    """Apply simple monthly interest to a savings account if a month has passed."""
    if account["account_type"] != "Savings":
        return
    last = account["last_interest_date"]
    due = False
    if not last:
        due = True
    else:
        last_dt = datetime.strptime(last, "%Y-%m-%d %H:%M:%S")
        if datetime.now() - last_dt >= timedelta(days=30):
            due = True
    if due:
        monthly_rate = SAVINGS_ANNUAL_INTEREST_RATE / 12
        interest = round(account["balance"] * monthly_rate, 2)
        if interest > 0:
            cur.execute(
                "UPDATE accounts SET balance = balance + ?, last_interest_date=? WHERE id=?",
                (interest, now_str(), account["id"])
            )
            cur.execute("""
                INSERT INTO transactions(sender_account, receiver_account, amount, type, date)
                VALUES(NULL, ?, ?, 'interest', ?)
            """, (account["account_number"], interest, now_str()))
        else:
            cur.execute("UPDATE accounts SET last_interest_date=? WHERE id=?", (now_str(), account["id"]))


@app.before_request
def enforce_session_timeout():
    if "user_id" in session:
        last_active = session.get("last_active")
        if last_active:
            last_dt = datetime.strptime(last_active, "%Y-%m-%d %H:%M:%S")
            if datetime.now() - last_dt > timedelta(minutes=SESSION_TIMEOUT_MINUTES):
                session.clear()
                flash("You were logged out due to inactivity.", "error")
                return redirect(url_for("login"))
        session["last_active"] = now_str()


@app.context_processor
def inject_globals():
    return {"current_year": datetime.now().year}


# ---------- HOME ----------
@app.route("/")
def home():
    return render_template("index.html")


# ---------- REGISTER ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = clean_text(request.form.get("username"))
        password = request.form.get("password", "")
        email = clean_text(request.form.get("email"))

        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("register.html")

        ok, message = password_strength_ok(password)
        if not ok:
            flash(message, "error")
            return render_template("register.html")

        hashed_password = generate_password_hash(password)

        with closing(get_db()) as conn:
            cur = conn.cursor()
            try:
                cur.execute(
                    "INSERT INTO users(username, password, email) VALUES(?, ?, ?)",
                    (username, hashed_password, email)
                )
                user_id = cur.lastrowid

                accounts = [
                    ("Savings", generate_account_number(cur), "Savings", 5000),
                    ("Business", generate_account_number(cur), "Business", 10000),
                ]

                cur.executemany("""
                    INSERT INTO accounts(user_id, account_name, account_number, account_type, balance, created_at, daily_limit)
                    VALUES(?, ?, ?, ?, ?, ?, ?)
                """, [
                    (user_id, name, number, atype, balance, now_str(), DEFAULT_DAILY_LIMIT)
                    for name, number, atype, balance in accounts
                ])

                conn.commit()
            except sqlite3.IntegrityError:
                conn.rollback()
                flash("That username is already taken.", "error")
                return render_template("register.html")

        flash("Account created successfully. Please log in.", "success")
        return redirect("/login")

    return render_template("register.html")


# ---------- LOGIN ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = clean_text(request.form.get("username"))
        password = request.form.get("password", "")

        with closing(get_db()) as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM users WHERE username=?", (username,))
            user = cur.fetchone()

            if not user:
                flash("Invalid credentials.", "error")
                return render_template("login.html")

            # Account lock check
            if user["locked_until"]:
                locked_until = datetime.strptime(user["locked_until"], "%Y-%m-%d %H:%M:%S")
                if datetime.now() < locked_until:
                    minutes_left = int((locked_until - datetime.now()).total_seconds() // 60) + 1
                    flash(f"Account locked due to failed login attempts. Try again in {minutes_left} minute(s).", "error")
                    return render_template("login.html")

            if check_password_hash(user["password"], password):
                cur.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (user["id"],))
                conn.commit()

                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["is_admin"] = bool(user["is_admin"])
                session["last_active"] = now_str()
                return redirect("/dashboard")

            # Wrong password: bump failed attempts
            attempts = user["failed_attempts"] + 1
            if attempts >= MAX_FAILED_ATTEMPTS:
                locked_until = (datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
                cur.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                            (attempts, locked_until, user["id"]))
                conn.commit()
                flash(f"Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes.", "error")
            else:
                cur.execute("UPDATE users SET failed_attempts=? WHERE id=?", (attempts, user["id"]))
                conn.commit()
                remaining = MAX_FAILED_ATTEMPTS - attempts
                flash(f"Invalid credentials. {remaining} attempt(s) remaining before lockout.", "error")

        return render_template("login.html")

    return render_template("login.html")


# ---------- LOGOUT ----------
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# ---------- DASHBOARD ----------
@app.route("/dashboard")
def dashboard():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM accounts WHERE user_id=?", (session["user_id"],))
        accounts = cur.fetchall()

        # Passive monthly interest application for savings accounts.
        for acc in accounts:
            apply_savings_interest(cur, acc)
        conn.commit()

        cur.execute("SELECT * FROM accounts WHERE user_id=?", (session["user_id"],))
        accounts = cur.fetchall()

    total_balance = sum(a["balance"] for a in accounts)
    return render_template(
        "dashboard.html",
        username=session["username"],
        accounts=accounts,
        total_balance=total_balance
    )


# ---------- ACCOUNT DETAILS ----------
@app.route("/account/<account_number>")
def account_details(account_number):
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM accounts WHERE account_number=? AND user_id=?",
            (account_number, session["user_id"])
        )
        account = cur.fetchone()

        if not account:
            flash("Account not found.", "error")
            return redirect("/dashboard")

        cur.execute("""
            SELECT * FROM transactions
            WHERE sender_account=? OR receiver_account=?
            ORDER BY id DESC LIMIT 10
        """, (account_number, account_number))
        recent_transactions = cur.fetchall()

    return render_template("account_details.html", account=account, recent_transactions=recent_transactions)


# ---------- DEPOSIT ----------
@app.route("/deposit", methods=["GET", "POST"])
def deposit():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM accounts WHERE user_id=?", (session["user_id"],))
        accounts = cur.fetchall()

        if request.method == "POST":
            account_number = clean_text(request.form.get("account_number"))
            try:
                amount = float(request.form.get("amount", 0))
            except ValueError:
                flash("Invalid amount.", "error")
                return render_template("deposit.html", accounts=accounts)

            if amount <= 0:
                flash("Amount must be greater than zero.", "error")
                return render_template("deposit.html", accounts=accounts)

            cur.execute(
                "SELECT * FROM accounts WHERE account_number=? AND user_id=?",
                (account_number, session["user_id"])
            )
            account = cur.fetchone()
            if not account:
                flash("Account not found.", "error")
                return render_template("deposit.html", accounts=accounts)

            if account["frozen"]:
                flash("This account is frozen and cannot accept deposits.", "error")
                return render_template("deposit.html", accounts=accounts)

            cur.execute("UPDATE accounts SET balance = balance + ? WHERE account_number=?", (amount, account_number))
            cur.execute("""
                INSERT INTO transactions(sender_account, receiver_account, amount, type, date)
                VALUES(NULL, ?, ?, 'deposit', ?)
            """, (account_number, amount, now_str()))
            conn.commit()

            flash(f"Rs. {amount:.2f} deposited into account {account_number}.", "success")
            return redirect("/dashboard")

    return render_template("deposit.html", accounts=accounts)


# ---------- WITHDRAW ----------
@app.route("/withdraw", methods=["GET", "POST"])
def withdraw():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM accounts WHERE user_id=?", (session["user_id"],))
        accounts = cur.fetchall()

        if request.method == "POST":
            account_number = clean_text(request.form.get("account_number"))
            try:
                amount = float(request.form.get("amount", 0))
            except ValueError:
                flash("Invalid amount.", "error")
                return render_template("withdraw.html", accounts=accounts)

            if amount <= 0:
                flash("Amount must be greater than zero.", "error")
                return render_template("withdraw.html", accounts=accounts)

            cur.execute(
                "SELECT * FROM accounts WHERE account_number=? AND user_id=?",
                (account_number, session["user_id"])
            )
            account = cur.fetchone()
            if not account:
                flash("Account not found.", "error")
                return render_template("withdraw.html", accounts=accounts)

            if account["frozen"]:
                flash("This account is frozen and cannot be used for withdrawals.", "error")
                return render_template("withdraw.html", accounts=accounts)

            if account["balance"] < amount:
                flash("Insufficient balance.", "error")
                return render_template("withdraw.html", accounts=accounts)

            cur.execute("UPDATE accounts SET balance = balance - ? WHERE account_number=?", (amount, account_number))
            cur.execute("""
                INSERT INTO transactions(sender_account, receiver_account, amount, type, date)
                VALUES(?, NULL, ?, 'withdrawal', ?)
            """, (account_number, amount, now_str()))
            conn.commit()

            flash(f"Rs. {amount:.2f} withdrawn from account {account_number}.", "success")
            return redirect("/dashboard")

    return render_template("withdraw.html", accounts=accounts)


# ---------- TRANSFER (step 1: details -> OTP) ----------
@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM accounts WHERE user_id=?", (session["user_id"],))
        accounts = cur.fetchall()
        cur.execute("SELECT * FROM beneficiaries WHERE user_id=? ORDER BY nickname", (session["user_id"],))
        beneficiaries = cur.fetchall()

    if request.method == "POST":
        sender = clean_text(request.form.get("sender"))
        receiver = clean_text(request.form.get("receiver"))

        try:
            amount = float(request.form.get("amount", 0))
        except ValueError:
            flash("Invalid amount.", "error")
            return render_template("transfer.html", accounts=accounts, beneficiaries=beneficiaries)

        if amount <= 0:
            flash("Amount must be greater than zero.", "error")
            return render_template("transfer.html", accounts=accounts, beneficiaries=beneficiaries)

        if sender == receiver:
            flash("Sender and receiver accounts must be different.", "error")
            return render_template("transfer.html", accounts=accounts, beneficiaries=beneficiaries)

        with closing(get_db()) as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM accounts WHERE account_number=? AND user_id=?", (sender, session["user_id"]))
            sender_account = cur.fetchone()

            if not sender_account:
                flash("Sender account not found.", "error")
                return render_template("transfer.html", accounts=accounts, beneficiaries=beneficiaries)

            if sender_account["frozen"]:
                flash("This account is frozen and cannot send transfers.", "error")
                return render_template("transfer.html", accounts=accounts, beneficiaries=beneficiaries)

            if sender_account["balance"] < amount:
                flash("Insufficient balance.", "error")
                return render_template("transfer.html", accounts=accounts, beneficiaries=beneficiaries)

            cur.execute("SELECT * FROM accounts WHERE account_number=?", (receiver,))
            receiver_account = cur.fetchone()
            if not receiver_account:
                flash("Receiver account not found.", "error")
                return render_template("transfer.html", accounts=accounts, beneficiaries=beneficiaries)

            # Daily transfer limit check
            cur.execute("""
                SELECT COALESCE(SUM(amount), 0) AS total FROM transactions
                WHERE sender_account=? AND type='transfer' AND date >= ?
            """, (sender, datetime.now().strftime("%Y-%m-%d 00:00:00")))
            sent_today = cur.fetchone()["total"]

            if sent_today + amount > sender_account["daily_limit"]:
                remaining = max(sender_account["daily_limit"] - sent_today, 0)
                flash(f"This transfer exceeds your daily transfer limit. Remaining limit today: Rs. {remaining:.2f}", "error")
                return render_template("transfer.html", accounts=accounts, beneficiaries=beneficiaries)

        # All checks passed - generate OTP and stash the pending transfer in session.
        otp = generate_otp()
        session["pending_transfer"] = {
            "sender": sender,
            "receiver": receiver,
            "amount": amount,
            "otp": otp,
            "expires": (datetime.now() + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S"),
        }

        # OTP delivery is simulated (no SMS/email gateway configured) - shown directly for demo purposes.
        flash(f"Your OTP is {otp} (valid for 5 minutes). In production this would be sent via SMS/email instead of shown here.", "info")
        return redirect("/transfer/confirm")

    return render_template("transfer.html", accounts=accounts, beneficiaries=beneficiaries)


# ---------- TRANSFER (step 2: OTP confirmation) ----------
@app.route("/transfer/confirm", methods=["GET", "POST"])
def transfer_confirm():
    if not login_required():
        return redirect("/login")

    pending = session.get("pending_transfer")
    if not pending:
        flash("No pending transfer found. Please start a new transfer.", "error")
        return redirect("/transfer")

    if datetime.now() > datetime.strptime(pending["expires"], "%Y-%m-%d %H:%M:%S"):
        session.pop("pending_transfer", None)
        flash("Your OTP has expired. Please start the transfer again.", "error")
        return redirect("/transfer")

    if request.method == "POST":
        submitted_otp = clean_text(request.form.get("otp"))

        if submitted_otp != pending["otp"]:
            flash("Incorrect OTP. Please try again.", "error")
            return render_template("transfer_confirm.html", pending=pending)

        sender = pending["sender"]
        receiver = pending["receiver"]
        amount = pending["amount"]

        with closing(get_db()) as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM accounts WHERE account_number=? AND user_id=?", (sender, session["user_id"]))
            sender_account = cur.fetchone()

            cur.execute("SELECT * FROM accounts WHERE account_number=?", (receiver,))
            receiver_account = cur.fetchone()

            if not sender_account or not receiver_account or sender_account["balance"] < amount:
                session.pop("pending_transfer", None)
                flash("Transfer could not be completed. Please try again.", "error")
                return redirect("/transfer")

            try:
                cur.execute("UPDATE accounts SET balance = balance - ? WHERE account_number=?", (amount, sender))
                cur.execute("UPDATE accounts SET balance = balance + ? WHERE account_number=?", (amount, receiver))
                cur.execute("""
                    INSERT INTO transactions(sender_account, receiver_account, amount, type, date)
                    VALUES(?, ?, ?, 'transfer', ?)
                """, (sender, receiver, amount, now_str()))
                conn.commit()
            except sqlite3.Error:
                conn.rollback()
                flash("Transfer failed due to a database error.", "error")
                return redirect("/transfer")

            # Email notification (simulated)
            cur.execute("SELECT email FROM users WHERE id=?", (session["user_id"],))
            row = cur.fetchone()
            if row and row["email"]:
                send_email_notification(
                    row["email"],
                    "Transfer Confirmation - My Bank",
                    f"Rs. {amount:.2f} was transferred from account {sender} to account {receiver} on {now_str()}."
                )

        session.pop("pending_transfer", None)
        flash(f"Rs. {amount:.2f} transferred successfully from {sender} to {receiver}.", "success")
        return redirect("/dashboard")

    return render_template("transfer_confirm.html", pending=pending)


# ---------- BENEFICIARIES ----------
@app.route("/beneficiaries", methods=["GET", "POST"])
def beneficiaries():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()

        if request.method == "POST":
            nickname = clean_text(request.form.get("nickname"))
            account_number = clean_text(request.form.get("account_number"))

            if not nickname or not account_number:
                flash("Nickname and account number are required.", "error")
            else:
                cur.execute("SELECT id FROM accounts WHERE account_number=?", (account_number,))
                if not cur.fetchone():
                    flash("No account exists with that account number.", "error")
                else:
                    cur.execute("""
                        INSERT INTO beneficiaries(user_id, nickname, account_number, created_at)
                        VALUES(?, ?, ?, ?)
                    """, (session["user_id"], nickname, account_number, now_str()))
                    conn.commit()
                    flash("Beneficiary saved.", "success")

        cur.execute("SELECT * FROM beneficiaries WHERE user_id=? ORDER BY nickname", (session["user_id"],))
        saved = cur.fetchall()

    return render_template("beneficiaries.html", beneficiaries=saved)


@app.route("/beneficiaries/<int:beneficiary_id>/delete", methods=["POST"])
def delete_beneficiary(beneficiary_id):
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("DELETE FROM beneficiaries WHERE id=? AND user_id=?", (beneficiary_id, session["user_id"]))
        conn.commit()

    flash("Beneficiary removed.", "success")
    return redirect("/beneficiaries")


# ---------- PROFILE ----------
@app.route("/profile", methods=["GET", "POST"])
def profile():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE id=?", (session["user_id"],))
        user = cur.fetchone()

        if request.method == "POST":
            form_type = request.form.get("form_type")

            if form_type == "username":
                new_username = clean_text(request.form.get("new_username"))
                if not new_username:
                    flash("New username cannot be empty.", "error")
                else:
                    try:
                        cur.execute("UPDATE users SET username=? WHERE id=?", (new_username, user["id"]))
                        conn.commit()
                        session["username"] = new_username
                        flash("Username updated successfully.", "success")
                    except sqlite3.IntegrityError:
                        conn.rollback()
                        flash("That username is already taken.", "error")

            elif form_type == "email":
                new_email = clean_text(request.form.get("new_email"))
                cur.execute("UPDATE users SET email=? WHERE id=?", (new_email, user["id"]))
                conn.commit()
                flash("Email updated successfully.", "success")

            elif form_type == "password":
                current_password = request.form.get("current_password", "")
                new_password = request.form.get("new_password", "")

                if not check_password_hash(user["password"], current_password):
                    flash("Current password is incorrect.", "error")
                else:
                    ok, message = password_strength_ok(new_password)
                    if not ok:
                        flash(message, "error")
                    else:
                        cur.execute(
                            "UPDATE users SET password=? WHERE id=?",
                            (generate_password_hash(new_password), user["id"])
                        )
                        conn.commit()
                        flash("Password updated successfully.", "success")

            cur.execute("SELECT * FROM users WHERE id=?", (session["user_id"],))
            user = cur.fetchone()

    return render_template("profile.html", user=user)


# ---------- TRANSACTIONS (with search/filter) ----------
def build_transaction_query(user_id, args):
    query = """
        SELECT * FROM transactions
        WHERE (sender_account IN (SELECT account_number FROM accounts WHERE user_id=:uid)
            OR receiver_account IN (SELECT account_number FROM accounts WHERE user_id=:uid))
    """
    params = {"uid": user_id}

    account_number = clean_text(args.get("account_number"))
    if account_number:
        query += " AND (sender_account=:acct OR receiver_account=:acct)"
        params["acct"] = account_number

    date_from = clean_text(args.get("date_from"))
    if date_from:
        query += " AND date >= :date_from"
        params["date_from"] = date_from + " 00:00:00"

    date_to = clean_text(args.get("date_to"))
    if date_to:
        query += " AND date <= :date_to"
        params["date_to"] = date_to + " 23:59:59"

    amount_min = clean_text(args.get("amount_min"))
    if amount_min:
        try:
            query += " AND amount >= :amount_min"
            params["amount_min"] = float(amount_min)
        except ValueError:
            pass

    amount_max = clean_text(args.get("amount_max"))
    if amount_max:
        try:
            query += " AND amount <= :amount_max"
            params["amount_max"] = float(amount_max)
        except ValueError:
            pass

    query += " ORDER BY id DESC"
    return query, params


@app.route("/transactions")
def transactions():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        query, params = build_transaction_query(session["user_id"], request.args)
        cur.execute(query, params)
        rows = cur.fetchall()

    return render_template("transactions.html", transactions=rows, args=request.args)


@app.route("/transactions/export/csv")
def export_transactions_csv():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        query, params = build_transaction_query(session["user_id"], request.args)
        cur.execute(query, params)
        rows = cur.fetchall()

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["ID", "Sender Account", "Receiver Account", "Amount", "Type", "Date"])
    for t in rows:
        writer.writerow([t["id"], t["sender_account"] or "", t["receiver_account"] or "", f"{t['amount']:.2f}", t["type"], t["date"]])

    mem = io.BytesIO(buffer.getvalue().encode("utf-8"))
    return send_file(
        mem,
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"statement_{session['username']}.csv"
    )


@app.route("/transactions/export/pdf")
def export_transactions_pdf():
    if not login_required():
        return redirect("/login")

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet

    with closing(get_db()) as conn:
        cur = conn.cursor()
        query, params = build_transaction_query(session["user_id"], request.args)
        cur.execute(query, params)
        rows = cur.fetchall()

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    elements = [Paragraph(f"Account Statement - {session['username']}", styles["Title"]), Spacer(1, 16)]

    data = [["ID", "Sender", "Receiver", "Amount", "Type", "Date"]]
    for t in rows:
        data.append([t["id"], t["sender_account"] or "-", t["receiver_account"] or "-", f"Rs. {t['amount']:.2f}", t["type"], t["date"]])

    table = Table(data, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172033")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dbe4ef")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f8fb")]),
    ]))
    elements.append(table)
    doc.build(elements)
    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"statement_{session['username']}.pdf"
    )


# ---------- LOANS ----------
@app.route("/loans", methods=["GET", "POST"])
def loans():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()

        if request.method == "POST":
            try:
                amount = float(request.form.get("amount", 0))
                term_months = int(request.form.get("term_months", 0))
            except ValueError:
                flash("Please enter valid loan details.", "error")
                amount = None

            purpose = clean_text(request.form.get("purpose"))

            if amount and amount > 0 and term_months > 0:
                interest_rate = 10.5  # flat demo rate, percent per annum
                cur.execute("""
                    INSERT INTO loans(user_id, amount, purpose, term_months, interest_rate, status, applied_date)
                    VALUES(?, ?, ?, ?, ?, 'pending', ?)
                """, (session["user_id"], amount, purpose, term_months, interest_rate, now_str()))
                conn.commit()
                flash("Loan application submitted. You'll see the status update here once reviewed.", "success")
            elif amount is not None:
                flash("Loan amount and term must be greater than zero.", "error")

        cur.execute("SELECT * FROM loans WHERE user_id=? ORDER BY id DESC", (session["user_id"],))
        my_loans = cur.fetchall()

    return render_template("loans.html", loans=my_loans)


# ---------- FIXED DEPOSITS ----------
@app.route("/fixed-deposits", methods=["GET", "POST"])
def fixed_deposits():
    if not login_required():
        return redirect("/login")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM accounts WHERE user_id=?", (session["user_id"],))
        accounts = cur.fetchall()

        if request.method == "POST":
            account_number = clean_text(request.form.get("account_number"))
            try:
                amount = float(request.form.get("amount", 0))
                term_months = int(request.form.get("term_months", 0))
            except ValueError:
                flash("Please enter valid fixed deposit details.", "error")
                return render_template("fixed_deposits.html", accounts=accounts, deposits=[])

            cur.execute("SELECT * FROM accounts WHERE account_number=? AND user_id=?", (account_number, session["user_id"]))
            account = cur.fetchone()

            if not account:
                flash("Account not found.", "error")
            elif amount <= 0 or term_months <= 0:
                flash("Amount and term must be greater than zero.", "error")
            elif account["balance"] < amount:
                flash("Insufficient balance to open this fixed deposit.", "error")
            else:
                start = datetime.now()
                maturity = start + timedelta(days=30 * term_months)
                maturity_amount = round(amount * (1 + (FD_ANNUAL_INTEREST_RATE * term_months / 12)), 2)

                cur.execute("UPDATE accounts SET balance = balance - ? WHERE account_number=?", (amount, account_number))
                cur.execute("""
                    INSERT INTO fixed_deposits(user_id, account_number, amount, rate, term_months, start_date, maturity_date, maturity_amount, status)
                    VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'active')
                """, (session["user_id"], account_number, amount, FD_ANNUAL_INTEREST_RATE * 100, term_months,
                      start.strftime("%Y-%m-%d"), maturity.strftime("%Y-%m-%d"), maturity_amount))
                cur.execute("""
                    INSERT INTO transactions(sender_account, receiver_account, amount, type, date)
                    VALUES(?, NULL, ?, 'fixed_deposit', ?)
                """, (account_number, amount, now_str()))
                conn.commit()
                flash(f"Fixed deposit of Rs. {amount:.2f} opened. Matures on {maturity.strftime('%Y-%m-%d')}.", "success")

        cur.execute("SELECT * FROM fixed_deposits WHERE user_id=? ORDER BY id DESC", (session["user_id"],))
        deposits = cur.fetchall()

    return render_template("fixed_deposits.html", accounts=accounts, deposits=deposits)


# ---------- ADMIN ----------
@app.route("/admin")
def admin_dashboard():
    if not login_required() or not admin_required():
        flash("Admin access required.", "error")
        return redirect("/dashboard")

    with closing(get_db()) as conn:
        cur = conn.cursor()

        cur.execute("""
            SELECT u.id, u.username, u.email, u.is_admin,
                   COUNT(a.id) AS account_count,
                   COALESCE(SUM(a.balance), 0) AS total_balance
            FROM users u LEFT JOIN accounts a ON a.user_id = u.id
            GROUP BY u.id ORDER BY u.id
        """)
        users = cur.fetchall()

        cur.execute("SELECT a.*, u.username FROM accounts a JOIN users u ON u.id = a.user_id ORDER BY a.id")
        all_accounts = cur.fetchall()

        cur.execute("SELECT * FROM transactions ORDER BY id DESC LIMIT 50")
        all_transactions = cur.fetchall()

        cur.execute("SELECT l.*, u.username FROM loans l JOIN users u ON u.id = l.user_id ORDER BY l.id DESC")
        all_loans = cur.fetchall()

        cur.execute("SELECT COUNT(*) AS c FROM users")
        total_users = cur.fetchone()["c"]

        cur.execute("SELECT COUNT(*) AS c FROM transactions")
        total_transactions = cur.fetchone()["c"]

        cur.execute("SELECT COALESCE(SUM(amount), 0) AS s FROM transactions WHERE type='transfer'")
        total_transferred = cur.fetchone()["s"]

        cur.execute("SELECT COALESCE(SUM(balance), 0) AS s FROM accounts")
        total_deposits = cur.fetchone()["s"]

        cur.execute("""
            SELECT substr(date, 1, 10) AS day, COALESCE(SUM(amount), 0) AS total
            FROM transactions WHERE type='transfer'
            GROUP BY day ORDER BY day DESC LIMIT 14
        """)
        daily_volume = list(reversed(cur.fetchall()))

        cur.execute("SELECT type, COUNT(*) AS c FROM transactions GROUP BY type")
        type_breakdown = cur.fetchall()

    analytics = {
        "total_users": total_users,
        "total_transactions": total_transactions,
        "total_transferred": total_transferred,
        "total_deposits": total_deposits,
        "daily_labels": [d["day"] for d in daily_volume],
        "daily_values": [d["total"] for d in daily_volume],
        "type_labels": [t["type"] for t in type_breakdown],
        "type_values": [t["c"] for t in type_breakdown],
    }

    return render_template(
        "admin.html",
        users=users,
        accounts=all_accounts,
        transactions=all_transactions,
        loans=all_loans,
        analytics=analytics
    )


@app.route("/admin/accounts/<int:account_id>/toggle-freeze", methods=["POST"])
def admin_toggle_freeze(account_id):
    if not login_required() or not admin_required():
        flash("Admin access required.", "error")
        return redirect("/dashboard")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("SELECT frozen FROM accounts WHERE id=?", (account_id,))
        row = cur.fetchone()
        if row:
            cur.execute("UPDATE accounts SET frozen=? WHERE id=?", (0 if row["frozen"] else 1, account_id))
            conn.commit()
            flash("Account status updated.", "success")

    return redirect("/admin")


@app.route("/admin/loans/<int:loan_id>/<action>", methods=["POST"])
def admin_decide_loan(loan_id, action):
    if not login_required() or not admin_required():
        flash("Admin access required.", "error")
        return redirect("/dashboard")

    if action not in ("approve", "reject"):
        flash("Unknown action.", "error")
        return redirect("/admin")

    status = "approved" if action == "approve" else "rejected"

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM loans WHERE id=?", (loan_id,))
        loan = cur.fetchone()

        if not loan:
            flash("Loan not found.", "error")
            return redirect("/admin")

        cur.execute("UPDATE loans SET status=?, decided_date=? WHERE id=?", (status, now_str(), loan_id))

        if status == "approved":
            cur.execute("SELECT account_number FROM accounts WHERE user_id=? ORDER BY id LIMIT 1", (loan["user_id"],))
            target = cur.fetchone()
            if target:
                cur.execute("UPDATE accounts SET balance = balance + ? WHERE account_number=?",
                            (loan["amount"], target["account_number"]))
                cur.execute("""
                    INSERT INTO transactions(sender_account, receiver_account, amount, type, date)
                    VALUES(NULL, ?, ?, 'loan_disbursement', ?)
                """, (target["account_number"], loan["amount"], now_str()))

        conn.commit()

    flash(f"Loan #{loan_id} {status}.", "success")
    return redirect("/admin")


@app.route("/admin/run-interest", methods=["POST"])
def admin_run_interest():
    if not login_required() or not admin_required():
        flash("Admin access required.", "error")
        return redirect("/dashboard")

    with closing(get_db()) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM accounts WHERE account_type='Savings'")
        savings_accounts = cur.fetchall()
        for acc in savings_accounts:
            apply_savings_interest(cur, acc)
        conn.commit()

    flash("Interest run completed for all savings accounts.", "success")
    return redirect("/admin")


# ---------- RUN APP ----------
if __name__ == "__main__":
    app.run(debug=True)
