import math
import os
import re
import secrets
import sqlite3
import string
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "passguard.db")

COMMON_PASSWORDS = {
    "password",
    "123456",
    "123456789",
    "qwerty",
    "admin",
    "letmein",
    "welcome",
    "iloveyou",
}

GUESSES_PER_SECOND = 10_000_000_000  # 10 billion guesses/sec
SECONDS_PER_MINUTE = 60
SECONDS_PER_HOUR = 3600
SECONDS_PER_DAY = 86400
SECONDS_PER_YEAR = 365.25 * SECONDS_PER_DAY


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                score INTEGER NOT NULL,
                strength TEXT NOT NULL,
                entropy REAL NOT NULL,
                crack_time TEXT NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def format_crack_time(entropy_bits):
    if entropy_bits <= 0:
        return "Instant"

    # Guard against float overflow for extremely long passwords
    if entropy_bits >= 1000:
        years_log10 = (entropy_bits * math.log10(2)) - math.log10(
            GUESSES_PER_SECOND * SECONDS_PER_YEAR
        )
        return f"~10^{int(years_log10)} years"

    combinations = 2 ** entropy_bits
    seconds = combinations / GUESSES_PER_SECOND

    if seconds < 1:
        return "Instant"
    if seconds < SECONDS_PER_MINUTE:
        return f"{seconds:.2f} seconds"
    if seconds < SECONDS_PER_HOUR:
        return f"{seconds / SECONDS_PER_MINUTE:.2f} minutes"
    if seconds < SECONDS_PER_DAY:
        return f"{seconds / SECONDS_PER_HOUR:.2f} hours"
    if seconds < SECONDS_PER_YEAR:
        return f"{seconds / SECONDS_PER_DAY:.2f} days"

    years = seconds / SECONDS_PER_YEAR
    if years >= 1e12:
        return f"{years:.2e} years"
    if years >= 1e9:
        return f"{years / 1e9:.2f} billion years"
    if years >= 1e6:
        return f"{years / 1e6:.2f} million years"
    if years >= 1e3:
        return f"{years:,.0f} years"
    return f"{years:.2f} years"


def analyze_password(password):
    if not isinstance(password, str):
        password = ""

    length = len(password)
    feedback = []

    if length == 0:
        return {
            "score": 0,
            "strength": "Weak",
            "entropy": 0.0,
            "crack_time": "Instant",
            "feedback": ["Enter a password to evaluate its strength."],
        }

    score = 0

    # Length scoring
    if length >= 12:
        score += 30
    elif length >= 8:
        score += 20
        feedback.append("Use at least 12 characters for stronger protection.")
    else:
        score += 5
        feedback.append("Password is too short. Use at least 8–12 characters.")

    # Character class checks
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_special = bool(re.search(r"[^a-zA-Z0-9]", password))

    pool = 0
    if has_lower:
        score += 15
        pool += 26
    else:
        feedback.append("Add lowercase letters (a-z).")

    if has_upper:
        score += 15
        pool += 26
    else:
        feedback.append("Add uppercase letters (A-Z).")

    if has_digit:
        score += 15
        pool += 10
    else:
        feedback.append("Add numbers (0-9).")

    if has_special:
        score += 20
        pool += 32
    else:
        feedback.append("Add special symbols (e.g., !@#$%^&*).")

    # Common password penalty
    if password.lower() in COMMON_PASSWORDS:
        score -= 50
        feedback.append(
            "Warning: This is a very common password and is easily cracked."
        )

    # Repeated character sequence penalty
    if re.search(r"(.)\1{2,}", password):
        score -= 10
        feedback.append(
            "Avoid repeating the same character 3 or more times in a row."
        )

    # Clamp score between 0 and 100
    score = max(0, min(100, score))

    # Entropy calculation
    entropy = round(length * math.log2(pool), 2) if pool > 0 else 0.0

    # Crack time estimate assuming 10 billion guesses/sec
    crack_time = format_crack_time(entropy)

    # Strength label
    if score >= 80:
        strength = "Strong"
    elif score >= 50:
        strength = "Moderate"
    else:
        strength = "Weak"

    if strength == "Strong" and not feedback:
        feedback.append(
            "Excellent! Your password is strong and resistant to brute-force attacks."
        )
    elif strength == "Strong":
        feedback.insert(
            0, "Strong password! Address the minor tip below to make it even better."
        )

    # Store anonymized analysis metadata only — NEVER store raw password
    conn = get_db_connection()
    try:
        conn.execute(
            """
            INSERT INTO audit_logs (score, strength, entropy, crack_time)
            VALUES (?, ?, ?, ?)
            """,
            (score, strength, entropy, crack_time),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "score": score,
        "strength": strength,
        "entropy": entropy,
        "crack_time": crack_time,
        "feedback": feedback,
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/check", methods=["POST"])
def check():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    result = analyze_password(password)
    return jsonify(result)


@app.route("/generate", methods=["GET"])
def generate():
    specials = "!@#$%^&*"
    alphabet = string.ascii_letters + string.digits + specials

    # Guarantee at least one character from each category, then fill to 16 chars
    password_chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(specials),
    ]
    password_chars += [secrets.choice(alphabet) for _ in range(12)]
    secrets.SystemRandom().shuffle(password_chars)

    return jsonify({"password": "".join(password_chars)})


@app.route("/logs")
def logs():
    conn = get_db_connection()
    try:
        rows = conn.execute(
            """
            SELECT id, score, strength, entropy, crack_time, timestamp
            FROM audit_logs
            ORDER BY id DESC
            LIMIT 15
            """
        ).fetchall()
    finally:
        conn.close()
    return render_template("logs.html", logs=rows)


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
