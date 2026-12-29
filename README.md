# PassGuard — Password Strength Analyzer & Secure Generator

A Cyber Security Capstone Project web application built with **Python 3**, **Flask**, **SQLite**, and **HTML5/CSS3/JavaScript** featuring a dark cybersecurity-themed interface.

## Problem Statement

> *"Many users are unaware of how to create strong passwords, making their accounts vulnerable to hacking."*

PassGuard helps users evaluate password resilience in real time, understand *why* a password is weak or strong, estimate brute-force crack times, and generate cryptographically secure passwords—without ever storing raw passwords.

## Features

- **Real-Time Password Strength Analysis** (`POST /check`)
  - Scores passwords from **0 to 100** based on length, lowercase, uppercase, digits, and special symbols.
  - Penalizes commonly leaked/weak passwords (`-50`) and repeated character runs (`-10`).
  - Calculates **Shannon-style pool entropy** in bits (`length × log₂(pool)`).
  - Estimates brute-force **crack time** assuming **10 billion guesses/second**.
  - Provides **actionable security feedback** tailored to the entered password.
- **Visual Strength Meter**
  - Dynamic color-coded progress bar (**Red** = Weak, **Orange** = Moderate, **Green** = Strong).
- **Cryptographically Secure Password Generator** (`GET /generate`)
  - Uses Python's `secrets` module to generate a 16-character password mixing uppercase letters, lowercase letters, digits, and special symbols (`!@#$%^&*`).
  - Automatically populates and analyzes the generated password.
- **Privacy-First Audit Logging** (`GET /logs`)
  - Records the last 15 anonymized analysis entries (`id`, `score`, `strength`, `entropy`, `crack_time`, `timestamp`) in SQLite (`passguard.db`).
  - **Raw passwords are never stored.**

## Tech Stack

- **Backend:** Python 3, Flask 3.0.0
- **Database:** SQLite (`passguard.db`)
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (Fetch API)
- **Security:** Python `secrets` module for CSPRNG password generation

## Project Structure

```text
passguard-project/
├── app.py                  # Flask backend, scoring logic, SQLite audit logging
├── requirements.txt        # Python dependencies
├── passguard.db            # SQLite database (auto-created on startup)
├── templates/
│   ├── index.html          # Main PassGuard analyzer & generator UI
│   └── logs.html           # Anonymized audit logs dashboard
└── README.md               # Project documentation
```

## How to Run

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Start the Flask server:**
   ```bash
   python app.py
   ```

3. **Open in your browser:**
   ```text
   http://127.0.0.1:5000
   ```

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Renders the main PassGuard web interface |
| `POST` | `/check` | Accepts `{"password": "..."}` and returns strength score, label, entropy, crack time, and feedback JSON |
| `GET` | `/generate` | Returns `{"password": "..."}` containing a 16-character cryptographically secure password |
| `GET` | `/logs` | Displays the last 15 anonymized audit logs from SQLite |
