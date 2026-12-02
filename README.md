# CS456 Mini Group Project 2: Secure Student Grade Portal

CS456 Mini Group Project 2: Secure-by-Design & Adversarial Session Analysis (Part 1, blue team).

**Team:** Adnan Alturkestani, Bode Kaanta, Crawford Rash, Logan Uyetake

The Secure Student Grade Portal lets students view their grades and edit their own profile, and lets administrators view all students and change grades. It uses hand-written **server-side session management** (SQLite) to link authentication to authorization.

Built with Python, Flask and SQLite. No database server, Docker or OS-specific tools are needed.

## Quick start

**Requirement:** Python 3.9 or newer (`python3 --version` on macOS/Linux, `py --version` or `python --version` on Windows).

Clone the repo, open a terminal in the project folder, and run **one** command:

| OS | Command |
| --- | --- |
| macOS / Linux | `./run.sh` |
| Windows (Command Prompt or PowerShell) | `.\run.bat` |

The first run creates a virtual environment in `venv/`, installs the dependencies from `requirements.txt`, creates and seeds the SQLite database at `instance/portal.db`, and starts the server.

Then open **http://localhost:8000** in your browser. Press `Ctrl+C` in the terminal to stop the server.

### Manual setup (same result, if you prefer)

macOS / Linux:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Windows (PowerShell):

```powershell
py -3 -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

(If PowerShell blocks `Activate.ps1`, skip activation and run `venv\Scripts\python.exe -m pip install -r requirements.txt` and then `venv\Scripts\python.exe app.py`.)

## URL and test accounts

**URL:** http://localhost:8000 (the server listens on 127.0.0.1, port 8000)

| Username | Password | Role | What it can do |
| --- | --- | --- | --- |
| `user1` | `User1Pass!` | Standard user (student "Alex Rivera") | View own grades, edit own name and email |
| `user2` | `User2Pass!` | Standard user (student "Jordan Lee") | View own grades, edit own name and email |
| `admin` | `AdminPass!` | Administrator | View every student's record, change any grade |

Not logged in = the **unauthenticated visitor** role: it can see only the home page and the login page.

## Options

| Command | What it does |
| --- | --- |
| `python app.py --reset` (or `./run.sh --reset`, `.\run.bat --reset`) | Delete the database and re-seed the three test accounts |
| `python app.py --port 8080` | Use a different port if 8000 is taken |
| `SECURE_COOKIES=1 python app.py` | Add the `Secure` flag to the session cookie (only when serving over HTTPS) |

## Routes

| Method and path | Who may use it | Notes |
| --- | --- | --- |
| `GET /` | Everyone | Home page |
| `GET /login`, `POST /login` | Everyone | Log in |
| `POST /logout` | Any session | Log out (deletes the server-side session) |
| `GET /dashboard` | Logged in | Students are redirected to their own record; admins see all students |
| `GET /students/<id>` | Owner or admin | **Protected operation 1:** view a student's profile and grades |
| `POST /students/<id>/profile` | Owner only | **Protected operation 2:** update own name and email |
| `POST /grades/<grade_id>` | Admin only | **Protected operation 3:** change a grade |

Requests with no valid session are redirected to `/login`. Logged-in users who try something they are not allowed to do get **HTTP 403 Forbidden**.

## How sessions work

* The browser only holds an opaque session ID in a cookie named `sid` (`HttpOnly`, `SameSite=Lax`).
* Session IDs come from `secrets.token_urlsafe(32)`: 256 bits from the operating system's secure random generator.
* Session state lives server-side in the `sessions` table. Only a SHA-256 digest of each ID is stored.
* Every request looks up the session. Unknown, missing or expired IDs (30 minutes or older) are rejected, and the browser gets a fresh anonymous session.
* On successful login, the pre-login session is deleted and a brand-new ID is issued (prevents session fixation).
* On logout, the session row is deleted immediately, so replaying the old cookie does not work.
* Every POST form carries a per-session CSRF token.
* Flask's built-in cookie-based `session` is not used.

## Security requirements and where they are enforced

| ID | Requirement (short) | Where it is enforced |
| --- | --- | --- |
| SR-01 | Authenticated session only after successful username/password check | `auth.authenticate()`; `login()` in `app.py` calls `start_authenticated_session()` only on success |
| SR-02 | Passwords stored as salted hashes | `db.py`: `generate_password_hash(..., method="pbkdf2:sha256:600000")` with a random salt per user |
| SR-03 | New 256-bit session ID on every login | `auth.start_authenticated_session()` deletes the old session; `auth.create_session()` uses `secrets.token_urlsafe(32)` |
| SR-04 | Access only with an existing server-side session less than 30 minutes old | `auth.load_session()` and `auth.load_request_session()` (runs before every request); `login_required` / `admin_required` |
| SR-05 | Session invalidated immediately on logout | `auth.end_session()` deletes the row from `sessions` |
| SR-06 | Standard users view only their own records | `_require_owner_or_admin()` in `app.py`, used by `student_record()` |
| SR-07 | Standard users modify only name and email of their own profile | `update_profile()` in `app.py`: owner check, and only `name` and `email` are read from the form |
| SR-08 | Only administrators modify grades | `@admin_required` on `update_grade()` in `app.py` |

## Project structure

```
app.py               Flask app factory, routes, authorization checks, security headers
auth.py              Login, server-side session store, session validation, CSRF, role decorators
db.py                SQLite schema and pre-seeded test data
templates/           HTML pages (Jinja2, auto-escaped)
static/style.css     Styling
run.sh / run.bat     One-command setup and run
requirements.txt     Runtime dependencies
```
