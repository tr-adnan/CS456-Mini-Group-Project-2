"""Secure Student Grade Portal (CS 456 Mini Group Project 2).

Run:  python app.py            (then open http://localhost:8000)
      python app.py --reset    (delete the database and re-seed the test accounts)
"""

import argparse
import os
import re
from pathlib import Path

from flask import Blueprint, Flask, abort, g, redirect, render_template, request, url_for

import auth
import db
from auth import admin_required, login_required

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "instance" / "portal.db"
DEFAULT_PORT = 8000

VALID_GRADES = ["A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D+", "D", "D-", "F"]
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_NAME_LEN = 100
MAX_EMAIL_LEN = 254

bp = Blueprint("main", __name__)


# --------------------------------------------------------------------------- public pages

@bp.get("/")
def index():
    return render_template("index.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("main.dashboard"))

    error = None
    status = 200
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = auth.authenticate(username, password)                # SR-01, SR-02
        if user is not None:
            auth.start_authenticated_session(user["id"])           # SR-03
            return redirect(url_for("main.dashboard"))
        # SR-01: invalid credentials never create an authenticated session.
        error = "Invalid username or password."
        status = 401
    return render_template("login.html", error=error), status


@bp.post("/logout")
def logout():
    auth.end_session()                                             # SR-05
    return redirect(url_for("main.login"))


# --------------------------------------------------------------------------- protected pages

@bp.get("/dashboard")
@login_required
def dashboard():
    if g.user["role"] == "admin":
        conn = db.get_db()
        students = conn.execute(
            "SELECT id, username, name, email FROM users WHERE role = 'student' ORDER BY id"
        ).fetchall()
        grades = conn.execute("SELECT id, student_id, course, grade FROM grades ORDER BY id").fetchall()
        grades_by_student = {s["id"]: [gr for gr in grades if gr["student_id"] == s["id"]] for s in students}
        return render_template(
            "admin.html", students=students, grades_by_student=grades_by_student, valid_grades=VALID_GRADES
        )
    return redirect(url_for("main.student_record", student_id=g.user["id"]))


def _require_owner_or_admin(student_id):
    """SR-06: a standard user may only reach their own record. The ownership check comes
    before any lookup, so other students' IDs all get the same 403 whether or not they exist."""
    if g.user["role"] != "admin" and g.user["id"] != student_id:
        abort(403)


@bp.get("/students/<int:student_id>")
@login_required
def student_record(student_id):
    _require_owner_or_admin(student_id)                            # SR-06
    return _render_student(student_id)


def _render_student(student_id, error=None, status=200):
    conn = db.get_db()
    student = conn.execute(
        "SELECT id, username, name, email FROM users WHERE id = ? AND role = 'student'", (student_id,)
    ).fetchone()
    if student is None:
        abort(404)
    grades = conn.execute(
        "SELECT id, course, grade FROM grades WHERE student_id = ? ORDER BY id", (student_id,)
    ).fetchall()
    return render_template(
        "student.html",
        student=student,
        grades=grades,
        can_edit=(g.user["id"] == student_id),
        updated=request.args.get("updated") == "1",
        error=error,
    ), status


@bp.post("/students/<int:student_id>/profile")
@login_required
def update_profile(student_id):
    # SR-07: users may edit only their own profile ...
    if g.user["id"] != student_id:
        abort(403)

    # ... and only the name and email fields. Any other submitted field (role, username,
    # grades, ...) is ignored because it is never read.
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip()
    if not name or len(name) > MAX_NAME_LEN:
        return _render_student(student_id, error=f"Name must be 1-{MAX_NAME_LEN} characters.", status=400)
    if len(email) > MAX_EMAIL_LEN or not EMAIL_RE.match(email):
        return _render_student(student_id, error="Please enter a valid email address.", status=400)

    conn = db.get_db()
    conn.execute("UPDATE users SET name = ?, email = ? WHERE id = ?", (name, email, g.user["id"]))
    conn.commit()
    return redirect(url_for("main.student_record", student_id=student_id, updated=1))


@bp.post("/grades/<int:grade_id>")
@admin_required                                                    # SR-08
def update_grade(grade_id):
    new_grade = request.form.get("grade", "")
    if new_grade not in VALID_GRADES:
        abort(400, description="Grade must be one of: " + ", ".join(VALID_GRADES))
    conn = db.get_db()
    cur = conn.execute("UPDATE grades SET grade = ? WHERE id = ?", (new_grade, grade_id))
    conn.commit()
    if cur.rowcount == 0:
        abort(404)
    return redirect(url_for("main.dashboard"))


# --------------------------------------------------------------------------- app factory

def _error_page(status, title):
    def handler(err):
        message = getattr(err, "description", "") if status == 400 else ""
        return render_template("error.html", status=status, title=title, message=message), status
    return handler


def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    # Keep private pages out of the browser cache so "Back" after logout shows nothing.
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["DATABASE"] = str(db_path or os.environ.get("PORTAL_DB") or DEFAULT_DB_PATH)
    app.config["SECURE_COOKIES"] = os.environ.get("SECURE_COOKIES") == "1"
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    # Flask's built-in cookie session is intentionally NOT used (no SECRET_KEY is set);
    # all session state lives server-side in the `sessions` table (see auth.py).

    db.init_app(app)
    auth.init_app(app)
    app.after_request(add_security_headers)
    app.register_blueprint(bp)

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": lambda: g.session["csrf_token"] if g.get("session") else ""}

    for status, title in [(400, "Bad request"), (403, "Forbidden"), (404, "Not found"), (413, "Request too large")]:
        app.register_error_handler(status, _error_page(status, title))
    return app


def main():
    parser = argparse.ArgumentParser(description="Secure Student Grade Portal")
    parser.add_argument("--reset", action="store_true", help="delete the database and re-seed the test accounts")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", DEFAULT_PORT)))
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()

    db_path = Path(os.environ.get("PORTAL_DB") or DEFAULT_DB_PATH)
    if args.reset and db_path.exists():
        db_path.unlink()
        print(f"Deleted {db_path}")

    app = create_app(db_path)
    print("\nSecure Student Grade Portal")
    print(f"  Open http://localhost:{args.port}  in your browser")
    print("  Test accounts: user1 / User1Pass!   user2 / User2Pass!   admin / AdminPass!")
    print("  Press Ctrl+C to stop.\n")
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
