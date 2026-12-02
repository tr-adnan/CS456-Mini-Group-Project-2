"""Authentication and server-side session management.

This module is the bridge between authentication (who are you?) and authorization
(what may you do?). Every request is tied to a server-side session row; the browser
only ever holds an opaque, random session ID in an HttpOnly cookie.
"""

import hashlib
import hmac
import secrets
import time
from functools import wraps

from flask import abort, current_app, g, redirect, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import PASSWORD_HASH_METHOD, get_db

SESSION_COOKIE_NAME = "sid"
SESSION_ID_BYTES = 32                 # SR-03: 32 bytes = 256 bits from the OS CSPRNG
SESSION_LIFETIME_SECONDS = 30 * 60    # SR-04: sessions are valid for less than 30 minutes

# Used so that a login attempt for a username that does not exist takes as long as one
# for a real username (avoids revealing which usernames exist through timing).
_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(16), method=PASSWORD_HASH_METHOD)


# --------------------------------------------------------------------------- session store

def _digest(session_id):
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


def create_session(user_id=None):
    """Issue a brand-new session ID and store its server-side state.

    The ID is always generated here by the server; a session ID supplied by a client
    is never adopted (this is what defeats session fixation).
    """
    session_id = secrets.token_urlsafe(SESSION_ID_BYTES)
    csrf_token = secrets.token_urlsafe(32)
    db = get_db()
    db.execute(
        "INSERT INTO sessions (id_hash, user_id, csrf_token, created_at) VALUES (?, ?, ?, ?)",
        (_digest(session_id), user_id, csrf_token, time.time()),
    )
    db.commit()
    return session_id, {"user_id": user_id, "csrf_token": csrf_token}


def destroy_session(session_id):
    if not session_id:
        return
    db = get_db()
    db.execute("DELETE FROM sessions WHERE id_hash = ?", (_digest(session_id),))
    db.commit()


def purge_expired_sessions():
    db = get_db()
    db.execute("DELETE FROM sessions WHERE created_at <= ?", (time.time() - SESSION_LIFETIME_SECONDS,))
    db.commit()


def load_session(session_id):
    """SR-04: return the session only if the ID matches an existing server-side session
    that is less than 30 minutes old. Anything else (missing, unknown, expired) is None."""
    if not session_id or len(session_id) > 128:
        return None
    row = get_db().execute(
        "SELECT user_id, csrf_token, created_at FROM sessions WHERE id_hash = ?",
        (_digest(session_id),),
    ).fetchone()
    if row is None:
        return None
    if time.time() - row["created_at"] >= SESSION_LIFETIME_SECONDS:
        destroy_session(session_id)
        return None
    return {"user_id": row["user_id"], "csrf_token": row["csrf_token"]}


# --------------------------------------------------------------------------- request hooks

def load_request_session():
    """Runs before every request: validate the session cookie and load the user."""
    g.user = None
    g.session = None
    if request.endpoint == "static":
        return

    purge_expired_sessions()
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    sess = load_session(session_id)
    if sess is None:
        # No valid session: start a fresh anonymous (pre-login) session.
        session_id, sess = create_session(user_id=None)
        g.new_session_id = session_id

    g.session_id = session_id
    g.session = sess
    if sess["user_id"] is not None:
        g.user = get_db().execute(
            "SELECT id, username, role, name, email FROM users WHERE id = ?", (sess["user_id"],)
        ).fetchone()

    # CSRF protection for every state-changing request: the form must echo the token
    # stored in this browser's server-side session.
    if request.method == "POST":
        submitted = request.form.get("csrf_token", "")
        if not hmac.compare_digest(submitted, sess["csrf_token"]):
            if g.get("new_session_id"):
                # The browser's session was missing, invalid or expired (SR-04):
                # send it back to the login page instead of performing the action.
                return redirect(url_for("main.login"))
            abort(400, description="Your form expired or was not sent from this site. Please reload the page and try again.")


def write_session_cookie(response):
    """Runs after every request: send the session cookie when a new session was issued."""
    if g.get("clear_session_cookie"):
        response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    new_id = g.get("new_session_id")
    if new_id:
        response.set_cookie(
            SESSION_COOKIE_NAME,
            new_id,
            httponly=True,                                     # not readable by JavaScript
            samesite="Lax",                                    # not sent on cross-site POSTs
            secure=current_app.config.get("SECURE_COOKIES", False),  # set SECURE_COOKIES=1 behind HTTPS
            path="/",
        )
    return response


# --------------------------------------------------------------------------- login / logout

def authenticate(username, password):
    """SR-01: verify the submitted username and password against the stored salted hash.
    Returns the user row on success, otherwise None."""
    user = get_db().execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?", (username,)
    ).fetchone()
    if user is None:
        check_password_hash(_DUMMY_HASH, password)  # equalize timing
        return None
    if not check_password_hash(user["password_hash"], password):
        return None
    return user


def start_authenticated_session(user_id):
    """SR-03: on successful login, discard the pre-login session and issue a new
    256-bit session ID bound to the user."""
    destroy_session(g.get("session_id"))
    session_id, sess = create_session(user_id=user_id)
    g.session_id = session_id
    g.session = sess
    g.new_session_id = session_id


def end_session():
    """SR-05: delete the server-side session immediately on logout."""
    destroy_session(g.get("session_id"))
    g.session_id = None
    g.session = None
    g.user = None
    g.new_session_id = None
    g.clear_session_cookie = True


# --------------------------------------------------------------------------- authorization

def login_required(view):
    """Only authenticated users; anyone else is sent to the login page."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    """SR-08: only authenticated administrators; authenticated non-admins get 403."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("main.login"))
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def init_app(app):
    app.before_request(load_request_session)
    app.after_request(write_session_cookie)
