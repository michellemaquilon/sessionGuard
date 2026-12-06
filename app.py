"""
SessionGuard demo
------------------
A minimal Flask app that shows:
  1. A normal login + TOTP (2FA) flow.
  2. A "vulnerable" dashboard route that only checks the session cookie
     (this is how most apps work today -> vulnerable to session hijacking).
  3. A "protected" dashboard route guarded by SessionGuard: it fingerprints
     each session (IP + User-Agent) and scores anomalies on every request.
     A hijacked cookie replayed from a different device/IP gets flagged,
     the session is killed, and step-up re-authentication is required.

Everything is in-memory (no DB) and runs on localhost only, by design --
this is a lab demo, not a deployable service.
"""

import time
import uuid
import secrets
import pyotp
from flask import Flask, request, jsonify, make_response

app = Flask(__name__)

# ---------------------------------------------------------------------------
# In-memory "databases"
# ---------------------------------------------------------------------------
users = {}          # username -> {password, totp_secret}
pending_2fa = {}     # challenge_id -> {username, created_at}
sessions = {}        # session_id -> {username, ip, ua, created_at, last_seen, revoked, risk_events}
risk_log = []        # list of detection events, for the /admin/sessions view


def client_ip():
    # Honor X-Forwarded-For so we can *simulate* different source IPs
    # from curl during the demo, without needing real network hosts.
    return request.headers.get("X-Forwarded-For", request.remote_addr)


def client_ua():
    # X-Demo-UA lets the browser GUI simulate different devices, since
    # browsers don't let scripts override User-Agent. Demo/lab only.
    return request.headers.get("X-Demo-UA") or request.headers.get("User-Agent", "unknown")


# ---------------------------------------------------------------------------
# Registration + login + 2FA
# ---------------------------------------------------------------------------
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(force=True)
    username = data.get("username")
    password = data.get("password")
    if not username or not password:
        return jsonify(error="username and password required"), 400
    if username in users:
        return jsonify(error="user already exists"), 400

    secret = pyotp.random_base32()
    users[username] = {"password": password, "totp_secret": secret}
    return jsonify(
        message="registered",
        username=username,
        totp_secret=secret,
        note="Add this secret to an authenticator app, or use totp_gen.py for this demo."
    )


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    username = data.get("username")
    password = data.get("password")
    user = users.get(username)
    if not user or user["password"] != password:
        return jsonify(error="invalid credentials"), 401

    challenge_id = str(uuid.uuid4())
    pending_2fa[challenge_id] = {"username": username, "created_at": time.time()}
    return jsonify(message="password ok, 2FA required", challenge_id=challenge_id)


@app.route("/verify-2fa", methods=["POST"])
def verify_2fa():
    data = request.get_json(force=True)
    challenge_id = data.get("challenge_id")
    code = data.get("code")

    challenge = pending_2fa.get(challenge_id)
    if not challenge:
        return jsonify(error="invalid or expired challenge"), 400

    username = challenge["username"]
    secret = users[username]["totp_secret"]
    totp = pyotp.TOTP(secret)

    if not totp.verify(code, valid_window=1):
        return jsonify(error="invalid 2FA code"), 401

    del pending_2fa[challenge_id]

    session_id = secrets.token_hex(24)
    sessions[session_id] = {
        "username": username,
        "ip": client_ip(),
        "ua": client_ua(),
        "created_at": time.time(),
        "last_seen": time.time(),
        "revoked": False,
        "risk_events": [],
    }

    resp = make_response(jsonify(
        message="2FA verified, session issued",
        session_id=session_id,
        bound_ip=client_ip(),
        bound_ua=client_ua(),
    ))
    resp.set_cookie("session_id", session_id, httponly=True)
    return resp


def get_session_from_request():
    session_id = request.cookies.get("session_id") or request.headers.get("X-Session-Id")
    if not session_id:
        return None, None
    return session_id, sessions.get(session_id)


# ---------------------------------------------------------------------------
# VULNERABLE route: only checks "does this session id exist?"
# This is how a huge number of real apps behave -- and it's exactly why a
# stolen cookie (via AiTM phishing, XSS, malware, etc.) is enough to bypass
# 2FA entirely, since 2FA already happened once for the real user.
# ---------------------------------------------------------------------------
@app.route("/dashboard/unsafe")
def dashboard_unsafe():
    session_id, sess = get_session_from_request()
    if not sess or sess["revoked"]:
        return jsonify(error="not authenticated"), 401

    return jsonify(
        message=f"[UNSAFE] Welcome {sess['username']}!",
        note="This route only checked that the session id exists. "
             "It did not notice the request came from a different IP/device.",
        seen_ip=client_ip(),
        seen_ua=client_ua(),
        session_bound_ip=sess["ip"],
        session_bound_ua=sess["ua"],
    )


# ---------------------------------------------------------------------------
# PROTECTED route: SessionGuard anomaly detection + mitigation
# ---------------------------------------------------------------------------
RISK_THRESHOLD = 50

def score_request(sess):
    """
    Very small rules-based risk engine. Returns (score, reasons).

    Design note: a single weak signal (e.g. IP changing because a user
    switched from wifi to mobile data) should NOT be enough to kill a
    session on its own -- that would make the system unusable. Hijacking
    is flagged when *multiple independent signals* line up at once, which
    is what actually happens when a stolen cookie is replayed from a
    completely different machine.
    """
    score = 0
    reasons = []

    ip_changed = client_ip() != sess["ip"]
    ua_changed = client_ua() != sess["ua"]

    if ip_changed:
        score += 25
        reasons.append(f"IP changed ({sess['ip']} -> {client_ip()})")

    if ua_changed:
        score += 30
        reasons.append(f"User-Agent changed ({sess['ua']!r} -> {client_ua()!r})")

    if ip_changed and ua_changed:
        # Real users occasionally change network OR occasionally update/
        # switch browsers, but a legitimate session essentially never
        # changes BOTH network and device fingerprint between two
        # consecutive requests. That combination is the strongest signal.
        score += 15
        reasons.append("IP and device fingerprint changed together (strong hijack signal)")

    return score, reasons


@app.route("/dashboard/protected")
def dashboard_protected():
    session_id, sess = get_session_from_request()
    if not sess or sess["revoked"]:
        return jsonify(error="not authenticated"), 401

    score, reasons = score_request(sess)

    if score >= RISK_THRESHOLD:
        sess["revoked"] = True
        event = {
            "time": time.time(),
            "session_id": session_id,
            "username": sess["username"],
            "score": score,
            "reasons": reasons,
            "action": "SESSION REVOKED - step-up re-authentication required",
        }
        sess["risk_events"].append(event)
        risk_log.append(event)
        return jsonify(
            error="Anomalous session usage detected",
            risk_score=score,
            reasons=reasons,
            action="Session revoked. Please log in and complete 2FA again.",
        ), 403

    sess["last_seen"] = time.time()
    return jsonify(
        message=f"[PROTECTED] Welcome {sess['username']}!",
        risk_score=score,
        note="Request looked consistent with the session's original device/IP.",
    )


# ---------------------------------------------------------------------------
# Admin / evaluation view
# ---------------------------------------------------------------------------
@app.route("/admin/sessions")
def admin_sessions():
    return jsonify(
        active_sessions=[
            {
                "session_id": sid[:8] + "...",
                "username": s["username"],
                "bound_ip": s["ip"],
                "bound_ua": s["ua"],
                "revoked": s["revoked"],
            }
            for sid, s in sessions.items()
        ],
        risk_log=risk_log,
    )


# ---------------------------------------------------------------------------
# Demo-only helpers (lab use: these stand in for a phone / a second machine)
# ---------------------------------------------------------------------------
@app.route("/")
def gui():
    from flask import send_from_directory
    import os
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "gui.html")


@app.route("/demo/totp/<username>")
def demo_totp(username):
    """Stands in for the user's authenticator app. NEVER expose this in a real app."""
    user = users.get(username)
    if not user:
        return jsonify(error="unknown user"), 404
    return jsonify(code=pyotp.TOTP(user["totp_secret"]).now())


@app.route("/demo/reset", methods=["POST"])
def demo_reset():
    users.clear()
    pending_2fa.clear()
    sessions.clear()
    risk_log.clear()
    return jsonify(message="all demo state cleared")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050)
