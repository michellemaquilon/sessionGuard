"""
One-command SessionGuard demo + evaluation.

    python run_demo.py

No server needs to be running: this imports app.py and drives it in-process.
Part 1 walks the story (login + 2FA, cookie theft, replay vs. unprotected and
protected routes). Part 2 runs a table of scenarios and reports detection
rate / false-positive rate, including cases the current rules MISS, so the
numbers in your report are honest.

All "attacks" target this local demo app only; the attacker is simulated by
replaying a token with different IP / User-Agent headers.
"""

import pyotp
import app as sg

VICTIM   = {"X-Forwarded-For": "10.0.0.5",    "X-Demo-UA": "VictimBrowser/1.0"}
ATTACKER = {"X-Forwarded-For": "203.0.113.9", "X-Demo-UA": "AttackerScript/1.0"}

client = sg.app.test_client(use_cookies=False)


def fresh_session(username="alice"):
    """Log in with password + TOTP as the victim and return the session token."""
    if username not in sg.users:
        client.post("/register", json={"username": username, "password": "hunter2"})
    ch = client.post("/login", json={"username": username, "password": "hunter2"}).get_json()
    code = pyotp.TOTP(sg.users[username]["totp_secret"]).now()
    r = client.post("/verify-2fa", headers=VICTIM,
                    json={"challenge_id": ch["challenge_id"], "code": code})
    return r.get_json()["session_id"]


def hit(route, token, headers):
    h = dict(headers)
    h["X-Session-Id"] = token
    r = client.get("/dashboard/" + route, headers=h)
    return r.status_code, r.get_json()


def banner(text):
    print("\n" + "=" * 70 + "\n" + text + "\n" + "=" * 70)


# ---------------------------------------------------------------- Part 1 ---
banner("PART 1: THE ATTACK STORY")

token = fresh_session()
print("1. alice logs in with password + TOTP code. Session issued, bound to")
print("   IP 10.0.0.5 and VictimBrowser/1.0.")
print("   token:", token[:16] + "...")

print("\n2. Attacker obtains the token (simulated AiTM theft). They never saw")
print("   alice's password or 2FA code.")

status, body = hit("unsafe", token, ATTACKER)
print("\n3. Replay against the UNPROTECTED route from 203.0.113.9:")
print("   HTTP", status, "->", body.get("message"))
print("   2FA bypassed." if status == 200 else "   (unexpected)")

status, body = hit("protected", token, ATTACKER)
print("\n4. Replay the same token against the SESSIONGUARD route:")
print("   HTTP", status, "-> risk score", body.get("risk_score"))
for reason in body.get("reasons", []):
    print("    -", reason)
print("   ", body.get("action"))

# ---------------------------------------------------------------- Part 2 ---
banner("PART 2: EVALUATION")

# (name, is_hijack, headers used for the request)
scenarios = [
    ("Legit: same device, same network",                False, VICTIM),
    ("Legit: wifi -> mobile data (IP only)",            False, {"X-Forwarded-For": "172.56.4.20", "X-Demo-UA": "VictimBrowser/1.0"}),
    ("Legit: browser auto-update (UA only)",            False, {"X-Forwarded-For": "10.0.0.5",    "X-Demo-UA": "VictimBrowser/1.1"}),
    ("Hijack: new IP + new device",                     True,  ATTACKER),
    ("Hijack: new IP, attacker copies victim's UA",     True,  {"X-Forwarded-For": "203.0.113.9", "X-Demo-UA": "VictimBrowser/1.0"}),
    ("Hijack: same IP (shared NAT), different device",  True,  {"X-Forwarded-For": "10.0.0.5",    "X-Demo-UA": "AttackerScript/1.0"}),
]

rows = []
for name, is_hijack, hdrs in scenarios:
    t = fresh_session()
    status, body = hit("protected", t, hdrs)
    blocked = status == 403
    score = body.get("risk_score")
    correct = blocked == is_hijack
    rows.append((name, is_hijack, blocked, score, correct))

print("{:<50} {:<8} {:<8} {:<6} {}".format("Scenario", "Hijack?", "Blocked", "Score", "Result"))
print("-" * 86)
for name, is_hijack, blocked, score, correct in rows:
    print("{:<50} {:<8} {:<8} {:<6} {}".format(
        name, "yes" if is_hijack else "no", "yes" if blocked else "no",
        score, "correct" if correct else "WRONG"))

hij = [r for r in rows if r[1]]
leg = [r for r in rows if not r[1]]
det = sum(1 for r in hij if r[2])
fp = sum(1 for r in leg if r[2])
print("\nDetection rate : {}/{} hijack scenarios blocked".format(det, len(hij)))
print("False positives: {}/{} legitimate scenarios blocked".format(fp, len(leg)))
if det < len(hij):
    print("\nMissed hijacks show the limit of IP + User-Agent matching: an attacker")
    print("who copies the victim's User-Agent, or shares their IP, scores below the")
    print("threshold. This is the motivation for stronger signals (TLS fingerprint,")
    print("device-bound tokens) listed as future work.")
