# SessionGuard Demo

## Files
- `app.py` - Flask app: login + TOTP 2FA, an unprotected route, a SessionGuard-protected route, risk scoring, admin log
- `gui.html` - browser GUI (served by app.py at http://127.0.0.1:5050/)
- `run_demo.py` - one-command attack story + evaluation table (no server needed)
- `totp_gen.py` - generates a TOTP code from a secret (stand-in for an authenticator app)

## Setup (VS Code)
1. Install Python 3.10+ and the VS Code "Python" extension.
2. File -> Open Folder -> this folder.
3. Terminal -> New Terminal, then:
```
pip install flask pyotp
```

## Option A: the GUI (best for the live demo)
```
python app.py
```
Open http://127.0.0.1:5050/ in your browser and click through steps 1, 2, 3a, 3b.
Use "Switch wifi to mobile data" to show a legitimate network change is not blocked.
Use "Reset demo" to start over.

## Option B: one command, no server
```
python run_demo.py
```
Prints the attack story and an evaluation table (detection rate / false positives).

## Option C: manual curl walkthrough
Run `python app.py`, then follow the curl steps below.

---

## Demo flow (curl)

1. Register:
```
curl -X POST http://127.0.0.1:5050/register -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"hunter2"}'
```
Save the `totp_secret` from the response.

2. Login (password):
```
curl -X POST http://127.0.0.1:5050/login -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"hunter2"}'
```
Save the `challenge_id`.

3. Get a TOTP code and complete 2FA (this sets the real session cookie, bound to IP+UA):
```
python3 totp_gen.py <secret>

curl -c victim_cookies.txt -X POST http://127.0.0.1:5050/verify-2fa \
  -H "Content-Type: application/json" \
  -H "X-Forwarded-For: 10.0.0.5" -H "User-Agent: VictimBrowser/1.0" \
  -d '{"challenge_id":"<challenge_id>","code":"<totp_code>"}'
```
Save the `session_id` from the response — that's the "stolen" cookie for the next step.

4. Replay the stolen session from a different IP/device against the vulnerable route (succeeds — this is the bypass):
```
curl http://127.0.0.1:5050/dashboard/unsafe \
  -H "X-Session-Id: <session_id>" \
  -H "X-Forwarded-For: 203.0.113.9" -H "User-Agent: AttackerScript/1.0"
```

5. Replay it against the SessionGuard-protected route (gets blocked, 403, session revoked):
```
curl http://127.0.0.1:5050/dashboard/protected \
  -H "X-Session-Id: <session_id>" \
  -H "X-Forwarded-For: 203.0.113.9" -H "User-Agent: AttackerScript/1.0"
```

6. See the detection log:
```
curl http://127.0.0.1:5050/admin/sessions
```
