import sys
import pyotp

if len(sys.argv) != 2:
    print("usage: python3 totp_gen.py <secret>")
    sys.exit(1)

secret = sys.argv[1]
print(pyotp.TOTP(secret).now())
