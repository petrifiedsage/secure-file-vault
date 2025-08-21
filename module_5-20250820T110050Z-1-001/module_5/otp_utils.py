import pyotp

# Use the same secret every time for testing/demo
#put this key in authenticator app for getting otp
SECRET = "JBSWY3DPEHPK3PXP"

def verify_totp(otp: str) -> bool:
    totp = pyotp.TOTP(SECRET)
    return totp.verify(otp)
