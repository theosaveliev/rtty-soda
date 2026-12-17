import hashlib
import time

from pyotp.totp import TOTP

__all__ = ["GoogleAuthenticator"]


class GoogleAuthenticator:
    def __init__(self, secret: str) -> None:
        self.totp = TOTP(s=secret, digits=6, digest=hashlib.sha1, interval=30)

    def get_code(self) -> str:
        code = self.totp.now()
        return f"{code[:3]} {code[3:]}"

    def get_remaining_seconds(self) -> int:
        interval = self.totp.interval
        return interval - int(time.time()) % interval
