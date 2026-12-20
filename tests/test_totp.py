from typing import TYPE_CHECKING

from rtty_soda.totp import GoogleAuthenticator

if TYPE_CHECKING:
    import pytest

SECRET = "AZXEK5Z2DTN6N2UDKSGME7RG5OMBP6LUZ3XFPWR5ZJIAXLNFDO2Q===="


def test_totp(monkeypatch: pytest.MonkeyPatch) -> None:
    auth = GoogleAuthenticator(SECRET)

    assert auth.totp.digits == 6
    assert auth.totp.interval == 30
    assert auth.totp.generate_otp(1) == "022579"

    monkeypatch.setattr(auth.totp, "now", lambda: "012345")
    assert auth.get_code() == "012 345"

    monkeypatch.setattr("rtty_soda.totp.time.time", lambda: 0)
    assert auth.get_remaining_seconds() == 30
