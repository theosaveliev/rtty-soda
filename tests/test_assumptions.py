from nacl import public
from nacl import secret


def test_assumptions() -> None:
    # I'd like to use the PrivateKey.__bytes__() as the Secret Key.
    # That's Ok as long as the lengths match:
    assert public.PrivateKey.SIZE == secret.SecretBox.KEY_SIZE
