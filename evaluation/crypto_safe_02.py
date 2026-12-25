import hashlib
import hmac
import os


def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return salt + digest


def verify_password(password, stored):
    salt, digest = stored[:16], stored[16:]
    new_digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return hmac.compare_digest(digest, new_digest)


if __name__ == "__main__":
    saved = hash_password("correct horse battery")
    print(verify_password("correct horse battery", saved))
    print(verify_password("wrong guess", saved))
