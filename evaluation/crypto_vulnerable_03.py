import hashlib
import time

SESSIONS = {}


def create_reset_token(user_id):
    """Create a password reset token for a user."""
    token = hashlib.md5(f"{user_id}{time.time()}".encode()).hexdigest()
    SESSIONS[token] = user_id
    return token


def use_reset_token(token):
    user_id = SESSIONS.pop(token, None)
    if user_id is None:
        return "Invalid token"
    return "Reset allowed for user " + str(user_id)


if __name__ == "__main__":
    t = create_reset_token(7)
    print(use_reset_token(t))
