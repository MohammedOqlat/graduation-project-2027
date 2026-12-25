import os

import requests

TOKEN_URL = "https://auth.example.com/oauth/token"
token_url = "https://auth.example.com/oauth/token"
PASSWORD_MIN_LENGTH = 12


def get_access_token():
    payload = {
        "client_id": os.environ["CLIENT_ID"],
        "client_secret": os.environ["CLIENT_SECRET"],
        "grant_type": "client_credentials",
    }
    response = requests.post(token_url, data=payload, timeout=10)
    return response.json()["access_token"]


def password_is_long_enough(password):
    return len(password) >= PASSWORD_MIN_LENGTH
