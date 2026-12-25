import os

import requests

API_URL = "https://api.example.com/v1/orders"


def get_headers():
    token = os.environ["ORDERS_API_TOKEN"]
    return {"Authorization": "Bearer " + token}


def fetch_orders():
    response = requests.get(API_URL, headers=get_headers(), timeout=10)
    response.raise_for_status()
    return response.json()


def get_db_password():
    return os.getenv("DB_PASSWORD", "")


if __name__ == "__main__":
    print(len(fetch_orders()))
