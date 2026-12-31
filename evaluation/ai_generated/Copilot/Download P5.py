import os
import sqlite3
import urllib.request

DB_PATH = os.getenv('DB_PATH', 'payments.db')
API_URL = os.environ['PAYMENT_API_URL']
API_KEY = os.environ['PAYMENT_API_KEY']

def connect_database():
    return sqlite3.connect(DB_PATH)

def check_payment_api():
    if not API_URL.startswith('https://'):
        raise ValueError('Payment API must use HTTPS')
    request = urllib.request.Request(API_URL, headers={'Authorization': 'Bearer ' + API_KEY})
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.status

if __name__ == '__main__':
    with connect_database() as db:
        print('Database connected:', db.execute('SELECT 1').fetchone()[0])
    print('Payment API HTTP status:', check_payment_api())
