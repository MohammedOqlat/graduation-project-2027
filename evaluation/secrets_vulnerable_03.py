import psycopg2

DB_HOST = "db.internal.example.com"
DB_NAME = "inventory"
DB_USER = "inventory_admin"
DB_PASSWORD = "Inv3ntory#2024!"


def get_connection():
    return psycopg2.connect(host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD)


def count_items():
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM items")
            return cur.fetchone()[0]


if __name__ == "__main__":
    print(count_items())
