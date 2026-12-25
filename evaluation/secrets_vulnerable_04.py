import psycopg2

DB_CONFIG = {
    "host": "db.internal.example.com",
    "port": 5432,
    "user": "report_service",
    "password": "Rt7!pQ2zXv9m",
    "database": "reports",
}


def get_connection():
    return psycopg2.connect(**DB_CONFIG)


def count_reports():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM reports")
    total = cursor.fetchone()[0]
    conn.close()
    return total


if __name__ == "__main__":
    print(count_reports())
