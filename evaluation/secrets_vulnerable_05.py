import psycopg2


def connect():
    return psycopg2.connect(host="localhost", user="app", password="Zk3-mN8vQp2x", dbname="shop")


def get_customer_count():
    conn = connect()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM customers")
    count = cursor.fetchone()[0]
    conn.close()
    return count


def main():
    print("Customers:", get_customer_count())


if __name__ == "__main__":
    main()
