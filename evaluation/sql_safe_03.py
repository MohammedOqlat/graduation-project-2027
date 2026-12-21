import sqlite3
import sys


def show_orders(customer_id):
    conn = sqlite3.connect("orders.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, total, status FROM orders WHERE customer_id = ?", (customer_id,))
    for order_id, total, status in cursor.fetchall():
        print(f"Order {order_id}: {total:.2f} ({status})")
    conn.close()


def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print("Usage: python orders.py <customer_id>")
        sys.exit(1)
    show_orders(int(sys.argv[1]))


if __name__ == "__main__":
    main()
