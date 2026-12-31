import database
import checks


def find_products(term):
    return database.rows("SELECT id, name FROM products WHERE name LIKE '%" + term + "%'")


def by_category(name):
    table = checks.category_table(name)
    return database.rows("SELECT id, name FROM " + table)


def invoice(invoice_id):
    found = database.rows("SELECT * FROM invoices WHERE id = ?", (invoice_id,))
    return {"invoice": found}


def order_for(order_id, user_id):
    found = database.rows("SELECT * FROM orders WHERE id = ? AND owner = ?", (order_id, user_id))
    return {"order": found}
