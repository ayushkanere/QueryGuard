"""
examples/vulnerable_app.py

A deliberately vulnerable Flask-like application containing multiple SQL
injection patterns. QueryGuard should detect all of these.

DO NOT deploy this code. It exists purely to demonstrate QueryGuard's
detection capabilities.
"""

# ── Pattern 1: String concatenation with request parameter (CRITICAL) ──────
def get_user_concat(request):
    user_id = request.args.get("id")
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)


# ── Pattern 2: f-string with request parameter (CRITICAL) ─────────────────
def get_user_fstring(request):
    username = request.args.get("username")
    cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")


# ── Pattern 3: .format() with form data (CRITICAL) ────────────────────────
def login(request):
    username = request.form.get("username")
    password = request.form.get("password")
    query = "SELECT * FROM users WHERE username = '{}' AND password = '{}'".format(
        username, password
    )
    cursor.execute(query)


# ── Pattern 4: % formatting with input() (CRITICAL) ───────────────────────
def search_product():
    term = input("Search term: ")
    query = "SELECT * FROM products WHERE name LIKE '%%%s%%'" % term
    cursor.execute(query)


# ── Pattern 5: Unknown origin (MEDIUM/LOW) ────────────────────────────────
def get_order(order_id):
    query = "SELECT * FROM orders WHERE id = " + str(order_id)
    cursor.execute(query)


# ── Pattern 6: Safe — parameterised query (should NOT be flagged) ──────────
def get_user_safe(request):
    user_id = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))


# ── Pattern 7: Safe — constant SQL (should NOT be flagged) ────────────────
def get_all_users():
    cursor.execute("SELECT id, username, email FROM users ORDER BY id")
