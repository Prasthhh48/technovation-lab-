import os
from flask import Flask, jsonify, render_template, request, abort, session, redirect, url_for
import mysql.connector 

from mysql.connector import IntegrityError

from functools import wraps
from flask import session, redirect, url_for

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_email"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_email"):
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403, "Admin access only")
        return fn(*args, **kwargs)
    return wrapper

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "devsecret")

@app.before_request
def require_login():
    allowed = {"/login", "/register", "/api/health"}
    path = request.path

    # allow static files
    if path.startswith("/static/"):
        return None

    # allow explicitly allowed paths
    if path in allowed:
        return None

    # if not logged in, block everything else
    if not session.get("user_email"):
        return redirect(url_for("login"))

    return None

@app.after_request
def add_security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"

 
    response.headers.pop("Content-Security-Policy", None)

    
    if os.getenv("DISABLE_CSP", "0") != "1":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"
        )

    return response

def get_db_conn():
    return mysql.connector.connect(
        host=os.environ.get("DB_HOST", "db"),
        user=os.environ.get("DB_USER", "technovation"),
        password=os.environ.get("DB_PASS", "technovation123"),
        database=os.environ.get("DB_NAME", "technovation_db"),
    )

@app.get("/")
def home():
    return '<p>Go to <a href="/products">/products</a></p>'

@app.get("/api/health")
def health():
    return jsonify(status="ok", service="webapp")

@app.get("/register")
def register_form():
    return render_template("register.html")

@app.post("/register")
def register_submit():
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "").strip()

    if not username or not email or not password:
        return render_template("register.html", error="All fields are required")

    conn = get_db_conn()
    cur = conn.cursor(dictionary=True, buffered=True)

    # prevent duplicate email
    cur.execute("SELECT id FROM users WHERE email=%s", (email,))
    if cur.fetchone():
        cur.close(); conn.close()
        return render_template("register.html", error="Email already exists")

    # IMPORTANT: force role=user (only one admin, no admin registration)
    cur.execute(
        "INSERT INTO users (username, email, password, role) VALUES (%s, %s, %s, %s)",
        (username, email, password, "user"),
    )
    conn.commit()
    cur.close(); conn.close()

    return redirect(url_for("login"))

@app.get("/admin")
@admin_required
def admin_dashboard():
    conn = get_db_conn()
    cur = conn.cursor(dictionary=True, buffered=True)

    cur.execute("SELECT id, username, email, role FROM users ORDER BY id")
    users = cur.fetchall()

    cur.execute("""
    SELECT p.id, p.name, p.price, p.stock,
           COUNT(oi.id) AS times_in_orders
    FROM products p
    LEFT JOIN order_items oi ON oi.product_id = p.id
    GROUP BY p.id, p.name, p.price, p.stock
    ORDER BY p.id
    """)
    products = cur.fetchall()

    cur.close()
    conn.close()
    return render_template("admin.html", users=users, products=products)

@app.get("/admin/products/edit")
def admin_edit_product_form():
    if session.get("role") != "admin":
        abort(403)

    pid = request.args.get("id", "").strip()
    try:
        pid = int(pid)
    except ValueError:
        abort(400, "Invalid product id")

    conn = get_db_conn()
    cur = conn.cursor(dictionary=True, buffered=True)
    cur.execute("SELECT id, name, description, price, stock FROM products WHERE id=%s", (pid,))
    p = cur.fetchone()
    cur.close()
    conn.close()

    if not p:
        abort(404, "Product not found")

    return render_template("admin_edit_product.html", p=p)



@app.post("/admin/products/add")
@admin_required
def admin_add_product():
    name = request.form.get("name", "").strip()
    price = request.form.get("price", "").strip()
    stock = request.form.get("stock", "").strip()
    desc = request.form.get("description", "").strip()

    if not name or not price or not stock:
        abort(400, "Missing fields")

    conn = get_db_conn()
    cur = conn.cursor(buffered=True)
    cur.execute(
        "INSERT INTO products (name, description, price, stock) VALUES (%s, %s, %s, %s)",
        (name, desc, price, stock),
    )
    conn.commit()
    cur.close(); conn.close()
    return redirect(url_for("admin_dashboard"))

@app.post("/admin/products/edit")
def admin_edit_product_save():
    if session.get("role") != "admin":
        abort(403)

    pid = request.form.get("id", "").strip()
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    price = request.form.get("price", "").strip()
    stock = request.form.get("stock", "").strip()

    try:
        pid = int(pid)
        price = float(price)
        stock = int(stock)
        if stock < 0 or price < 0:
            raise ValueError
    except ValueError:
        abort(400, "Invalid input")

    conn = get_db_conn()
    cur = conn.cursor(buffered=True)
    cur.execute(
        "UPDATE products SET name=%s, description=%s, price=%s, stock=%s WHERE id=%s",
        (name, description, price, stock, pid),
    )
    conn.commit()
    cur.close()
    conn.close()

    return redirect(url_for("admin_dashboard"))

@app.post("/admin/products/delete")
@admin_required
def admin_delete_product():
    pid = request.form.get("product_id", "").strip()
    try:
        pid = int(pid)
    except ValueError:
        abort(400, "Invalid product id")

    conn = get_db_conn()
    cur = conn.cursor(buffered=True)

    try:
        cur.execute("DELETE FROM products WHERE id=%s", (pid,))
        conn.commit()
    except IntegrityError:
        conn.rollback()
        cur.close()
        conn.close()
        return redirect(url_for("admin_dashboard", msg="Cannot delete: product is linked to existing orders."))

    cur.close()
    conn.close()
    return redirect(url_for("admin_dashboard", msg="Product deleted successfully."))

@app.post("/admin/users/delete")
@admin_required
def admin_delete_user():
    uid = request.form.get("user_id", "").strip()

    # safety: don't delete admin
    conn = get_db_conn()
    cur = conn.cursor(dictionary=True, buffered=True)
    cur.execute("SELECT role FROM users WHERE id=%s", (uid,))
    row = cur.fetchone()
    if row and row.get("role") == "admin":
        cur.close(); conn.close()
        abort(400, "Cannot delete admin user")

    cur.execute("DELETE FROM users WHERE id=%s", (uid,))
    conn.commit()
    cur.close(); conn.close()
    return redirect(url_for("admin_dashboard"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "").strip()

    conn = get_db_conn()
    cur = conn.cursor(dictionary=True, buffered=True)

  # FIXED LOGIN 

    cur.execute(
        """
        SELECT id, email, role
        FROM users
        WHERE email = %s AND password = %s
        """,
        (email, password),
    )
    user = cur.fetchone()



    cur.close()
    conn.close()

    if not user:
        return render_template("login.html", error="Invalid login")

    session["user_email"] = user["email"]
    session["username"] = user.get("username", user["email"])
    session["role"] = user.get("role", "user")

    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))  # or admin_panel if that's your function name

    return redirect(url_for("products"))


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))   # <-- change "products" to "login"

def get_cart():
    # cart format: {product_id(int): qty(int)}
    return session.get("cart", {})

def save_cart(cart):
    session["cart"] = cart

@app.get("/cart")
def cart_view():
    if not session.get("user_email"):
        return redirect(url_for("login"))

    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))

    cart = get_cart()

    conn = get_db_conn()
    cur = conn.cursor(dictionary=True, buffered=True)

    items = []
    total = 0.0

    for pid_str, qty in cart.items():
        pid = int(pid_str)
        cur.execute("SELECT id, name, price FROM products WHERE id=%s", (pid,))
        p = cur.fetchone()
        if not p:
            continue

        subtotal = float(p["price"]) * int(qty)
        total += subtotal
        items.append({
            "product_id": pid,
            "name": p["name"],
            "price": float(p["price"]),
            "quantity": int(qty),
            "subtotal": subtotal,
        })

    cur.close()
    conn.close()

    return render_template("cart.html", items=items, total=total)


@app.post("/cart/add")
def cart_add():
    if not session.get("user_email"):
        return redirect(url_for("login"))

    product_id = request.form.get("product_id", "").strip()
    qty_str = request.form.get("qty", "1").strip()

    try:
        pid = int(product_id)
        qty = int(qty_str)
        if qty < 1:
            raise ValueError
    except ValueError:
        abort(400, "Invalid input")

    # Check stock from DB
    conn = get_db_conn()
    cur = conn.cursor(dictionary=True, buffered=True)
    cur.execute("SELECT id, name, stock FROM products WHERE id=%s", (pid,))
    p = cur.fetchone()
    cur.close()
    conn.close()

    if not p:
        abort(404, "Product not found")

    stock = int(p["stock"])
    if stock <= 0:
        return redirect(url_for("products", msg="Out of stock"))

    cart = session.get("cart", {})
    current = int(cart.get(str(pid), 0))
    new_total = current + qty

    if new_total > stock:
        # cart page will show error message
        return redirect(url_for("cart_view", error=f"Not enough stock for {p['name']}. Available: {stock}"))

    cart[str(pid)] = new_total
    session["cart"] = cart
    return redirect(url_for("cart_view"))

@app.post("/cart/remove")
def cart_remove():
    pid = request.form.get("product_id", "").strip()
    try:
        pid_int = int(pid)
    except ValueError:
        abort(400, "Invalid product id")

    cart = get_cart()
    cart.pop(str(pid_int), None)
    save_cart(cart)

    return redirect(url_for("cart_view"))

@app.get("/products")
def products():
    # Admin should not use catalog
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))

    # Users must login first
    if not session.get("user_email"):
        return redirect(url_for("login"))

    conn = get_db_conn()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT id, name, description, price, stock FROM products ORDER BY id")
    rows = cur.fetchall()
    cur.close()
    conn.close()

    return render_template("products.html", products=rows)


@app.get("/product")
def product_detail():
    # ✅ must be logged in
    if not session.get("user_email"):
        return redirect(url_for("login"))

    # ✅ admin should not browse catalog/product pages
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))

    pid = request.args.get("id", "").strip()

    try:
        pid_int = int(pid)
    except ValueError:
        abort(400, "Invalid product id")

    conn = get_db_conn()
    cur = conn.cursor(dictionary=True, buffered=True)

    query = "SELECT id, name, description, price, stock FROM products WHERE id = %s"
    cur.execute(query, (pid_int,))
    row = cur.fetchone()

    cur.close()
    conn.close()

    if not row:
        abort(404, "Product not found")

    return render_template("product.html", product=row)


@app.get("/search")
def search():
    if not session.get("user_email"):
        return redirect(url_for("login"))

    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))

    q = request.args.get("q", "").strip()

    conn = get_db_conn()
    cur = conn.cursor(dictionary=True)

    cur.execute(
        "SELECT id, name, price, stock FROM products WHERE name LIKE %s ORDER BY id",
        (f"%{q}%",),
    )
    rows = cur.fetchall()

    cur.close()
    conn.close()

    return render_template("products.html", products=rows, q=q)


@app.post("/checkout")
def checkout():
    if not session.get("user_email"):
        return redirect(url_for("login"))

    cart = session.get("cart", {})
    if not cart:
        return redirect(url_for("cart_view"))

    conn = get_db_conn()
    cur = conn.cursor(dictionary=True, buffered=True)

    try:
        # Start transaction
        conn.start_transaction()

        total = 0.0

        # 1) Verify and reduce stock for each product
        for pid_str, qty in cart.items():
            pid = int(pid_str)
            qty = int(qty)

            # Lock the row so 2 users cannot buy the same stock at the same time
            cur.execute("SELECT stock, price, name FROM products WHERE id=%s FOR UPDATE", (pid,))
            row = cur.fetchone()
            if not row:
                raise Exception("Product missing during checkout")

            stock = int(row["stock"])
            if qty > stock:
                conn.rollback()
                return redirect(url_for("cart_view", error=f"Checkout failed: '{row['name']}' only has {stock} left."))

            # subtract stock
            cur.execute("UPDATE products SET stock = stock - %s WHERE id=%s", (qty, pid))

            total += float(row["price"]) * qty

        # 2) Create order record
        cur.execute(
            "INSERT INTO orders (user_email, total, status) VALUES (%s, %s, %s)",
            (session["user_email"], total, "paid"),
        )
        order_id = cur.lastrowid

        conn.commit()

    except Exception as e:
        conn.rollback()
        abort(500, f"Checkout error: {e}")

    finally:
        cur.close()
        conn.close()

    # Clear cart AFTER success
    session["cart"] = {}

    # Friendly success page (simple HTML)
    return f"""
    <h2>Checkout successful!</h2>
    <p>Your order <b>#{order_id}</b> is confirmed. It will be delivered soon.</p>
    <p><a href="/products">Return to Catalog</a></p>
    """

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=5000, debug=debug)
