"""
PetMarket Perú - Laboratorio de seguridad (Proyecto Final - Seguridad de Sistemas)
==================================================================================

Aplicación web INTENCIONALMENTE VULNERABLE, construida desde cero con fines
EXCLUSIVAMENTE educativos y en un entorno de laboratorio controlado.

Contiene dos vulnerabilidades del OWASP Top 10 (2021):
  - A03:2021 - Injection (SQL Injection)         -> login y búsqueda de productos
  - A01:2021 - Broken Access Control (IDOR)       -> detalle de pedidos

Interruptor de remediación:
  Variable de entorno SECURE_MODE:
      SECURE_MODE=0  -> código VULNERABLE   (para las capturas "ANTES")
      SECURE_MODE=1  -> código REMEDIADO    (para las capturas "DESPUÉS")

  En cada zona afectada se conservan AMBAS ramas de código (vulnerable y segura),
  claramente comentadas, para poder mostrarlas lado a lado en el informe.

Datos: 100% SINTÉTICOS (ningún dato personal real), conforme a la guía de ética.
"""

import os
import sqlite3
from flask import (
    Flask, request, session, redirect, url_for,
    render_template, g, flash
)

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "petmarket.db")

# Interruptor de remediación. Por defecto: VULNERABLE.
SECURE_MODE = os.environ.get("SECURE_MODE", "0") == "1"

app = Flask(__name__)
app.secret_key = "lab-petmarket-secret"  # solo laboratorio


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Crea las tablas y carga datos sintéticos."""
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    cur.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS orders;

        CREATE TABLE users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email    TEXT NOT NULL,
            password TEXT NOT NULL,
            role     TEXT NOT NULL DEFAULT 'cliente'
        );

        CREATE TABLE products (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            name     TEXT NOT NULL,
            category TEXT NOT NULL,
            price    REAL NOT NULL,
            stock    INTEGER NOT NULL
        );

        CREATE TABLE orders (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id  INTEGER NOT NULL,
            product  TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            total    REAL NOT NULL,
            status   TEXT NOT NULL,
            address  TEXT NOT NULL
        );
        """
    )

    # --- Usuarios sintéticos (datos ficticios) ---
    users = [
        ("ana",   "ana@example.com",   "Ana123!",    "cliente"),
        ("luis",  "luis@example.com",  "Luis123!",   "cliente"),
        ("paolo", "paolo@example.com", "Paolo123!",  "cliente"),
        ("admin", "admin@petmarket.pe", "Adm1nPet!", "admin"),
    ]
    cur.executemany(
        "INSERT INTO users (username,email,password,role) VALUES (?,?,?,?)", users
    )

    # --- Productos sintéticos ---
    products = [
        ("Alimento Premium Perro 3kg", "alimento",  89.90, 50),
        ("Alimento Gato Adulto 2kg",   "alimento",  64.50, 40),
        ("Arena Sanitaria 10kg",       "higiene",   45.00, 30),
        ("Juguete Mordedor Caucho",    "accesorio", 19.90, 100),
        ("Shampoo Antipulgas 500ml",   "higiene",   29.90, 25),
        ("Collar Antiparasitario",     "accesorio", 39.90, 60),
    ]
    cur.executemany(
        "INSERT INTO products (name,category,price,stock) VALUES (?,?,?,?)", products
    )

    # --- Pedidos sintéticos (pertenecen a distintos usuarios) ---
    orders = [
        (1, "Alimento Premium Perro 3kg", 2, 179.80, "Entregado",  "Av. Primavera 123, Surco"),
        (1, "Juguete Mordedor Caucho",    1,  19.90, "En camino",   "Av. Primavera 123, Surco"),
        (2, "Alimento Gato Adulto 2kg",   3, 193.50, "Procesando",  "Jr. Lima 456, Miraflores"),
        (3, "Shampoo Antipulgas 500ml",   1,  29.90, "Entregado",   "Calle Sol 789, La Molina"),
        (4, "Collar Antiparasitario",     5, 199.50, "Procesando",  "Sede corporativa PetMarket"),
    ]
    cur.executemany(
        "INSERT INTO orders (user_id,product,quantity,total,status,address) "
        "VALUES (?,?,?,?,?,?)", orders
    )

    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.context_processor
def inject_mode():
    return {"secure_mode": SECURE_MODE, "user": session.get("username")}


@app.route("/")
def home():
    if "username" not in session:
        return redirect(url_for("login"))
    return redirect(url_for("products"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()

        try:
            if SECURE_MODE:
                # ===== REMEDIADO (A03) =====
                # Consulta parametrizada: la entrada del usuario NUNCA
                # se concatena en la sentencia SQL.
                row = db.execute(
                    "SELECT * FROM users WHERE username = ? AND password = ?",
                    (username, password),
                ).fetchone()
            else:
                # ===== VULNERABLE (A03 - SQL Injection) =====
                # La entrada del usuario se concatena directamente en el SQL.
                # Bypass: usuario = admin' --   (o)   ' OR '1'='1' --
                query = (
                    "SELECT * FROM users WHERE username = '%s' AND password = '%s'"
                    % (username, password)
                )
                row = db.execute(query).fetchone()
        except Exception as e:
            if SECURE_MODE:
                # Mensaje genérico: no se expone detalle interno.
                flash("Ocurrió un error al procesar la solicitud.", "error")
            else:
                # WSTG-ERRH-01: error detallado de SQL expuesto al usuario.
                flash("Error SQL: %s" % e, "error")
            return render_template("login.html")

        if row:
            session["username"] = row["username"]
            session["user_id"] = row["id"]
            session["role"] = row["role"]
            return redirect(url_for("products"))
        flash("Credenciales inválidas.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/products")
def products():
    if "username" not in session:
        return redirect(url_for("login"))

    q = request.args.get("q", "")
    rows = []
    error = None
    db = get_db()

    if q:
        try:
            if SECURE_MODE:
                # ===== REMEDIADO (A03) =====
                rows = db.execute(
                    "SELECT id,name,category,price FROM products "
                    "WHERE name LIKE ?",
                    ("%" + q + "%",),
                ).fetchall()
            else:
                # ===== VULNERABLE (A03 - SQL Injection / UNION) =====
                # Extracción de datos:
                #   x%' UNION SELECT id,username,password,role FROM users --
                query = (
                    "SELECT id,name,category,price FROM products "
                    "WHERE name LIKE '%%%s%%'" % q
                )
                rows = db.execute(query).fetchall()
        except Exception as e:
            if SECURE_MODE:
                error = "No se pudo completar la búsqueda."
            else:
                error = "Error SQL: %s" % e  # WSTG-ERRH-01
    else:
        rows = db.execute(
            "SELECT id,name,category,price FROM products"
        ).fetchall()

    return render_template("products.html", rows=rows, q=q, error=error)


@app.route("/orders")
def orders():
    if "username" not in session:
        return redirect(url_for("login"))
    db = get_db()
    rows = db.execute(
        "SELECT * FROM orders WHERE user_id = ?", (session["user_id"],)
    ).fetchall()
    return render_template("orders.html", rows=rows)


@app.route("/order/<int:order_id>")
def order_detail(order_id):
    if "username" not in session:
        return redirect(url_for("login"))
    db = get_db()

    if SECURE_MODE:
        # ===== REMEDIADO (A01 - Broken Access Control) =====
        # Control de acceso a nivel de objeto: el pedido debe pertenecer
        # al usuario autenticado (salvo rol administrador).
        if session.get("role") == "admin":
            row = db.execute(
                "SELECT * FROM orders WHERE id = ?", (order_id,)
            ).fetchone()
        else:
            row = db.execute(
                "SELECT * FROM orders WHERE id = ? AND user_id = ?",
                (order_id, session["user_id"]),
            ).fetchone()
        if row is None:
            return render_template("order_detail.html", row=None, denied=True), 403
    else:
        # ===== VULNERABLE (A01 - IDOR) =====
        # No se valida la propiedad del recurso: cualquier usuario
        # autenticado puede leer el pedido de OTRO usuario cambiando el id.
        #   /order/3  ->  pedido de "luis" visto por "ana"
        row = db.execute(
            "SELECT * FROM orders WHERE id = ?", (order_id,)
        ).fetchone()

    return render_template("order_detail.html", row=row, denied=False)


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init_db()
        print("[*] Base de datos creada:", DB_PATH)
    modo = "REMEDIADO (SECURE_MODE=1)" if SECURE_MODE else "VULNERABLE (SECURE_MODE=0)"
    print("[*] PetMarket Lab iniciando en http://127.0.0.1:5000  | MODO:", modo)
    app.run(host="127.0.0.1", port=5000, debug=False)
