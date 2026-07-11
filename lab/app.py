"""
PetMarket Perú - Laboratorio de seguridad (Proyecto Final - Seguridad de Sistemas)
==================================================================================
Aplicación web INTENCIONALMENTE VULNERABLE, construida desde cero con fines
EXCLUSIVAMENTE educativos y en un entorno de laboratorio controlado.

Contiene cuatro vulnerabilidades del OWASP Top 10 (2021):
  - A03:2021 - Injection (SQL Injection)              -> login y búsqueda de productos
  - A01:2021 - Broken Access Control (IDOR)            -> detalle de pedidos
  - A03:2021 - Injection (Cross-Site Scripting)        -> dirección del pedido (stored XSS)
  - A04:2021 - Insecure Design (Race Condition/TOCTOU) -> compra de productos (CWE-362)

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
import time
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

# ===== V3 (complemento) - Flags de cookie de sesión =====
# IMPORTANTE: Flask/Werkzeug activan SESSION_COOKIE_HTTPONLY=True POR DEFECTO,
# sin que el desarrollador haga nada. Eso significa que, "de fábrica", ya
# bloquea el acceso a la cookie desde JavaScript incluso en modo vulnerable
# -> el alert(document.cookie) del XSS saldría vacío y no se vería el robo
# de sesión, ocultando el impacto real de la vulnerabilidad para el informe.
#
# Por eso aquí se DESACTIVA explícitamente en modo vulnerable (para que el
# ataque funcione y sea visible) y se REACTIVA en modo remediado (para que
# la defensa se note). En una app real, jamás desactivarías HttpOnly a
# propósito: aquí se hace únicamente con fines didácticos, para que el
# "ANTES/DESPUÉS" del laboratorio sea honesto con lo que cada modo permite.
if SECURE_MODE:
    # ===== REMEDIADO =====
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
else:
    # ===== VULNERABLE =====
    app.config.update(
        SESSION_COOKIE_HTTPONLY=False,
    )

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
        # NOTA: esta consulta SÍ trae 'stock' (5 columnas) porque es la vista
        # de catálogo normal, sin búsqueda. La rama de arriba (con 'q') se
        # deja intencionalmente en 4 columnas para no romper el ejercicio de
        # UNION-based SQLi de la sección 3.2 de la guía, que depende de que
        # coincidan con las 4 columnas de la tabla 'users'.
        rows = db.execute(
            "SELECT id,name,category,price,stock FROM products"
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

    # La lógica de escape/no-escape de 'address' (V3 - XSS) vive en el
    # TEMPLATE order_detail.html, no aquí. Ver sección V3 en la guía.
    return render_template("order_detail.html", row=row, denied=False)


@app.route("/order/new", methods=["GET", "POST"])
def order_new():
    """
    Formulario para crear un pedido nuevo. Se agrega esta ruta específicamente
    para poder inyectar el payload de XSS almacenado en el campo 'address',
    ya que los pedidos sintéticos originales se cargan directo en init_db().
    """
    if "username" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        product = request.form.get("product", "")
        quantity = request.form.get("quantity", "1")
        address = request.form.get("address", "")

        try:
            quantity_int = int(quantity)
        except ValueError:
            quantity_int = 1

        db = get_db()
        # NOTA: el guardado en BD siempre usa parámetros (?) -> no hay SQLi aquí.
        # El campo 'address' se guarda TAL CUAL fue enviado, sin sanitizar,
        # a propósito: la vulnerabilidad V3 está en cómo se RENDERIZA después
        # (ver order_detail.html), que es el patrón real de un stored XSS.
        db.execute(
            "INSERT INTO orders (user_id,product,quantity,total,status,address) "
            "VALUES (?,?,?,?,?,?)",
            (session["user_id"], product, quantity_int, 0.0, "Procesando", address),
        )
        db.commit()
        flash("Pedido creado.", "info")
        return redirect(url_for("orders"))

    return render_template("order_new.html")


@app.route("/buy/<int:product_id>", methods=["POST"])
def buy(product_id):
    """
    Compra rápida de un producto: descuenta unidades del stock.
    Vulnerabilidad V4 - CWE-362 (Race Condition / TOCTOU), clasificada bajo
    A04:2021 - Insecure Design del OWASP Top 10.
    """
    if "username" not in session:
        return redirect(url_for("login"))

    try:
        quantity = int(request.form.get("quantity", "1"))
    except ValueError:
        quantity = 1
    if quantity < 1:
        quantity = 1

    db = get_db()

    if SECURE_MODE:
        # ===== V4 REMEDIADO (A04 - Insecure Design / CWE-362) =====
        # UPDATE atómico: la verificación de stock disponible y el descuento
        # ocurren en UNA sola sentencia SQL, dentro de la misma transacción
        # implícita de SQLite. No existe ventana de tiempo entre "leer" y
        # "escribir" que otra petición concurrente pueda aprovechar.
        cur = db.execute(
            "UPDATE products SET stock = stock - ? "
            "WHERE id = ? AND stock >= ?",
            (quantity, product_id, quantity),
        )
        db.commit()

        if cur.rowcount == 0:
            flash("Sin stock suficiente para completar la compra.", "error")
            compra_ok = False
        else:
            flash("Compra realizada correctamente.", "info")
            compra_ok = True
    else:
        # ===== V4 VULNERABLE (A04 - Insecure Design / CWE-362) =====
        # Patrón TOCTOU (Time-Of-Check to Time-Of-Use): se LEE el stock,
        # se decide si alcanza, y SOLO DESPUÉS se ESCRIBE el nuevo valor.
        # Entre el SELECT y el UPDATE hay una ventana de tiempo (ampliada
        # aquí a propósito con time.sleep para el laboratorio) en la que
        # múltiples peticiones concurrentes pueden leer el MISMO stock
        # "todavía disponible" y descontarlo cada una por su cuenta,
        # dejando el stock en negativo o vendiendo más unidades de las
        # que existen realmente.
        row = db.execute(
            "SELECT stock FROM products WHERE id = ?", (product_id,)
        ).fetchone()

        if row is None:
            flash("Producto no encontrado.", "error")
            compra_ok = False
        elif row["stock"] >= quantity:
            # Ventana de carrera ampliada a propósito para el laboratorio:
            # simula el tiempo que tomaría procesar el pago, verificar
            # fraude, etc. En producción esta ventana existe igual, solo
            # que es más difícil de ganar sin este delay.
            time.sleep(0.4)
            nuevo_stock = row["stock"] - quantity
            db.execute(
                "UPDATE products SET stock = ? WHERE id = ?",
                (nuevo_stock, product_id),
            )
            db.commit()
            flash("Compra realizada correctamente.", "info")
            compra_ok = True
        else:
            flash("Sin stock suficiente para completar la compra.", "error")
            compra_ok = False

    # Señal de resultado en un HEADER de la respuesta (no en el flash/sesión).
    # Esto es lo que permite medir el resultado de cada compra de forma
    # confiable bajo concurrencia: el flash vive en la cookie de sesión
    # compartida entre los 40 hilos de race_test.py, y esa cookie SÍ puede
    # sufrir su propia carrera (un hilo pisa el mensaje de otro). El header
    # va en la respuesta HTTP de ESTA petición puntual, sin pasar por la
    # sesión compartida, así que no se pierde ni se mezcla entre hilos.
    resp = redirect(url_for("products"))
    resp.headers["X-Purchase-Result"] = "ok" if compra_ok else "insufficient"
    return resp


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init_db()
        print("[*] Base de datos creada:", DB_PATH)

    modo = "REMEDIADO (SECURE_MODE=1)" if SECURE_MODE else "VULNERABLE (SECURE_MODE=0)"
    print("[*] PetMarket Lab iniciando en http://127.0.0.1:5000  | MODO:", modo)
    app.run(host="127.0.0.1", port=5000, debug=False)