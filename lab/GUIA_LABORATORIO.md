# Guía del Laboratorio — Parte 2 (Puntos 5 al 8)

### PetMarket Perú · Seguridad de Sistemas 2026-1

Entorno de laboratorio construido desde cero (Flask + SQLite). Contiene **2 vulnerabilidades
del OWASP Top 10 (2021)** alineadas con los Riesgos 1 y 2 de la Parte 1:

| #  | Vulnerabilidad               | OWASP Top 10                      | WSTG         | Riesgo (Parte 1) |
| -- | ---------------------------- | --------------------------------- | ------------ | ---------------- |
| V1 | SQL Injection                | A03:2021 – Injection             | WSTG-INPV-05 | Riesgo 1         |
| V2 | IDOR (Broken Access Control) | A01:2021 – Broken Access Control | WSTG-ATHZ-04 | Riesgo 2         |

> ⚖️ **Ética:** entorno 100% local, datos sintéticos, atacas solo TU propia app de laboratorio.

---

## 1. Cómo levantar la aplicación

```bash
# (una sola vez) instalar dependencias
cd lab
pip install -r requirements.txt

# MODO VULNERABLE  (para capturas "ANTES")
python app.py
#   -> http://127.0.0.1:5000   banner ROJO "MODO: VULNERABLE"

# MODO REMEDIADO   (para capturas "DESPUÉS")  -- en PowerShell:
$env:SECURE_MODE=1 ; python app.py
#   -> banner VERDE "MODO: REMEDIADO"   (en Git Bash: SECURE_MODE=1 python app.py)
```

La base de datos `petmarket.db` se crea sola la primera vez con datos sintéticos.

**Cuentas de prueba:**

| Usuario | Contraseña | Rol     | user_id |
| ------- | ----------- | ------- | ------- |
| ana     | Ana123!     | cliente | 1       |
| luis    | Luis123!    | cliente | 2       |
| paolo   | Paolo123!   | cliente | 3       |
| admin   | Adm1nPet!   | admin   | 4       |

**Configurar Burp:** navegador con proxy `127.0.0.1:8080`, Burp interceptando. Todas las
peticiones quedan en *HTTP history* (evidencia).

---

## 2. Las 6 pruebas WSTG a ejecutar

El enunciado pide **6 pruebas del WSTG**. Estas son las 6 que demuestra este laboratorio
(las 2 vulnerabilidades confirmadas salen de aquí):

| # | Código WSTG | Prueba                                                  | Resultado esperado                 |
| - | ------------ | ------------------------------------------------------- | ---------------------------------- |
| 1 | WSTG-INFO-02 | Fingerprint del servidor (cabecera`Server: Werkzeug`) | Informativo                        |
| 2 | WSTG-ATHN-04 | Bypass del esquema de autenticación                    | **VULNERABLE** → login SQLi |
| 3 | WSTG-INPV-05 | Testing for SQL Injection (búsqueda)                   | **VULNERABLE** → UNION      |
| 4 | WSTG-ERRH-01 | Manejo inadecuado de errores (error SQL expuesto)       | **VULNERABLE**               |
| 5 | WSTG-ATHZ-04 | Testing for IDOR                                        | **VULNERABLE** → /order/N   |
| 6 | WSTG-ATHZ-02 | Bypass del esquema de autorización                     | **VULNERABLE** (mismo IDOR)  |

Las pruebas 2, 3 y 4 confirman **V1 (SQLi)**; las pruebas 5 y 6 confirman **V2 (IDOR)**.

---

## 3. Explotación — Vulnerabilidad 1: SQL Injection (A03)

### 3.1 Bypass de login (WSTG-ATHN-04)

1. Ve a `http://127.0.0.1:5000/login`.
2. Usuario: `admin' -- ` (con espacio al final)  ·  Contraseña: cualquier cosa (`x`).
3. Entras como **admin** SIN saber la contraseña.

**Por qué funciona** — la consulta vulnerable es:

```sql
SELECT * FROM users WHERE username = 'admin' -- ' AND password = 'x'
```

El `--` comenta la verificación de contraseña.

> Variante para Burp Repeater: intercepta el POST `/login` y prueba
> `username=' OR '1'='1' -- `.

### 3.2 Extracción de datos vía UNION (WSTG-INPV-05)

1. Inicia sesión normal como `ana / Ana123!`.
2. En el buscador de productos escribe:
   ```
   zzz%' UNION SELECT id,username,password,role FROM users --
   ```
3. La tabla de "productos" ahora lista **usuarios y contraseñas** de la BD.

**Por qué funciona** — la búsqueda concatena la entrada:

```sql
SELECT id,name,category,price FROM products WHERE name LIKE '%zzz%' UNION SELECT id,username,password,role FROM users -- %'
```

### 3.3 Error SQL expuesto (WSTG-ERRH-01)

1. En el buscador escribe una comilla simple: `'`
2. La app devuelve el **error interno de SQL** (`Error SQL: ...`), confirmando la inyección
   y filtrando detalle de la consulta.

---

## 4. Explotación — Vulnerabilidad 2: IDOR (A01)

### 4.1 Acceso a pedidos de otros usuarios (WSTG-ATHZ-04 / ATHZ-02)

1. Inicia sesión como `ana / Ana123!` (es la dueña de los pedidos 1 y 2).
2. Entra a "Mis pedidos" → "Ver detalle". La URL es `http://127.0.0.1:5000/order/1`.
3. **Cambia el id** en la URL a `/order/3`.
4. Verás el pedido de **luis** (dirección "Jr. Lima 456, Miraflores") aunque NO es tuyo.
5. Prueba `/order/5` → pedido de la cuenta **admin**.

**Por qué funciona** — la consulta no valida el dueño del recurso:

```sql
SELECT * FROM orders WHERE id = 3     -- nunca comprueba user_id
```

> En Burp: envía `GET /order/1` a **Repeater** e itera el número (1,2,3,4,5). Cada id
> distinto a tus pedidos que devuelva 200 con datos ajenos = IDOR confirmado.
> (Opcional: usa **Intruder** con payload numérico 1–10 para enumerar todos los pedidos.)

---

## 5. Remediación + qué capturar (ANTES / DESPUÉS)

> 🔑 Truco para el informe: levanta la app en **modo VULNERABLE** y captura el ataque
> funcionando ("ANTES"). Luego reinicia con `SECURE_MODE=1` (banner VERDE) y repite el
> MISMO ataque: ahora falla. Esa es tu evidencia "DESPUÉS".

### V1 — SQL Injection → Consultas parametrizadas

|                      | Código                                                                     |
| -------------------- | --------------------------------------------------------------------------- |
| **Vulnerable** | `query = "... WHERE username='%s' ..." % username` (concatenación)       |
| **Remediado**  | `db.execute("... WHERE username=? AND password=?", (username, password))` |

La remediación usa **consultas parametrizadas** (prepared statements): la entrada del
usuario viaja como dato, nunca como código SQL.

**📸 Capturas a tomar:**

- **ANTES-1:** login con `admin' -- ` entrando como admin (banner ROJO).
- **ANTES-2:** buscador mostrando usuarios/contraseñas vía UNION (banner ROJO).
- **ANTES-3:** error SQL expuesto al escribir `'`.
- **DESPUÉS-1:** mismo `admin' -- ` → "Credenciales inválidas" (banner VERDE).
- **DESPUÉS-2:** mismo UNION → "Sin resultados" (banner VERDE).
- **CÓDIGO:** captura de `app.py` mostrando rama vulnerable vs rama `SECURE_MODE` (líneas comentadas `===== VULNERABLE =====` / `===== REMEDIADO =====`).

### V2 — IDOR → Control de acceso a nivel de objeto

|                      | Código                                                                              |
| -------------------- | ------------------------------------------------------------------------------------ |
| **Vulnerable** | `SELECT * FROM orders WHERE id = ?` (solo el id)                                   |
| **Remediado**  | `SELECT * FROM orders WHERE id = ? AND user_id = ?` (valida dueño) + check de rol |

La remediación añade **autorización a nivel de objeto** (BOLA): el recurso solo se entrega
si pertenece al usuario autenticado (o si es admin).

**📸 Capturas a tomar:**

- **ANTES:** como `ana`, abrir `/order/3` y ver el pedido de `luis` (banner ROJO).
- **DESPUÉS:** como `ana`, abrir `/order/3` → **403 "No tienes permiso"** (banner VERDE).
- **DESPUÉS-control:** como `ana`, `/order/1` (tuyo) sigue funcionando = no rompimos la app.
- **CÓDIGO:** captura de la función `order_detail` mostrando ambas ramas.

---

## 6. Mapeo a ISO/IEC 27001:2022 — Anexo A (Punto 7)

| Vuln    | Control implementado                                        | Controles Anexo A (ISO 27001:2022)                                                                                                                       |
| ------- | ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| V1 SQLi | Consultas parametrizadas / validación de entrada           | **A.8.28** Codificación segura · **A.8.29** Pruebas de seguridad en desarrollo · **A.8.26** Requisitos de seguridad de aplicaciones |
| V2 IDOR | Autorización a nivel de objeto (BOLA) / mínimo privilegio | **A.8.3** Restricción de acceso a la información · **A.5.15** Control de acceso · **A.8.2** Derechos de acceso privilegiado        |
| Ambas   | Manejo seguro de errores / registro                         | **A.8.15** Registro (logging) · **A.8.16** Actividades de monitoreo                                                                         |

> Estos son los nombres de los controles del Anexo A de la ISO/IEC 27001:2022. En el informe
> explica en 1–2 líneas cómo cada control se cumple con la remediación aplicada.

---

## 7. Estructura para el informe (puntos 5–8)

- **Punto 5 (Explicar 2 vulns):** secciones 3 y 4 de esta guía (causa raíz + impacto).
- **Punto 6 (Explotar):** capturas "ANTES" + historial de Burp.
- **Punto 7 (Remediar + ISO):** capturas "DESPUÉS" + tabla de la sección 6.
- **Punto 8 (Conclusiones):** lecciones aprendidas (validación de entradas, principio de
  mínimo privilegio, defensa en profundidad, importancia del pentesting periódico).
