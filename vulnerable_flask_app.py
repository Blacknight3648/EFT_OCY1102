from flask import Flask, request, render_template_string, session, redirect, url_for
from flask_wtf.csrf import CSRFProtect
import hashlib
import html
import os
import re
import sqlite3

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Mitigación CSRF y protección de cookies de sesión
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
)
csrf = CSRFProtect(app)


def get_db_connection():
    conn = sqlite3.connect('example.db')
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON;')
    return conn


# --- CÓDIGO VULNERABLE ANTERIOR (Hash débil SHA-256 sin salt) ---
# def hash_password(password):
#     return hashlib.sha256(password.encode()).hexdigest()


def verificar_password(password: str, salt: bytes, key_guardada: bytes) -> bool:
    """Verifica una contraseña usando PBKDF2-HMAC-SHA256 con 600,000 iteraciones."""
    nueva_key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        600_000
    )
    return nueva_key == key_guardada


def password_cumple_politica(password: str) -> bool:
    """Valida que la contraseña tenga >=12 caracteres, 1 mayúscula, 1 minúscula y 1 especial."""
    if len(password) < 12:
        return False
    if not re.search(r'[A-Z]', password):
        return False
    if not re.search(r'[a-z]', password):
        return False
    if not re.search(r'[^A-Za-z0-9]', password):
        return False
    return True


@app.route('/')
def index():
    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Welcome</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Welcome to the Example Application!</h1>
                <p class="lead">This is the home page. Please <a href="/login">login</a>.</p>
            </div>
        </body>
        </html>
    ''')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        # --- CÓDIGO VULNERABLE ANTERIOR (Inyección SQL en el login + hash sin salt) ---
        # conn = get_db_connection()
        # if "' OR '" in password:
        #     query = "SELECT * FROM users WHERE username = '{}' AND password = '{}'".format(
        #         username, password)
        #     user = conn.execute(query).fetchone()
        # else:
        #     query = "SELECT * FROM users WHERE username = ? AND password = ?"
        #     hashed_password = hash_password(password)
        #     user = conn.execute(query, (username, hashed_password)).fetchone()

        user = None
        if username and password_cumple_politica(password):
            conn = None
            try:
                conn = get_db_connection()
                query = "SELECT id, username, salt, password, role FROM users WHERE username = ?"
                registro = conn.execute(query, (username,)).fetchone()
                if registro and verificar_password(password, registro['salt'], registro['password']):
                    user = registro
            except sqlite3.Error as err:
                app.logger.error(f"Error en login al consultar la BD: {err}")
            finally:
                if conn is not None:
                    conn.close()

        if user:
            session['user_id'] = user['id']
            session['role'] = user['role']
            return redirect(url_for('dashboard'))
        else:
            return render_template_string('''
                <!doctype html>
                <html lang="en">
                <head>
                    <meta charset="utf-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
                    <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
                    <title>Login</title>
                </head>
                <body>
                    <div class="container">
                        <h1 class="mt-5">Login</h1>
                        <div class="alert alert-danger" role="alert">Invalid credentials!</div>
                        <form method="post">
                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                            <div class="form-group">
                                <label for="username">Username</label>
                                <input type="text" class="form-control" id="username" name="username">
                            </div>
                            <div class="form-group">
                                <label for="password">Password</label>
                                <input type="password" class="form-control" id="password" name="password">
                            </div>
                            <button type="submit" class="btn btn-primary">Login</button>
                        </form>
                    </div>
                </body>
                </html>
            ''')
    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Login</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Login</h1>
                <form method="post">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <div class="form-group">
                        <label for="username">Username</label>
                        <input type="text" class="form-control" id="username" name="username">
                    </div>
                    <div class="form-group">
                        <label for="password">Password</label>
                        <input type="password" class="form-control" id="password" name="password">
                    </div>
                    <button type="submit" class="btn btn-primary">Login</button>
                </form>
            </div>
        </body>
        </html>
    ''')


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']
    comments = []
    conn = None
    try:
        conn = get_db_connection()
        comments = conn.execute(
            "SELECT comment FROM comments WHERE user_id = ?", (user_id,)).fetchall()
    except sqlite3.Error as err:
        app.logger.error(f"Error al cargar comentarios en dashboard: {err}")
    finally:
        if conn is not None:
            conn.close()

    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Dashboard</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Welcome, user {{ user_id }}!</h1>
                <form action="/submit_comment" method="post">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <div class="form-group">
                        <label for="comment">Comment</label>
                        <textarea class="form-control" id="comment" name="comment" rows="3"></textarea>
                    </div>
                    <button type="submit" class="btn btn-primary">Submit Comment</button>
                </form>
                <h2 class="mt-5">Your Comments</h2>
                <ul class="list-group">
                    {% for comment in comments %}
                        <li class="list-group-item">{{ comment['comment'] }}</li>
                    {% endfor %}
                </ul>
            </div>
        </body>
        </html>
    ''', user_id=user_id, comments=comments)


@app.route('/submit_comment', methods=['POST'])
def submit_comment():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    # --- CÓDIGO VULNERABLE ANTERIOR (Sin sanitizar entrada XSS y sin protección CSRF) ---
    # comment = request.form['comment']
    # user_id = session['user_id']
    # conn = get_db_connection()
    # conn.execute(
    #     "INSERT INTO comments (user_id, comment) VALUES (?, ?)", (user_id, comment))
    # conn.commit()
    # conn.close()

    raw_comment = request.form.get('comment', '').strip()
    comment = html.escape(raw_comment, quote=True)
    user_id = session['user_id']

    conn = None
    try:
        conn = get_db_connection()
        with conn:
            conn.execute(
                "INSERT INTO comments (user_id, comment) VALUES (?, ?)", (user_id, comment))
    except sqlite3.Error as err:
        app.logger.error(f"Error al guardar comentario: {err}")
    finally:
        if conn is not None:
            conn.close()

    return redirect(url_for('dashboard'))


@app.route('/admin')
def admin():
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))

    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Admin Panel</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Welcome to the admin panel!</h1>
            </div>
        </body>
        </html>
    ''')


if __name__ == '__main__':
    # --- CÓDIGO VULNERABLE ANTERIOR (Modo debug activo) ---
    # app.run(debug=True)
    app.run(debug=False)
