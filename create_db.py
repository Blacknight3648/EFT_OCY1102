import hashlib
import os
import re
import sqlite3
from pathlib import Path


def cargar_env(ruta_env: str = '.env') -> None:
    """Carga variables desde un archivo .env si existe sin sobrescribir el entorno."""
    env_path = Path(ruta_env)
    if not env_path.is_file():
        return
    for linea in env_path.read_text(encoding='utf-8').splitlines():
        linea = linea.strip()
        if not linea or linea.startswith('#') or '=' not in linea:
            continue
        clave, valor = linea.split('=', 1)
        os.environ.setdefault(clave.strip(), valor.strip())


def validar_password_segura(password: str) -> None:
    """Valida que la contraseña cumpla: >=12 caracteres, 1 mayúscula, 1 minúscula y 1 especial."""
    if len(password) < 12:
        raise ValueError("La contraseña debe tener al menos 12 caracteres.")
    if not re.search(r'[A-Z]', password):
        raise ValueError("La contraseña debe incluir al menos una letra mayúscula.")
    if not re.search(r'[a-z]', password):
        raise ValueError("La contraseña debe incluir al menos una letra minúscula.")
    if not re.search(r'[^A-Za-z0-9]', password):
        raise ValueError("La contraseña debe incluir al menos un carácter especial.")


# --- CÓDIGO VULNERABLE ANTERIOR (Hash débil sin salt) ---
# def hash_password(password):
#     return hashlib.sha256(password.encode()).hexdigest()


def hashear_password(password: str) -> tuple[bytes, bytes]:
    """Genera salt aleatoria de 16 bytes y deriva la clave con PBKDF2-HMAC-SHA256."""
    salt = os.urandom(16)  # Salt aleatoria de 16 bytes
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        600_000  # Número de iteraciones recomendadas por OWASP
    )
    return salt, key


def verificar_password(password: str, salt: bytes, key_guardada: bytes) -> bool:
    """Verifica una contraseña contra su salt y clave derivada almacenadas."""
    nueva_key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        600_000
    )
    return nueva_key == key_guardada


def inicializar_bd(db_path: str = 'example.db') -> None:
    """Crea la base de datos, tablas con restricciones y usuarios iniciales de forma segura."""
    cargar_env()

    admin_password = os.environ.get('ADMIN_PASSWORD', '')
    user_password = os.environ.get('USER_PASSWORD', '')

    validar_password_segura(admin_password)
    validar_password_segura(user_password)

    admin_salt, admin_key = hashear_password(admin_password)
    user_salt, user_key = hashear_password(user_password)

    # --- CÓDIGO VULNERABLE ANTERIOR (Sin manejo de errores, sin restricciones y credenciales débiles) ---
    # conn = sqlite3.connect('example.db')
    # c = conn.cursor()
    # c.execute('''
    #     CREATE TABLE users (
    #         id INTEGER PRIMARY KEY AUTOINCREMENT,
    #         username TEXT NOT NULL,
    #         password TEXT NOT NULL,
    #         role TEXT NOT NULL
    #     )
    # ''')
    # c.execute('''
    #     INSERT INTO users (username, password, role) VALUES
    #     ('admin', ?, 'admin'),
    #     ('user', ?, 'user')
    # ''', (hash_password('password'), hash_password('password')))
    # c.execute('''
    #     CREATE TABLE comments (
    #         id INTEGER PRIMARY KEY AUTOINCREMENT,
    #         user_id INTEGER NOT NULL,
    #         comment TEXT NOT NULL,
    #         FOREIGN KEY (user_id) REFERENCES users (id)
    #     )
    # ''')
    # conn.commit()
    # conn.close()

    conn = None
    try:
        conn = sqlite3.connect(db_path)
        with conn:
            c = conn.cursor()
            c.execute('PRAGMA foreign_keys = ON;')

            c.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    salt BLOB NOT NULL,
                    password BLOB NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('admin', 'user'))
                )
            ''')

            c.execute('''
                INSERT OR IGNORE INTO users (username, salt, password, role) VALUES
                ('admin', ?, ?, 'admin'),
                ('user', ?, ?, 'user')
            ''', (admin_salt, admin_key, user_salt, user_key))

            c.execute('''
                CREATE TABLE IF NOT EXISTS comments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    comment TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
                )
            ''')

        print("Base de datos y tablas inicializadas con éxito.")
    except sqlite3.Error as err:
        print(f"Error de base de datos al inicializar '{db_path}': {err}")
    finally:
        if conn is not None:
            conn.close()


if __name__ == '__main__':
    inicializar_bd()
