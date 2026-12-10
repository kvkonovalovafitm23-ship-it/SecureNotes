
import os
import sqlite3
from functools import wraps

from flask import (
    Flask, render_template_string, request,
    redirect, url_for, session, flash, g
)
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

@app.after_request
def add_security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "media-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    return response


app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY environment variable is required")

app.config["DATABASE"] = "secure_notes.db"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

csrf = CSRFProtect(app)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
            ON DELETE CASCADE
        )
    """)
    db.commit()


def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            flash("Спочатку увійдіть в акаунт.")
            return redirect(url_for("login"))
        return view(**kwargs)
    return wrapped_view


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("notes"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3 or len(password) < 8:
            flash("Логін має містити від 3 символів, пароль — від 8.")
            return redirect(url_for("register"))

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash(password))
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("Такий користувач уже існує.")
            return redirect(url_for("register"))

        flash("Реєстрація успішна. Увійдіть у систему.")
        return redirect(url_for("login"))

    return render_template_string("""
        <h1>Реєстрація Secure Notes</h1>
        <form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input name="username" placeholder="Логін" required>
            <input name="password" type="password" placeholder="Пароль" required>
            <button>Зареєструватися</button>
        </form>
        <a href="{{ url_for('login') }}">Увійти</a>
        {% for message in get_flashed_messages() %}
            <p>{{ message }}</p>
        {% endfor %}
    """)


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("notes"))

        flash("Неправильний логін або пароль.")

    return render_template_string("""
        <h1>Вхід у Secure Notes</h1>
        <form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input name="username" placeholder="Логін" required>
            <input name="password" type="password" placeholder="Пароль" required>
            <button>Увійти</button>
        </form>
        <a href="{{ url_for('register') }}">Реєстрація</a>
        {% for message in get_flashed_messages() %}
            <p>{{ message }}</p>
        {% endfor %}
    """)


@app.route("/notes", methods=["GET", "POST"])
@login_required
def notes():
    db = get_db()

    if request.method == "POST":
        content = request.form.get("content", "").strip()
        if content:
            db.execute(
                "INSERT INTO notes (user_id, content) VALUES (?, ?)",
                (session["user_id"], content)
            )
            db.commit()
        return redirect(url_for("notes"))

    user_notes = db.execute(
        "SELECT id, content FROM notes WHERE user_id = ?",
        (session["user_id"],)
    ).fetchall()

    return render_template_string("""
        <h1>Мої приватні нотатки</h1>
        <p>Користувач: {{ session['username'] }}</p>
        <form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <textarea name="content" placeholder="Нова нотатка" required></textarea>
            <button>Додати</button>
        </form>
        <ul>
        {% for note in notes %}
            <li>{{ note['content'] }}</li>
        {% endfor %}
        </ul>
        <a href="{{ url_for('logout') }}">Вийти</a>
    """, notes=user_notes)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


with app.app_context():
    init_db()


if __name__ == "__main__":
    app.run(debug=False)
