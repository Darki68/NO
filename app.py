import csv
import io
import os
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
app = Flask(__name__, instance_path=os.environ.get("FLASK_INSTANCE_PATH", str(BASE_DIR / "instance")))
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32),
    DATABASE_PATH=os.environ.get("DATABASE_PATH", str(Path(app.instance_path) / "conseil.sqlite3")),
    STUDENTS_FILE=os.environ.get("STUDENTS_FILE", str(BASE_DIR / "data" / "students.json")),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
)


def get_db():
    if "db" not in g:
        db_path = app.config["DATABASE_PATH"]
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(db_path)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def password_cipher():
    key = os.environ.get("STUDENT_PASSWORD_KEY")
    if not key:
        raise RuntimeError("La variable STUDENT_PASSWORD_KEY doit contenir une clé Fernet persistante.")
    return Fernet(key.encode("ascii"))


def encrypt_password(password):
    return password_cipher().encrypt(password.encode("utf-8")).decode("ascii")


def decrypt_password(encrypted):
    return password_cipher().decrypt(encrypted.encode("ascii")).decode("utf-8")


def generate_student_password():
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    return "".join(secrets.choice(alphabet) for _ in range(16))


def generate_student_credentials(db):
    while True:
        username = "ELV-" + secrets.token_hex(5).upper()
        exists = db.execute("SELECT 1 FROM accounts WHERE username = ?", (username,)).fetchone()
        if not exists:
            break
    return username, generate_student_password()


def create_account(db, name, appreciation="", advice=""):
    username, password = generate_student_credentials(db)
    cursor = db.execute(
        """INSERT INTO accounts
           (username, password_hash, password_encrypted, role, name, appreciation, advice)
           VALUES (?, ?, ?, 'student', ?, ?, ?)""",
        (
            username,
            generate_password_hash(password, method="scrypt:32768:8:1"),
            encrypt_password(password),
            name,
            appreciation,
            advice,
        ),
    )
    return cursor.lastrowid, username, password


def csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": csrf_token, "decrypt_password": decrypt_password}


@app.before_request
def protect_post_requests():
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        expected = session.get("_csrf_token", "")
        if not expected or not secrets.compare_digest(supplied, expected):
            abort(400, description="Jeton CSRF invalide ou expiré. Rechargez la page.")


def current_account():
    account_id = session.get("account_id")
    if not account_id:
        return None
    return get_db().execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()


def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            account = current_account()
            if account is None:
                return redirect(url_for("login"))
            if role and account["role"] != role:
                abort(403)
            g.account = account
            return view(*args, **kwargs)

        return wrapped

    return decorator


@app.route("/", methods=["GET"])
def index():
    account = current_account()
    if account is None:
        return redirect(url_for("login"))
    if account["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("student_dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        account = get_db().execute(
            "SELECT * FROM accounts WHERE username = ? COLLATE NOCASE", (username,)
        ).fetchone()
        if account and check_password_hash(account["password_hash"], password):
            session.clear()
            session["account_id"] = account["id"]
            session.permanent = True
            return redirect(url_for("admin_dashboard" if account["role"] == "admin" else "student_dashboard"))
        flash("Identifiant ou mot de passe incorrect.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required()
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/student")
@login_required("student")
def student_dashboard():
    return render_template("student.html", student=g.account)


@app.get("/admin")
@login_required("admin")
def admin_dashboard():
    query = request.args.get("q", "").strip()
    if query:
        students = get_db().execute(
            """SELECT * FROM accounts WHERE role = 'student' AND name LIKE ?
               ORDER BY name COLLATE NOCASE, id""",
            (f"%{query}%",),
        ).fetchall()
    else:
        students = get_db().execute(
            "SELECT * FROM accounts WHERE role = 'student' ORDER BY name COLLATE NOCASE, id"
        ).fetchall()
    one_time_student_id = session.pop("one_time_student_id", None)
    credentials = None
    if one_time_student_id:
        created_student = get_db().execute(
            """SELECT id, name, username, password_encrypted FROM accounts
               WHERE id = ? AND role = 'student'""",
            (one_time_student_id,),
        ).fetchone()
        if created_student:
            credentials = {
                "name": created_student["name"],
                "username": created_student["username"],
                "password": decrypt_password(created_student["password_encrypted"]),
            }
    return render_template(
        "admin.html",
        students=students,
        query=query,
        credentials=credentials,
        admin=g.account,
    )


@app.post("/admin/students/add")
@login_required("admin")
def add_student():
    name = request.form.get("name", "").strip()
    if not name:
        flash("Le nom de l’élève est obligatoire.", "error")
        return redirect(url_for("admin_dashboard"))
    db = get_db()
    if db.execute(
        "SELECT 1 FROM accounts WHERE role = 'student' AND name = ? COLLATE NOCASE", (name,)
    ).fetchone():
        flash("Un élève portant ce nom existe déjà.", "error")
        return redirect(url_for("admin_dashboard"))
    student_id, _username, _password = create_account(
        db,
        name,
        request.form.get("appreciation", "").strip(),
        request.form.get("advice", "").strip(),
    )
    db.commit()
    session["one_time_student_id"] = student_id
    flash("Élève ajouté.", "success")
    return redirect(url_for("admin_dashboard"))


@app.post("/admin/students/<int:student_id>/update")
@login_required("admin")
def update_student(student_id):
    name = request.form.get("name", "").strip()
    appreciation = request.form.get("appreciation", "").strip()
    advice = request.form.get("advice", "").strip()
    if not name:
        flash("Le nom de l’élève est obligatoire.", "error")
        return redirect(url_for("admin_dashboard"))
    db = get_db()
    student = db.execute(
        "SELECT id FROM accounts WHERE id = ? AND role = 'student'", (student_id,)
    ).fetchone()
    if student is None:
        abort(404)
    duplicate = db.execute(
        "SELECT 1 FROM accounts WHERE role = 'student' AND name = ? COLLATE NOCASE AND id != ?",
        (name, student_id),
    ).fetchone()
    if duplicate:
        flash("Un autre élève porte déjà ce nom.", "error")
        return redirect(url_for("admin_dashboard"))
    db.execute(
        "UPDATE accounts SET name = ?, appreciation = ?, advice = ? WHERE id = ?",
        (name, appreciation, advice, student_id),
    )
    db.commit()
    flash("Les informations de l’élève ont été enregistrées.", "success")
    return redirect(url_for("admin_dashboard"))


@app.post("/admin/students/<int:student_id>/reset-password")
@login_required("admin")
def reset_student_password(student_id):
    db = get_db()
    student = db.execute(
        "SELECT id, name, username FROM accounts WHERE id = ? AND role = 'student'", (student_id,)
    ).fetchone()
    if student is None:
        abort(404)
    password = generate_student_password()
    db.execute(
        "UPDATE accounts SET password_hash = ?, password_encrypted = ? WHERE id = ?",
        (
            generate_password_hash(password, method="scrypt:32768:8:1"),
            encrypt_password(password),
            student_id,
        ),
    )
    db.commit()
    session["one_time_student_id"] = student_id
    flash("Mot de passe réinitialisé.", "success")
    return redirect(url_for("admin_dashboard"))


@app.post("/admin/students/<int:student_id>/delete")
@login_required("admin")
def delete_student(student_id):
    db = get_db()
    cursor = db.execute(
        "DELETE FROM accounts WHERE id = ? AND role = 'student'", (student_id,)
    )
    if cursor.rowcount == 0:
        abort(404)
    db.commit()
    flash("Compte élève supprimé.", "success")
    return redirect(url_for("admin_dashboard"))


@app.post("/admin/change-password")
@login_required("admin")
def change_admin_password():
    old_password = request.form.get("old_password", "")
    new_password = request.form.get("new_password", "")
    confirmation = request.form.get("confirm_password", "")
    if not check_password_hash(g.account["password_hash"], old_password):
        flash("Le mot de passe actuel est incorrect.", "error")
    elif len(new_password) < 12:
        flash("Choisissez un mot de passe d’au moins 12 caractères.", "error")
    elif new_password != confirmation:
        flash("Les deux nouveaux mots de passe ne correspondent pas.", "error")
    else:
        get_db().execute(
            "UPDATE accounts SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password, method="scrypt:32768:8:1"), g.account["id"]),
        )
        get_db().commit()
        flash("Mot de passe administrateur modifié.", "success")
    return redirect(url_for("admin_dashboard"))


@app.get("/admin/export.csv")
@login_required("admin")
def export_credentials():
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["Nom", "Identifiant", "Mot de passe"])
    students = get_db().execute(
        """SELECT name, username, password_encrypted FROM accounts
           WHERE role = 'student' ORDER BY name COLLATE NOCASE, id"""
    ).fetchall()
    for student in students:
        writer.writerow(
            [student["name"], student["username"], decrypt_password(student["password_encrypted"])]
        )
    response = make_response("\ufeff" + output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = 'attachment; filename="acces_eleves.csv"'
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
    )
    response.headers.setdefault("Cache-Control", "no-store")
    return response


