import argparse
import csv
import json
import os
import sqlite3
import sys
from pathlib import Path

from werkzeug.security import generate_password_hash

from app import app, create_account, decrypt_password, get_db


SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    password_encrypted TEXT,
    role TEXT NOT NULL CHECK (role IN ('admin', 'student')),
    name TEXT NOT NULL,
    appreciation TEXT NOT NULL DEFAULT '',
    advice TEXT NOT NULL DEFAULT '',
    CHECK (
        (role = 'admin' AND password_encrypted IS NULL)
        OR (role = 'student' AND password_encrypted IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_accounts_role_name ON accounts(role, name);
"""


def read_students(path):
    with Path(path).open("r", encoding="utf-8") as source:
        records = json.load(source)
    if not isinstance(records, list):
        raise ValueError("Le fichier students.json doit contenir une liste JSON.")
    seen = set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Chaque élève doit être un objet JSON.")
        name = record.get("name")
        appreciation = record.get("appreciation")
        advice = record.get("advice")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Chaque élève doit avoir un nom non vide.")
        if not isinstance(appreciation, str) or not isinstance(advice, str):
            raise ValueError(f"Remarque ou conseil invalide pour {name!r}.")
        if name in seen:
            raise ValueError(f"Nom en doublon dans students.json : {name!r}.")
        seen.add(name)
    return records


def write_credentials(path, db):
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_name(output_path.name + ".tmp")
    with temporary_path.open("w", encoding="utf-8-sig", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["Nom", "Identifiant", "Mot de passe"])
        rows = db.execute(
            """SELECT name, username, password_encrypted FROM accounts
               WHERE role = 'student' ORDER BY name COLLATE NOCASE, id"""
        ).fetchall()
        for row in rows:
            writer.writerow([row["name"], row["username"], decrypt_password(row["password_encrypted"])])
    os.replace(temporary_path, output_path)
    try:
        output_path.chmod(0o600)
    except OSError:
        pass
    return output_path


def initialize_database(students_path=None, credentials_path=None):
    admin_username = os.environ.get("ADMIN_USERNAME")
    initial_admin_password = os.environ.get("ADMIN_INITIAL_PASSWORD")
    if not admin_username or not initial_admin_password:
        raise RuntimeError(
            "Définissez ADMIN_USERNAME et ADMIN_INITIAL_PASSWORD pour créer le compte administrateur initial."
        )
    students_path = students_path or app.config["STUDENTS_FILE"]
    credentials_path = credentials_path or Path(app.instance_path).parent / "private" / "acces_eleves.csv"
    records = read_students(students_path)

    with app.app_context():
        db = get_db()
        db.executescript(SCHEMA)
        admin = db.execute(
            "SELECT id FROM accounts WHERE role = 'admin' AND username = ? COLLATE NOCASE",
            (admin_username,),
        ).fetchone()
        if admin is None:
            existing_admin = db.execute(
                "SELECT id FROM accounts WHERE role = 'admin' LIMIT 1"
            ).fetchone()
            if existing_admin:
                raise RuntimeError("Un compte administrateur existe déjà sous un autre identifiant.")
            db.execute(
                """INSERT INTO accounts
                   (username, password_hash, password_encrypted, role, name)
                   VALUES (?, ?, NULL, 'admin', 'Administrateur')""",
                (
                    admin_username,
                    generate_password_hash(initial_admin_password, method="scrypt:32768:8:1"),
                ),
            )

        for record in records:
            existing = db.execute(
                "SELECT id FROM accounts WHERE role = 'student' AND name = ?",
                (record["name"],),
            ).fetchone()
            if existing:
                db.execute(
                    "UPDATE accounts SET appreciation = ?, advice = ? WHERE id = ?",
                    (record["appreciation"], record["advice"], existing["id"]),
                )
            else:
                create_account(db, record["name"], record["appreciation"], record["advice"])
        db.commit()
        output_path = write_credentials(credentials_path, db)
        count = db.execute(
            "SELECT COUNT(*) FROM accounts WHERE role = 'student'"
        ).fetchone()[0]
        print(f"Base vérifiée : {count} compte(s) élève. Accès exportés dans {output_path}.")
        return count


def main():
    parser = argparse.ArgumentParser(description="Initialise sans supprimer la base SQLite existante.")
    parser.add_argument("--students", help="Chemin du fichier JSON (par défaut : data/students.json).")
    parser.add_argument("--credentials", help="Chemin privé du CSV des accès.")
    args = parser.parse_args()
    try:
        initialize_database(args.students, args.credentials)
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as error:
        print(f"Erreur d’initialisation : {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
