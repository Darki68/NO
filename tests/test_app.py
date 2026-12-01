import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import Fernet
from werkzeug.security import check_password_hash

import app as site
from init_db import initialize_database


class SiteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        os.environ["STUDENT_PASSWORD_KEY"] = Fernet.generate_key().decode("ascii")
        os.environ["ADMIN_USERNAME"] = "TEST_ADMIN"
        os.environ["ADMIN_INITIAL_PASSWORD"] = "test-admin-password-123"
        site.app.config.update(
            TESTING=True,
            DATABASE_PATH=str(self.root / "test.sqlite3"),
            STUDENTS_FILE=str(self.root / "students.json"),
            SESSION_COOKIE_SECURE=False,
        )
        self.records = [
            {"name": "ÉLÈVE A", "appreciation": "Bilan A", "advice": "Conseil A"},
            {"name": "ÉLÈVE B", "appreciation": "Bilan B", "advice": "Conseil B"},
        ]
        (self.root / "students.json").write_text(
            json.dumps(self.records, ensure_ascii=False), encoding="utf-8"
        )
        initialize_database(self.root / "students.json", self.root / "access.csv")
        self.client = site.app.test_client()

    def tearDown(self):
        self.temp.cleanup()
        os.environ.pop("STUDENT_PASSWORD_KEY", None)
        os.environ.pop("ADMIN_USERNAME", None)
        os.environ.pop("ADMIN_INITIAL_PASSWORD", None)

    def token(self):
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as sess:
            return sess["_csrf_token"]

    def login(self, username, password):
        response = self.client.post(
            "/login",
            data={"csrf_token": self.token(), "username": username, "password": password},
            follow_redirects=True,
        )
        return response

    def student_credentials(self):
        with site.app.app_context():
            rows = site.get_db().execute(
                "SELECT username, password_encrypted FROM accounts WHERE role = 'student' ORDER BY name"
            ).fetchall()
            return [
                (row["username"], site.decrypt_password(row["password_encrypted"])) for row in rows
            ]

    def test_admin_login_and_student_credentials_are_hashed_and_unique(self):
        response = self.login("TEST_ADMIN", "test-admin-password-123")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Gestion des élèves", response.get_data(as_text=True))
        credentials = self.student_credentials()
        self.assertEqual(len(credentials), 2)
        self.assertEqual(len({username for username, _password in credentials}), 2)
        with site.app.app_context():
            admin = site.get_db().execute(
                "SELECT password_hash FROM accounts WHERE role = 'admin'"
            ).fetchone()
            self.assertTrue(check_password_hash(admin["password_hash"], "test-admin-password-123"))
            rows = site.get_db().execute(
                "SELECT password_hash FROM accounts WHERE role = 'student'"
            ).fetchall()
            self.assertTrue(all(check_password_hash(row["password_hash"], password)
                                for row, (_username, password) in zip(rows, credentials)))

    def test_students_cannot_read_each_others_information(self):
        username_a, password_a = self.student_credentials()[0]
        response = self.login(username_a, password_a)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Bilan A", response.data)
        self.assertNotIn(b"Bilan B", response.data)
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_admin_can_update_appreciation_and_advice_and_csv(self):
        self.login("TEST_ADMIN", "test-admin-password-123")
        with site.app.app_context():
            student_id = site.get_db().execute(
                "SELECT id FROM accounts WHERE name = 'ÉLÈVE A'"
            ).fetchone()["id"]
        response = self.client.post(
            f"/admin/students/{student_id}/update",
            data={
                "csrf_token": self.token(),
                "name": "ÉLÈVE A",
                "appreciation": "Bilan modifié",
                "advice": "Conseil modifié",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with site.app.app_context():
            row = site.get_db().execute(
                "SELECT appreciation, advice FROM accounts WHERE id = ?", (student_id,)
            ).fetchone()
            self.assertEqual(row["appreciation"], "Bilan modifié")
            self.assertEqual(row["advice"], "Conseil modifié")
        csv_response = self.client.get("/admin/export.csv")
        self.assertEqual(csv_response.status_code, 200)
        self.assertIn(b"Identifiant", csv_response.data)
        self.assertIn(b"ELV-", csv_response.data)

    def test_password_reset_preserves_student_identifier(self):
        self.login("TEST_ADMIN", "test-admin-password-123")
        with site.app.app_context():
            student = site.get_db().execute(
                "SELECT id, username FROM accounts WHERE role = 'student' ORDER BY name LIMIT 1"
            ).fetchone()
            old_username = student["username"]
        response = self.client.post(
            f"/admin/students/{student['id']}/reset-password",
            data={"csrf_token": self.token()},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with site.app.app_context():
            updated = site.get_db().execute(
                "SELECT username, password_hash, password_encrypted FROM accounts WHERE id = ?",
                (student["id"],),
            ).fetchone()
            self.assertEqual(updated["username"], old_username)
            self.assertNotEqual(
                site.decrypt_password(updated["password_encrypted"]), "test-admin-password-123"
            )
            self.assertTrue(
                check_password_hash(
                    updated["password_hash"], site.decrypt_password(updated["password_encrypted"])
                )
            )

    def test_admin_can_create_and_delete_a_student(self):
        self.login("TEST_ADMIN", "test-admin-password-123")
        response = self.client.post(
            "/admin/students/add",
            data={
                "csrf_token": self.token(),
                "name": "Nouvel élève",
                "appreciation": "Bilan",
                "advice": "Conseil",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        with site.app.app_context():
            student = site.get_db().execute(
                "SELECT id, username, password_encrypted FROM accounts WHERE name = 'Nouvel élève'"
            ).fetchone()
        self.assertIsNotNone(student)
        with self.client.session_transaction() as state:
            self.assertEqual(state.get("one_time_student_id"), student["id"])
            self.assertNotIn("one_time_credentials", state)
        response = self.client.get("/admin")
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            site.decrypt_password(student["password_encrypted"]).encode("ascii"), response.data
        )
        response = self.client.post(
            f"/admin/students/{student['id']}/delete",
            data={"csrf_token": self.token()},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with site.app.app_context():
            self.assertIsNone(
                site.get_db().execute(
                    "SELECT id FROM accounts WHERE id = ?", (student["id"],)
                ).fetchone()
            )

    def test_admin_can_change_password(self):
        self.login("TEST_ADMIN", "test-admin-password-123")
        response = self.client.post(
            "/admin/change-password",
            data={
                "csrf_token": self.token(),
                "old_password": "test-admin-password-123",
                "new_password": "new-strong-admin-password",
                "confirm_password": "new-strong-admin-password",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with site.app.app_context():
            password_hash = site.get_db().execute(
                "SELECT password_hash FROM accounts WHERE role = 'admin'"
            ).fetchone()["password_hash"]
        self.assertTrue(check_password_hash(password_hash, "new-strong-admin-password"))

    def test_csrf_is_required_and_mobile_styles_are_present(self):
        self.assertEqual(self.client.post("/login", data={"username": "x", "password": "y"}).status_code, 400)
        css = (Path(__file__).resolve().parents[1] / "static" / "style.css").read_text(encoding="utf-8")
        self.assertIn("@media (max-width: 640px)", css)

    def test_reimport_updates_remarks_without_changing_student_credentials(self):
        original = self.student_credentials()
        self.records[0]["appreciation"] = "Import actualisé"
        (self.root / "students.json").write_text(
            json.dumps(self.records, ensure_ascii=False), encoding="utf-8"
        )
        initialize_database(self.root / "students.json", self.root / "access.csv")
        self.assertEqual(original, self.student_credentials())
        with site.app.app_context():
            row = site.get_db().execute(
                "SELECT appreciation FROM accounts WHERE name = 'ÉLÈVE A'"
            ).fetchone()
        self.assertEqual(row["appreciation"], "Import actualisé")


if __name__ == "__main__":
    unittest.main()
