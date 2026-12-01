import os
import sys

project_home = "/home/VOTRE_NOM/site"
sys.path.insert(0, project_home)

os.environ["DATABASE_PATH"] = "/home/VOTRE_NOM/site-data/conseil.sqlite3"
os.environ["FLASK_INSTANCE_PATH"] = "/home/VOTRE_NOM/site-data/instance"
os.environ["FLASK_SECRET_KEY"] = "VOTRE_SECRET_FLASK"
os.environ["STUDENT_PASSWORD_KEY"] = "VOTRE_CLE_FERNET"
os.environ["SESSION_COOKIE_SECURE"] = "1"

from app import app as application
