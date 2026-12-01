# Conseil de classe — application Flask

L’application web est dans `app.py`. Les pages, styles et tests sont dans `templates/`, `static/` et `tests/`. La base SQLite et le CSV d’accès sont stockés hors du dossier servi par Flask.

## Données importées

`data/students.json` contient les 29 bilans et conseils transmis dans la conversation. « Yanis Seabra » est également cité comme représentant, mais aucune appréciation ni aucun conseil ne lui sont associés dans le texte ; il est inclus avec ces deux champs vides. Le `students.json` et le DOCX originaux n’étaient pas présents dans le dossier, donc la liste ne peut pas être contrôlée par rapport à ces fichiers d’origine.

## PythonAnywhere

1. Téléversez le projet dans `/home/VOTRE_NOM/site` (remplacez `VOTRE_NOM` par votre identifiant PythonAnywhere), puis ouvrez une console Bash. Comme `data/students.json` contient des données d’élèves et est ignoré par Git, téléversez aussi ce fichier séparément dans le dossier `data/` :

   ```bash
   mkdir -p /home/VOTRE_NOM/site-data
   cd /home/VOTRE_NOM/site
   python3.11 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. Créez deux secrets et gardez-les dans un endroit privé :

   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

   Ne perdez pas la clé Fernet et ne la faites pas tourner après la création des comptes : elle sert à déchiffrer les mots de passe élèves.

3. Initialisez la base et générez le CSV privé. Remplacez `VOTRE_CLE_FERNET` par la deuxième valeur obtenue :

   ```bash
   cd /home/VOTRE_NOM/site
   source .venv/bin/activate
   export DATABASE_PATH=/home/VOTRE_NOM/site-data/conseil.sqlite3
   export FLASK_INSTANCE_PATH=/home/VOTRE_NOM/site-data/instance
   export STUDENT_PASSWORD_KEY='VOTRE_CLE_FERNET'
   export ADMIN_USERNAME='ADMIN68'
   export ADMIN_INITIAL_PASSWORD='6552.6552'
   python init_db.py --credentials /home/VOTRE_NOM/site-data/acces_eleves.csv
   ```

   L’import peut être relancé : il met à jour les bilans et conseils correspondants sans recréer les comptes ni changer leurs mots de passe. Il ne supprime pas les comptes absents du JSON. Au premier lancement, le compte administrateur est créé avec les accès ci-dessus ; changez immédiatement son mot de passe dans `/admin`.

4. Dans **Web** sur PythonAnywhere, créez une application Flask manuelle sous Python 3.11 et définissez le virtualenv sur `/home/VOTRE_NOM/site/.venv`. Ouvrez le fichier WSGI indiqué dans l’onglet, remplacez son contenu par celui de `pythonanywhere_wsgi.py`, et remplacez `VOTRE_NOM`, `VOTRE_SECRET_FLASK` (la première valeur secrète générée) et `VOTRE_CLE_FERNET`.

5. Activez **Force HTTPS** dans **Web** et cliquez **Reload**. La page de connexion est à `/`, le tableau de bord administrateur à `/admin`. L’export des accès est disponible uniquement à un administrateur connecté. Le fichier CSV généré dans `site-data` contient des mots de passe en clair : gardez-le privé.

## Lancement local (PowerShell)

Depuis le dossier du projet :

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
if (-not (Test-Path .env)) {
  $env:STUDENT_PASSWORD_KEY = (py -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
  $env:FLASK_SECRET_KEY = (py -c "import secrets; print(secrets.token_hex(32))")
  @("STUDENT_PASSWORD_KEY=$env:STUDENT_PASSWORD_KEY", "FLASK_SECRET_KEY=$env:FLASK_SECRET_KEY", "SESSION_COOKIE_SECURE=0") | Set-Content -Encoding ascii .env
}
$env:ADMIN_USERNAME = "ADMIN68"
$env:ADMIN_INITIAL_PASSWORD = "6552.6552"
py init_db.py
py -m flask --app app run
```

Le bloc génère `.env` uniquement s’il n’existe pas ; ne régénérez pas ses clés sur une base déjà initialisée. Le serveur local est à `http://127.0.0.1:5000`. Le fichier `.env` conserve les clés nécessaires entre les redémarrages et est exclu de Git. Le CSV local est créé dans `private/acces_eleves.csv`.

## Tests

```powershell
py -m unittest discover -s tests -v
```
