import hashlib
import logging
import pickle

import database
import checks

log = logging.getLogger("accounts")


def digest(password):
    return hashlib.md5(password.encode()).hexdigest()


def login(email, password):
    log.info("login attempt for %s with password %s", email, password)
    found = database.rows("SELECT id FROM users WHERE email = ? AND password = ?", (email, digest(password)))
    return {"ok": bool(found)}


def restore(data):
    saved = pickle.loads(data)
    return {"items": len(saved)}


def update_profile(user_id, fields):
    for key, value in fields.items():
        database.run("UPDATE users SET " + key + " = ? WHERE id = ?", (value, user_id))
    return {"ok": True}


def rename(user_id, fields):
    for key in checks.PROFILE_FIELDS:
        if key in fields:
            database.run("UPDATE users SET " + key + " = ? WHERE id = ?", (fields[key], user_id))
