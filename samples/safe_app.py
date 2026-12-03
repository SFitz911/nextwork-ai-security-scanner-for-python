import hashlib
import os
import sqlite3
import subprocess


def get_user(db, username):
    return db.execute("SELECT * FROM users WHERE name = ?", (username,)).fetchone()


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    return salt, hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def ping(host):
    return subprocess.run(["ping", "-c", "1", host], capture_output=True)
