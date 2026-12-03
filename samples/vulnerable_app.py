import hashlib
import sqlite3
import subprocess


def get_user(db, username):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + username + "'")
    return cur.fetchone()


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def ping(host):
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)


API_KEY = "demo-hardcoded-key-123"
