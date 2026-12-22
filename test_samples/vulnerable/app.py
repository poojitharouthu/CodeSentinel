import hashlib
import subprocess

import requests

API_KEY = "example-placeholder-secret"
DB_PASSWORD = "Xk93!mPq72zLw0Rt81vB"


def execute(user_input):
    return eval(user_input)


def run_command(command):
    subprocess.call(command, shell=True)


def fetch(url):
    return requests.get(url, verify=False)


def find_user(cursor, name):
    query = f"SELECT * FROM users WHERE name = '{name}'"
    cursor.execute(query)


def digest(data):
    return hashlib.md5(data).hexdigest()