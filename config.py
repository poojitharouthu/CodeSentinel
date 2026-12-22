import os


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-in-production")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024          # 10 MB upload cap
    ALLOWED_EXTENSIONS = {".py", ".zip"}
    MAX_FILES = 500
    MAX_FILE_BYTES = 1 * 1024 * 1024               # 1 MB per file
    MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024      # zip-bomb guard
    SCANNER_TIMEOUT = 120                          # seconds per external tool
    IGNORE_DIRS = {
        ".git", "venv", ".venv", "env", "__pycache__", "node_modules", ".idea",
        ".vscode", "site-packages", "build", "dist", ".mypy_cache", ".pytest_cache",
    }