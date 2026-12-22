import os
import re
import zipfile

from werkzeug.utils import secure_filename

from config import Config

REQ_RE = re.compile(r"^requirements.*\.txt$", re.I)


class UploadError(Exception):
    pass


def _wanted(filename):
    return filename.lower().endswith(".py") or bool(REQ_RE.match(filename))


def _ignored(parts):
    return any(p in Config.IGNORE_DIRS or p.endswith(".egg-info") for p in parts[:-1])


def prepare_project(file_storage, workdir):
    """Save the upload into a temp dir (never executed) and return the project root."""
    filename = secure_filename(file_storage.filename or "")
    ext = os.path.splitext(filename)[1].lower()
    if ext not in Config.ALLOWED_EXTENSIONS:
        raise UploadError("Only .py and .zip files are supported.")

    root = os.path.join(workdir, "project")
    os.makedirs(root)
    if ext == ".py":
        file_storage.save(os.path.join(root, filename))
        return root

    zip_path = os.path.join(workdir, "upload.zip")
    file_storage.save(zip_path)
    _extract_zip_safely(zip_path, root)
    return root


def _extract_zip_safely(zip_path, dest):
    if not zipfile.is_zipfile(zip_path):
        raise UploadError("The file is not a valid ZIP archive.")
    dest_real = os.path.realpath(dest)
    count = 0
    try:
        with zipfile.ZipFile(zip_path) as zf:
            infos = zf.infolist()
            if not infos:
                raise UploadError("The ZIP archive is empty.")
            if len(infos) > Config.MAX_FILES * 10:
                raise UploadError("The archive contains too many entries.")
            if sum(i.file_size for i in infos) > Config.MAX_UNCOMPRESSED_BYTES:
                raise UploadError("The archive expands to too much data (possible zip bomb).")

            for info in infos:
                if info.is_dir():
                    continue
                if (info.external_attr >> 16) & 0o170000 == 0o120000:   # symlink
                    continue
                name = info.filename.replace("\\", "/")
                parts = [p for p in name.split("/") if p not in ("", ".")]
                if not parts or ".." in parts or name.startswith("/") or (len(name) > 1 and name[1] == ":"):
                    raise UploadError("The archive contains unsafe file paths.")
                if _ignored(parts) or not _wanted(parts[-1]):
                    continue
                if info.file_size > Config.MAX_FILE_BYTES:
                    continue

                target = os.path.realpath(os.path.join(dest, *parts))
                if not target.startswith(dest_real + os.sep):
                    raise UploadError("The archive contains unsafe file paths.")
                count += 1
                if count > Config.MAX_FILES:
                    raise UploadError(f"Too many files (limit {Config.MAX_FILES}).")

                os.makedirs(os.path.dirname(target), exist_ok=True)
                written = 0
                with zf.open(info) as src, open(target, "wb") as out:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > Config.MAX_FILE_BYTES:
                            raise UploadError("A file in the archive is larger than allowed.")
                        out.write(chunk)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError):
        raise UploadError("The ZIP archive is corrupted or encrypted.")


def collect_files(root):
    """Return (python_files, requirements_files) as sorted relative posix paths."""
    py_files, req_files = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in Config.IGNORE_DIRS and not d.endswith(".egg-info")]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if os.path.islink(full) or os.path.getsize(full) > Config.MAX_FILE_BYTES:
                continue
            rel = os.path.relpath(full, root).replace("\\", "/")
            if fn.lower().endswith(".py"):
                py_files.append(rel)
            elif REQ_RE.match(fn):
                req_files.append(rel)
    return sorted(py_files), sorted(req_files)