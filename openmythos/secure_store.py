from __future__ import annotations

import base64
import ctypes
import os
import stat
import sys
from ctypes import wintypes
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cryptography.fernet import Fernet


class CredentialError(RuntimeError):
    """A stored credential could not be protected or read."""


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob_from_bytes(data: bytes) -> tuple[DATA_BLOB, ctypes.Array]:
    buffer = ctypes.create_string_buffer(data)
    blob = DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    return blob, buffer


def _bytes_from_blob(blob: DATA_BLOB) -> bytes:
    try:
        return ctypes.string_at(blob.pbData, blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob.pbData)


def _protect(data: bytes) -> bytes:
    in_blob, _in_buffer = _blob_from_bytes(data)
    out_blob = DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError("CryptProtectData failed")
    return _bytes_from_blob(out_blob)


def _unprotect(data: bytes) -> bytes:
    in_blob, _in_buffer = _blob_from_bytes(data)
    out_blob = DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError("CryptUnprotectData failed")
    return _bytes_from_blob(out_blob)


def _read_key(path: Path) -> bytes:
    # Refuse symlinks and files readable by other users.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise CredentialError("The credential key file must be owner-only.")
        return stream.read(45)


def _fernet(path: Path, *, create: bool = False) -> Fernet:
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        raise CredentialError("Install cryptography to save or read API keys.") from None

    try:
        key = _read_key(path)
    except FileNotFoundError:
        if not create:
            raise
        # Publish a complete key without replacing a key another process created.
        with NamedTemporaryFile(dir=path.parent) as stream:
            stream.write(Fernet.generate_key())
            stream.flush()
            os.fsync(stream.fileno())
            try:
                os.link(stream.name, path)
            except FileExistsError:
                pass
        key = _read_key(path)
    return Fernet(key)


def encrypt_text(text: str, *, key_path: Path) -> str:
    try:
        data = text.encode("utf-8")
        if sys.platform == "win32":
            return "dpapi:" + base64.b64encode(_protect(data)).decode("ascii")
        return "fernet:" + _fernet(key_path, create=True).encrypt(data).decode("ascii")
    except (AttributeError, OSError, ValueError):
        raise CredentialError("Could not securely save API keys.") from None


def decrypt_text(text: object, *, key_path: Path) -> str:
    if not isinstance(text, str):
        raise CredentialError("Invalid saved API key.")
    prefix, separator, payload = text.partition(":")
    try:
        if prefix == "fernet" and separator:
            from cryptography.fernet import InvalidToken

            try:
                return _fernet(key_path).decrypt(payload.encode("ascii")).decode("utf-8")
            except InvalidToken:
                raise CredentialError("Invalid saved API key.") from None

        data = base64.b64decode(payload if separator else text, validate=True)
        if prefix == "dpapi" and separator and sys.platform == "win32":
            return _unprotect(data).decode("utf-8")
        if prefix == "local" and separator:
            # Read keys written by releases that used XOR obfuscation.
            key = os.environ.get("OPENMYTHOS_KEY", "openmythos-local").encode("utf-8")
            if key:
                return bytes(value ^ key[i % len(key)] for i, value in enumerate(data)).decode(
                    "utf-8"
                )
        if not separator:
            return data.decode("utf-8")
    except (AttributeError, ImportError, OSError, ValueError):
        pass
    raise CredentialError("Invalid saved API key.")
