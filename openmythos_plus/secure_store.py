from __future__ import annotations

import base64
import ctypes
import logging
import os
import sys
from ctypes import wintypes

log = logging.getLogger(__name__)


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob_from_bytes(data: bytes) -> tuple[DATA_BLOB, ctypes.Array]:
    buffer = ctypes.create_string_buffer(data)
    blob = DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    return blob, buffer


def _bytes_from_blob(blob: DATA_BLOB) -> bytes:
    data = ctypes.string_at(blob.pbData, blob.cbData)
    ctypes.windll.kernel32.LocalFree(blob.pbData)
    return data


def _protect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    in_blob, in_buffer = _blob_from_bytes(data)
    out_blob = DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError("CryptProtectData failed")
    return _bytes_from_blob(out_blob)


def _unprotect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    in_blob, in_buffer = _blob_from_bytes(data)
    out_blob = DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError("CryptUnprotectData failed")
    return _bytes_from_blob(out_blob)


def _fallback_key() -> bytes:
    value = os.environ.get("OPENMYTHOS_PLUS_KEY", "openmythos-plus-local")
    return value.encode("utf-8")


def _xor(data: bytes, key: bytes) -> bytes:
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def encrypt_text(text: str) -> str:
    data = text.encode("utf-8")
    if sys.platform == "win32":
        try:
            return "dpapi:" + base64.b64encode(_protect(data)).decode("ascii")
        except (AttributeError, OSError, ValueError) as exc:
            log.warning("DPAPI encryption failed; using local fallback storage: %s", exc)
    _warn_fallback_once()
    return "local:" + base64.b64encode(_xor(data, _fallback_key())).decode("ascii")


_FALLBACK_WARNING_ISSUED = False


def _warn_fallback_once() -> None:
    global _FALLBACK_WARNING_ISSUED
    if not _FALLBACK_WARNING_ISSUED:
        import warnings
        warnings.warn(
            "OpenMythos+: DPAPI is unavailable; falling back to XOR obfuscation. "
            "API keys stored with this method are NOT cryptographically secure. "
            "Set OPENMYTHOS_PLUS_KEY to a strong random secret or run on Windows with DPAPI.",
            UserWarning,
            stacklevel=3,
        )
        _FALLBACK_WARNING_ISSUED = True


def decrypt_text(text: str) -> str:
    if not text:
        return ""
    prefix, _, payload = text.partition(":")
    data = base64.b64decode(payload or text)
    if prefix == "dpapi" and sys.platform == "win32":
        return _unprotect(data).decode("utf-8")
    if prefix == "local":
        return _xor(data, _fallback_key()).decode("utf-8")
    return data.decode("utf-8")
