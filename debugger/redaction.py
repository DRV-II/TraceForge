"""Redact credential material before it reaches logs or the browser."""

from __future__ import annotations

import re


_PEM_RE = re.compile(
    r"-----BEGIN [^-]+-----.*?-----END [^-]+-----",
    re.DOTALL,
)
_OCID_RE = re.compile(r"ocid1\.[A-Za-z0-9._-]+")
_SECRET_FIELD_RE = re.compile(
    r'(?i)(["\']?(?:private_key|api_key|auth_token|access_token|secret)["\']?\s*[:=]\s*)'
    r'(["\'])(.*?)(\2)',
    re.DOTALL,
)
_FINGERPRINT_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){15}[0-9a-f]{2}\b")
_SQL_CONNECT_RE = re.compile(
    r"(?i)\b([A-Za-z][A-Za-z0-9_$#]*/)[^@\s]+(@[A-Za-z0-9_.-]+)"
)


def redact(value: object) -> str:
    """Return text with private keys, secret fields and identity values hidden."""
    text = str(value)
    text = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _SECRET_FIELD_RE.sub(r"\1\2[REDACTED]\2", text)
    text = _OCID_RE.sub("[REDACTED_OCID]", text)
    text = _FINGERPRINT_RE.sub("[REDACTED_FINGERPRINT]", text)
    text = _SQL_CONNECT_RE.sub(r"\1[REDACTED]\2", text)
    return text
