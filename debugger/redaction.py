"""Profile-driven secret redaction for logs and browser events."""

from __future__ import annotations

import re


_PEM_RE = re.compile(
    r"-----BEGIN [^-]+-----.*?-----END [^-]+-----",
    re.DOTALL,
)
_SECRET_FIELD_RE = re.compile(
    r'(?i)(["\']?(?:password|passphrase|private_key|api_key|client_secret|'
    r'auth_token|access_token|session_token|secret)["\']?\s*[:=]\s*)'
    r'(["\'])(.*?)(\2)',
    re.DOTALL,
)
_UNQUOTED_SECRET_FIELD_RE = re.compile(
    r'(?i)(\b(?:password|passphrase|private_key|api_key|client_secret|'
    r'auth_token|access_token|session_token|secret)\s*[:=]\s*)'
    r'(?!["\'])([^\s,;]+)'
)
_FINGERPRINT_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){15}[0-9a-f]{2}\b")
_URI_CREDENTIAL_RE = re.compile(
    r"(?i)(\b[a-z][a-z0-9+.-]*://[^:/\s]+:)[^@/\s]+(@[^\s/]+)"
)


class Redactor:
    """Apply generic secret rules plus trusted profile-specific patterns."""

    def __init__(self, patterns: list[dict] | None = None) -> None:
        """Compile validated custom patterns supplied by the active profile."""
        self._custom: list[tuple[re.Pattern[str], str]] = []
        for item in patterns or []:
            self._custom.append(
                (
                    re.compile(str(item["pattern"])),
                    str(item.get("replacement", "[REDACTED]")),
                )
            )

    def redact(self, value: object) -> str:
        """Return text with generic and configured sensitive values hidden."""
        text = str(value)
        text = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
        text = _SECRET_FIELD_RE.sub(r"\1\2[REDACTED]\2", text)
        text = _UNQUOTED_SECRET_FIELD_RE.sub(r"\1[REDACTED]", text)
        text = _FINGERPRINT_RE.sub("[REDACTED_FINGERPRINT]", text)
        text = _URI_CREDENTIAL_RE.sub(r"\1[REDACTED]\2", text)
        for pattern, replacement in self._custom:
            # Treat replacements as literal text instead of regex backreferences.
            text = pattern.sub(lambda _match, value=replacement: value, text)
        return text

_DEFAULT_REDACTOR = Redactor()


def redact(value: object) -> str:
    """Apply the generic default rules for standalone parser callers."""
    return _DEFAULT_REDACTOR.redact(value)
