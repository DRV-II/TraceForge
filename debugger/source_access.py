"""Constrained source reader for the browser source panel."""

from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path
import re
import threading


class SourceAccessError(RuntimeError):
    """Raised when a requested source path is outside the allowlist."""


class SourceAccess:
    """Read snippets only from explicitly approved source roots."""

    def __init__(
        self,
        roots: list[Path],
        symbol_globs: list[str] | None = None,
        symbol_name_pattern: str = r"[A-Za-z_][A-Za-z0-9_]*",
        source_extensions: list[str] | None = None,
        excluded_source_patterns: list[str] | None = None,
    ) -> None:
        """Resolve approved roots and configure source-symbol indexing."""
        approved_roots: list[Path] = []
        for root in roots:
            if not root.exists():
                continue
            resolved_root = root.resolve()
            approved_roots.append(resolved_root)

        self.roots = list(dict.fromkeys(approved_roots))
        self.symbol_roots = self.roots
        self.symbol_globs = tuple(symbol_globs or ["**/*.c", "**/*.h"])
        self.source_extensions = frozenset(
            extension.lower()
            for extension in (
                source_extensions
                or [
                    ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp",
                    ".hxx", ".inc", ".sql", ".json", ".md",
                ]
            )
        )
        self.excluded_source_patterns = tuple(
            excluded_source_patterns
            if excluded_source_patterns is not None
            else [
                ".env", "*.pem", "*.key", "*.p12", "*.pfx",
                "*credential*", "*secret*",
            ]
        )
        try:
            self.symbol_name_re = re.compile(rf"^(?:{symbol_name_pattern})$")
            self.symbol_candidate_re = re.compile(
                rf"\b({symbol_name_pattern})\s*\("
            )
        except re.error as exc:
            raise SourceAccessError(f"Invalid symbol name pattern: {exc}") from exc
        self._symbol_cache: dict[str, dict] = {}
        self._available_symbols: tuple[str, ...] | None = None
        self._source_files: tuple[Path, ...] | None = None
        self._symbol_lock = threading.RLock()

    def read(
        self,
        path: str,
        line: int,
        radius: int = 24,
        full_file: bool = False,
    ) -> dict:
        """Return a complete approved source file or a snippet around one line."""
        source = self._validate(path)
        safe_radius = min(max(radius, 5), 200)
        lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
        center = min(max(line or 1, 1), max(len(lines), 1))
        if full_file:
            start = 1
            end = len(lines)
        else:
            start = max(1, center - safe_radius)
            end = min(len(lines), center + safe_radius)
        return {
            "path": str(source),
            "line": center,
            "start": start,
            "end": end,
            "full_file": full_file,
            "lines": [
                {"number": number, "text": lines[number - 1]}
                for number in range(start, end + 1)
            ],
        }

    def find_symbol(self, name: str) -> dict:
        """Find a C function, macro, or declaration in approved source roots."""
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise SourceAccessError("Invalid C symbol name")

        with self._symbol_lock:
            cached = self._symbol_cache.get(name)
            if cached is not None:
                return cached

        # A macro takes precedence because that is what the C preprocessor
        # invokes at the call site; otherwise prefer code over a prototype.
        for finder in (
            self._find_macro,
            self._find_definition,
            self._find_declaration,
        ):
            for source in self._symbol_source_files():
                result = finder(source, name)
                if result is None:
                    continue
                with self._symbol_lock:
                    self._symbol_cache[name] = result
                return result

        raise SourceAccessError(
            f"Symbol source not found in approved source roots: {name}"
        )

    def available_symbols(self) -> list[str]:
        """Return functions, macros, and declarations available for navigation."""
        with self._symbol_lock:
            if self._available_symbols is not None:
                return list(self._available_symbols)

        symbols: set[str] = set()
        macro_pattern = re.compile(
            r"(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b"
        )
        for source in self._symbol_source_files():
            try:
                text = source.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            symbols.update(
                match.group(1)
                for match in macro_pattern.finditer(text)
                if self.symbol_name_re.fullmatch(match.group(1))
            )
            candidates = list(self.symbol_candidate_re.finditer(text))
            file_scope = _file_scope_positions(
                text,
                [match.start() for match in candidates],
            )
            for match in candidates:
                open_paren = text.find("(", match.start(), match.end())
                close_paren = _matching_delimiter(text, open_paren, "(", ")")
                if close_paren is None:
                    continue
                following = _skip_space_and_comments(text, close_paren + 1)
                at_file_scope = match.start() in file_scope
                is_definition = (
                    at_file_scope
                    and following < len(text)
                    and text[following] == "{"
                )
                is_declaration = (
                    at_file_scope
                    and source.suffix.lower() in {".h", ".hh", ".hpp", ".hxx"}
                    and following < len(text)
                    and text[following] == ";"
                )
                if is_definition or is_declaration:
                    symbols.add(match.group(1))

        with self._symbol_lock:
            self._available_symbols = tuple(sorted(symbols))
            return list(self._available_symbols)

    def _symbol_source_files(self) -> tuple[Path, ...]:
        """Return unique configured source files in deterministic lookup order."""
        with self._symbol_lock:
            if self._source_files is not None:
                return self._source_files
        files: list[Path] = []
        seen: set[Path] = set()
        for pattern in self.symbol_globs:
            for root in self.symbol_roots:
                for source in sorted(root.glob(pattern)):
                    try:
                        resolved = self._validate(str(source))
                    except (OSError, SourceAccessError):
                        continue
                    if resolved in seen:
                        continue
                    seen.add(resolved)
                    files.append(resolved)
        with self._symbol_lock:
            self._source_files = tuple(files)
            return self._source_files

    def _find_definition(self, source: Path, name: str) -> dict | None:
        """Return the definition range for a symbol in one approved C file."""
        try:
            text = source.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        if name not in text:
            return None

        pattern = re.compile(rf"\b{re.escape(name)}\s*\(")
        candidates = list(pattern.finditer(text))
        file_scope = _file_scope_positions(
            text,
            [match.start() for match in candidates],
        )
        for match in candidates:
            if match.start() not in file_scope:
                continue
            open_paren = text.find("(", match.start(), match.end())
            close_paren = _matching_delimiter(text, open_paren, "(", ")")
            if close_paren is None:
                continue
            body_start = _skip_space_and_comments(text, close_paren + 1)
            if body_start >= len(text) or text[body_start] != "{":
                continue
            body_end = _matching_delimiter(text, body_start, "{", "}")
            if body_end is None:
                continue

            definition_line = text.count("\n", 0, match.start()) + 1
            end_line = text.count("\n", 0, body_end) + 1
            lines = text.splitlines()
            start_line = max(1, definition_line - 5)
            # Bound pathological/generated definitions while still showing
            # large functions whose bodies exceed the normal source window.
            visible_end = min(end_line, start_line + 4999)
            result = {
                "path": str(source),
                "line": definition_line,
                "start": start_line,
                "end": visible_end,
                "function_start": definition_line,
                "function_end": end_line,
                "symbol": name,
                "symbol_kind": "function",
                "symbol_start": definition_line,
                "symbol_end": end_line,
                "truncated": visible_end < end_line,
                "lines": [
                    {"number": number, "text": lines[number - 1]}
                    for number in range(start_line, visible_end + 1)
                ],
            }
            return result
        return None

    def _find_macro(self, source: Path, name: str) -> dict | None:
        """Return one object-like or function-like macro definition."""
        try:
            lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None
        pattern = re.compile(
            rf"^[ \t]*#[ \t]*define[ \t]+{re.escape(name)}\b"
        )
        for index, line in enumerate(lines):
            if pattern.search(line) is None:
                continue
            end_index = index
            while end_index < len(lines) - 1 and lines[end_index].rstrip().endswith("\\"):
                end_index += 1
            start_line = index + 1
            end_line = end_index + 1
            context_start = max(1, start_line - 3)
            return {
                "path": str(source),
                "line": start_line,
                "start": context_start,
                "end": end_line,
                "symbol": name,
                "symbol_kind": "macro",
                "symbol_start": start_line,
                "symbol_end": end_line,
                "truncated": False,
                "lines": [
                    {"number": number, "text": lines[number - 1]}
                    for number in range(context_start, end_line + 1)
                ],
            }
        return None

    def _find_declaration(self, source: Path, name: str) -> dict | None:
        """Return one function declaration when no definition is available."""
        if source.suffix != ".h":
            return None
        try:
            text = source.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        pattern = re.compile(rf"\b{re.escape(name)}\s*\(")
        candidates = list(pattern.finditer(text))
        file_scope = _file_scope_positions(
            text,
            [match.start() for match in candidates],
        )
        for match in candidates:
            if match.start() not in file_scope:
                continue
            open_paren = text.find("(", match.start(), match.end())
            close_paren = _matching_delimiter(text, open_paren, "(", ")")
            if close_paren is None:
                continue
            declaration_end = _skip_space_and_comments(text, close_paren + 1)
            if declaration_end >= len(text) or text[declaration_end] != ";":
                continue
            declaration_line = text.count("\n", 0, match.start()) + 1
            end_line = text.count("\n", 0, declaration_end) + 1
            lines = text.splitlines()
            start_line = max(1, declaration_line - 5)
            return {
                "path": str(source),
                "line": declaration_line,
                "start": start_line,
                "end": end_line,
                "symbol": name,
                "symbol_kind": "declaration",
                "symbol_start": declaration_line,
                "symbol_end": end_line,
                "truncated": False,
                "lines": [
                    {"number": number, "text": lines[number - 1]}
                    for number in range(start_line, end_line + 1)
                ],
            }
        return None

    def _validate(self, path: str) -> Path:
        """Resolve a source path and enforce roots, extensions and exclusions."""
        candidate = Path(path).resolve()
        approved_root = next(
            (
                root
                for root in self.roots
                if candidate == root or root in candidate.parents
            ),
            None,
        )
        if approved_root is None:
            raise SourceAccessError("Source path is outside the approved roots")
        relative = candidate.relative_to(approved_root).as_posix()
        if any(
            fnmatchcase(candidate.name.lower(), pattern.lower())
            or fnmatchcase(relative.lower(), pattern.lower())
            for pattern in self.excluded_source_patterns
        ):
            raise SourceAccessError("Source path matches an excluded pattern")
        if candidate.suffix.lower() not in self.source_extensions:
            raise SourceAccessError("Unsupported source file type")
        if not candidate.is_file():
            raise SourceAccessError("Source file does not exist")
        return candidate


def _matching_delimiter(
    text: str,
    start: int,
    opening: str,
    closing: str,
) -> int | None:
    """Find a matching C delimiter while ignoring strings and comments."""
    if start < 0 or start >= len(text) or text[start] != opening:
        return None
    depth = 0
    index = start
    state = "code"
    while index < len(text):
        char = text[index]
        following = text[index + 1] if index + 1 < len(text) else ""
        if state == "code":
            if char == "/" and following == "*":
                state = "block_comment"
                index += 2
                continue
            if char == "/" and following == "/":
                state = "line_comment"
                index += 2
                continue
            if char == '"':
                state = "string"
            elif char == "'":
                state = "character"
            elif char == opening:
                depth += 1
            elif char == closing:
                depth -= 1
                if depth == 0:
                    return index
        elif state == "block_comment" and char == "*" and following == "/":
            state = "code"
            index += 2
            continue
        elif state == "line_comment" and char == "\n":
            state = "code"
        elif state in {"string", "character"}:
            if char == "\\":
                index += 2
                continue
            if (state == "string" and char == '"') or (
                state == "character" and char == "'"
            ):
                state = "code"
        index += 1
    return None


def _file_scope_positions(text: str, positions: list[int]) -> set[int]:
    """Return candidate positions at C file scope using one lexical pass."""
    targets = sorted(set(positions))
    file_scope: set[int] = set()
    depth = 0
    index = 0
    state = "code"
    for target in targets:
        while index < min(target, len(text)):
            char = text[index]
            following = text[index + 1] if index + 1 < len(text) else ""
            if state == "code":
                if char == "/" and following == "*":
                    state = "block_comment"
                    index += 2
                    continue
                if char == "/" and following == "/":
                    state = "line_comment"
                    index += 2
                    continue
                if char == '"':
                    state = "string"
                elif char == "'":
                    state = "character"
                elif char == "{":
                    depth += 1
                elif char == "}":
                    depth = max(0, depth - 1)
            elif state == "block_comment" and char == "*" and following == "/":
                state = "code"
                index += 2
                continue
            elif state == "line_comment" and char == "\n":
                state = "code"
            elif state in {"string", "character"}:
                if char == "\\":
                    index += 2
                    continue
                if (state == "string" and char == '"') or (
                    state == "character" and char == "'"
                ):
                    state = "code"
            index += 1
        if depth == 0 and state == "code":
            file_scope.add(target)
    return file_scope


def _skip_space_and_comments(text: str, start: int) -> int:
    """Skip whitespace and C comments between a signature and its body."""
    index = start
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            return len(text) if end < 0 else _skip_space_and_comments(text, end + 2)
        if text.startswith("//", index):
            end = text.find("\n", index + 2)
            return len(text) if end < 0 else _skip_space_and_comments(text, end + 1)
        break
    return index


def resolve_gdb_source(
    fullname: str | None,
    filename: str | None,
    source_directories: list[Path],
) -> str | None:
    """Resolve a GDB filename through configured source roots."""
    candidates: list[Path] = []
    if filename:
        supplied = Path(filename)
        if supplied.is_absolute():
            candidates.append(supplied)
        for source_directory in source_directories:
            candidates.extend(
                [
                    source_directory / supplied,
                    source_directory / supplied.name,
                ]
            )
    # Prefer configured source roots over a compiled absolute fullname.
    if fullname:
        candidates.append(Path(fullname))
    for candidate in candidates:
        try:
            if candidate.is_file():
                return str(candidate.resolve())
        except OSError:
            continue
    return None
