"""Focused unit tests for protocol parsing, workflow mapping and safety."""

from __future__ import annotations

from pathlib import Path
import json
import sys
import tempfile
import unittest

from debugger.gdb_mi import mi_unescape, parse_quoted_fields, parse_stop_record
from debugger.profile import load_profile
from debugger.redaction import redact
from debugger.source_access import SourceAccess, SourceAccessError, resolve_gdb_source
from debugger.trace_log import DebugTraceLog
from debugger.workflow import GenericStageTracker


class GdbMiParsingTest(unittest.TestCase):
    """Validate the MI fragments used by the live debugger."""

    def test_stop_record_extracts_top_frame(self) -> None:
        """A breakpoint stop reports the current function, file and line."""
        record = (
            '*stopped,reason="breakpoint-hit",bkptno="4",thread-id="1",'
            'frame={addr="0x1",func="process_request",'
            'file="server.c",fullname="/tmp/server.c",line="15577"}'
        )
        stop = parse_stop_record(record)
        self.assertEqual(stop["function"], "process_request")
        self.assertEqual(stop["line"], 15577)
        self.assertEqual(stop["breakpoint"], "4")

    def test_stop_record_handles_nested_argument_objects(self) -> None:
        """Nested MI argument objects do not hide source fields after them."""
        record = (
            '*stopped,reason="breakpoint-hit",bkptno="1",'
            'frame={addr="0x1",func="example",args=['
            '{name="input",value="{nested}"},{name="count",value="1"}],'
            'file="example.c",fullname="/label/example.c",line="42"},'
            'thread-id="1"'
        )
        stop = parse_stop_record(record)
        self.assertEqual(stop["file"], "example.c")
        self.assertEqual(stop["fullname"], "/label/example.c")
        self.assertEqual(stop["line"], 42)

    def test_mi_strings_are_unescaped(self) -> None:
        """Quoted MI text is decoded without evaluating it as code."""
        self.assertEqual(mi_unescape(r"hello\nworld"), "hello\nworld")
        self.assertEqual(parse_quoted_fields(r'value="a\\b"')["value"], r"a\b")


class WorkflowTest(unittest.TestCase):
    """Validate generic guided-stage classification."""

    def test_generic_tracker_supports_occurrence_and_caller_rules(self) -> None:
        """Declarative profiles can classify repeated and contextual stops."""
        tracker = GenericStageTracker(
            [
                {
                    "id": "contextual",
                    "order": 1,
                    "functions": ["worker"],
                    "required_callers": ["dispatcher"],
                },
                {
                    "id": "second",
                    "order": 2,
                    "functions": ["worker"],
                    "occurrence": 2,
                },
            ]
        )
        first = tracker.classify("worker", [{"func": "dispatcher"}])
        second = tracker.classify("worker", [])
        self.assertEqual(first["id"], "contextual")
        self.assertEqual(second["id"], "second")

    def test_profile_cli_overrides_make_generic_attach_concrete(self) -> None:
        """A generic template becomes runnable through common CLI overrides."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            profile_path = root / "generic.json"
            profile_path.write_text(
                json.dumps(
                    {
                        "id": "generic",
                        "source_roots": [],
                        "runner": {"type": "none"},
                    }
                ),
                encoding="utf-8",
            )
            profile = load_profile(
                profile_path,
                pid=123,
                program=sys.executable,
                source_roots=[str(root)],
                breakpoints=["main"],
            )
            self.assertEqual(profile["pid"], 123)
            self.assertEqual(profile["program"], str(Path(sys.executable).resolve()))
            self.assertEqual(profile["source_roots"], [str(root.resolve())])
            self.assertEqual(profile["breakpoints"], ["main"])
            self.assertFalse(profile["can_run"])


class SafetyTest(unittest.TestCase):
    """Validate output redaction and constrained source access."""

    def test_secrets_and_cloud_identifiers_are_redacted(self) -> None:
        """Credential material cannot pass through output unchanged."""
        value = (
            '"private_key":"secret" '
            + "ocid" + "1.user.oc1..example "
            + "-----BEGIN " + "PRIVATE KEY-----abc-----END PRIVATE KEY-----"
        )
        result = redact(value)
        self.assertNotIn("secret", result)
        self.assertNotIn("ocid1", result)
        self.assertNotIn("BEGIN PRIVATE", result)

    def test_source_reader_rejects_credentials_and_outside_paths(self) -> None:
        """Only approved non-credential source files can be read."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.c"
            source.write_text("one\ntwo\nthree\n", encoding="utf-8")
            credentials = root / "credentials.sql"
            credentials.write_text("secret", encoding="utf-8")
            access = SourceAccess([root])
            self.assertEqual(access.read(str(source), 2)["line"], 2)
            with self.assertRaises(SourceAccessError):
                access.read(str(credentials), 1)
            with self.assertRaises(SourceAccessError):
                access.read("/etc/passwd", 1)

    def test_source_reader_can_return_complete_file(self) -> None:
        """Current-source navigation can scroll through the complete file."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "complete.c"
            source.write_text(
                "\n".join(f"line {number}" for number in range(1, 501)) + "\n",
                encoding="utf-8",
            )
            result = SourceAccess([root]).read(
                str(source),
                line=250,
                full_file=True,
            )
            self.assertTrue(result["full_file"])
            self.assertEqual(result["start"], 1)
            self.assertEqual(result["end"], 500)
            self.assertEqual(len(result["lines"]), 500)

    def test_source_reader_finds_complete_c_function_definition(self) -> None:
        """Symbol navigation skips calls and returns the definition body."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "example.c"
            source.write_text(
                "void caller(void)\n"
                "{\n"
                "  target(1);\n"
                "  caller_only();\n"
                "}\n\n"
                "static int target(\n"
                "  int value)\n"
                "{\n"
                "  const char *brace = \"}\";\n"
                "  if (value)\n"
                "  {\n"
                "    return value + 1;\n"
                "  }\n"
                "  return 0;\n"
                "}\n\n"
                "void later(void) {}\n",
                encoding="utf-8",
            )
            access = SourceAccess([root])
            result = access.find_symbol("target")
            rendered = "\n".join(line["text"] for line in result["lines"])
            self.assertEqual(result["symbol"], "target")
            self.assertEqual(result["function_start"], 7)
            self.assertEqual(result["function_end"], 16)
            self.assertIn("return value + 1", rendered)
            self.assertNotIn("void later", rendered)
            self.assertIn("target", access.available_symbols())
            self.assertIn("later", access.available_symbols())
            self.assertNotIn("caller_only", access.available_symbols())
            with self.assertRaises(SourceAccessError):
                access.find_symbol("target; system")

    def test_source_reader_finds_macros_and_declarations(self) -> None:
        """Navigation exposes multiline macros and header declarations."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            header = root / "symbols.h"
            header.write_text(
                "#define ADD_ONE(value) \\\n"
                "  ((value) + 1)\n\n"
                "int declared(\n"
                "  int value);\n",
                encoding="utf-8",
            )
            access = SourceAccess([root])

            macro = access.find_symbol("ADD_ONE")
            declaration = access.find_symbol("declared")
            symbols = access.available_symbols()

            self.assertEqual(macro["symbol_kind"], "macro")
            self.assertEqual(macro["symbol_start"], 1)
            self.assertEqual(macro["symbol_end"], 2)
            self.assertEqual(declaration["symbol_kind"], "declaration")
            self.assertEqual(declaration["symbol_start"], 4)
            self.assertEqual(declaration["symbol_end"], 5)
            self.assertIn("ADD_ONE", symbols)
            self.assertIn("declared", symbols)

    def test_gdb_filename_resolves_without_fullname(self) -> None:
        """A basename from GDB resolves through a configured source root."""
        with tempfile.TemporaryDirectory() as directory:
            product_root = Path(directory)
            source_root = product_root / "src" / "server" / "ram" / "index"
            source_root.mkdir(parents=True)
            source = source_root / "server.c"
            source.write_text("void example(void) {}\n", encoding="utf-8")
            resolved = resolve_gdb_source(
                None,
                "server.c",
                [source_root, product_root],
            )
            self.assertEqual(resolved, str(source.resolve()))

    def test_current_view_source_is_preferred_over_label_fullname(self) -> None:
        """A compiled label path cannot override an available view source."""
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            product_root = base / "view" / "rdbms"
            source_root = product_root / "src" / "server" / "ram" / "index"
            source_root.mkdir(parents=True)
            view_source = source_root / "server.c"
            view_source.write_text("view\n", encoding="utf-8")
            label_source = base / "label" / "server.c"
            label_source.parent.mkdir()
            label_source.write_text("label\n", encoding="utf-8")
            resolved = resolve_gdb_source(
                str(label_source),
                "server.c",
                [source_root, product_root],
            )
            self.assertEqual(resolved, str(view_source.resolve()))

    def test_debug_trace_rotates_latest_and_redacts_secrets(self) -> None:
        """A new run archives the previous private, sanitized latest log."""
        with tempfile.TemporaryDirectory() as directory:
            trace = DebugTraceLog(Path(directory) / "debug.log")
            trace.start_run({"run": 1})
            trace.record("runner.output", {"line": '"private_key":"example_password"'})
            trace.finish("passed")
            first_content = trace.latest.read_text(encoding="utf-8")
            self.assertNotIn("example_password", first_content)

            trace.start_run({"run": 2})
            trace.finish("passed")
            archives = list(trace.directory.glob("debug-*.log"))
            self.assertEqual(len(archives), 1)
            self.assertIn('"run": 1', archives[0].read_text(encoding="utf-8"))
            self.assertIn('"run": 2', trace.latest.read_text(encoding="utf-8"))
            self.assertEqual(trace.directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual(trace.latest.stat().st_mode & 0o777, 0o600)

if __name__ == "__main__":
    unittest.main()
