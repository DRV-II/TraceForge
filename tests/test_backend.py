"""Focused unit tests for protocol parsing, workflow mapping and safety."""

from __future__ import annotations

from pathlib import Path
import json
import sys
import tempfile
import unittest

from debugger.gdb_mi import mi_unescape, parse_quoted_fields, parse_stop_record
from debugger.events import EventBroker
from debugger.profile import ProfileError, load_profile
from debugger.redaction import Redactor, redact
from debugger.session import SessionController
from debugger.source_access import SourceAccess, SourceAccessError, resolve_gdb_source
from debugger.trace_log import DebugTraceLog
from debugger.workflow import GenericStageTracker, Workflow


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

    def test_stop_record_uses_configured_redaction(self) -> None:
        """Profile rules sanitize raw debugger records before publication."""
        redactor = Redactor(
            [
                {
                    "pattern": r"account-[0-9]+",
                    "replacement": "[REDACTED_ACCOUNT]",
                }
            ]
        )
        stop = parse_stop_record(
            '*stopped,reason="breakpoint-hit",value="account-12345"',
            redactor.redact,
        )
        self.assertNotIn("account-12345", stop["raw"])
        self.assertIn("[REDACTED_ACCOUNT]", stop["raw"])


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
                        "source_extensions": ["c", ".txt"],
                        "excluded_source_patterns": ["*.vault"],
                        "redaction_patterns": [
                            {
                                "name": "account",
                                "pattern": "account-[0-9]+",
                                "replacement": "[REDACTED_ACCOUNT]",
                            }
                        ],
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
            self.assertEqual(profile["source_extensions"], [".c", ".txt"])
            self.assertEqual(profile["excluded_source_patterns"], ["*.vault"])
            self.assertEqual(profile["redaction_patterns"][0]["name"], "account")
            self.assertFalse(profile["can_run"])

    def test_profile_rejects_invalid_custom_redaction_pattern(self) -> None:
        """Invalid regular expressions fail during profile loading."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            profile_path = root / "invalid.json"
            profile_path.write_text(
                json.dumps(
                    {
                        "program": sys.executable,
                        "source_roots": [str(root)],
                        "redaction_patterns": [{"pattern": "[invalid"}],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ProfileError, "Invalid redaction rule"):
                load_profile(profile_path)


class RunnerTest(unittest.TestCase):
    """Validate the generic managed-command integration."""

    def test_command_runner_completes_and_redacts_trace_output(self) -> None:
        """A passing command publishes only sanitized output to its trace."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            profile = {
                "id": "runner-test",
                "title": "Runner test",
                "description": "Generic command runner",
                "program": sys.executable,
                "pid": None,
                "source_roots": [str(root)],
                "breakpoints": [],
                "runner": {
                    "type": "command",
                    "command": [
                        sys.executable,
                        "-c",
                        "print('tenant-2468 PASS')",
                    ],
                    "success_exit_codes": [0],
                    "success_marker": "PASS",
                },
                "can_run": True,
                "trace_directory": str(root / "debug.log"),
            }
            redactor = Redactor(
                [
                    {
                        "pattern": r"tenant-[0-9]+",
                        "replacement": "[REDACTED_TENANT]",
                    }
                ]
            )
            controller = SessionController(
                broker=EventBroker(),
                profile=profile,
                workflow=Workflow(profile),
                redactor=redactor,
                test_timeout_seconds=5,
            )
            controller.trace.start_run({"run": "command"})
            controller._execute_command_runner()
            content = controller.trace.latest.read_text(encoding="utf-8")
            self.assertEqual(controller.status()["state"], "COMPLETED")
            self.assertIn("[REDACTED_TENANT] PASS", content)
            self.assertNotIn("tenant-2468", content)


class SafetyTest(unittest.TestCase):
    """Validate output redaction and constrained source access."""

    def test_generic_secrets_and_uri_credentials_are_redacted(self) -> None:
        """Credential material cannot pass through output unchanged."""
        value = (
            '"private_key":"secret" '
            + "password=plain-password "
            + "https://debug-user:debug-password@example.test/path "
            + "-----BEGIN " + "PRIVATE KEY-----abc-----END PRIVATE KEY-----"
        )
        result = redact(value)
        self.assertNotIn("secret", result)
        self.assertNotIn("plain-password", result)
        self.assertNotIn("debug-password", result)
        self.assertNotIn("BEGIN PRIVATE", result)

    def test_source_reader_rejects_excluded_and_outside_paths(self) -> None:
        """Only approved, non-excluded source files can be read."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.c"
            source.write_text("one\ntwo\nthree\n", encoding="utf-8")
            excluded = root / "private.vault"
            excluded.write_text("sensitive", encoding="utf-8")
            notes = root / "notes.txt"
            notes.write_text("safe notes\n", encoding="utf-8")
            access = SourceAccess(
                [root],
                source_extensions=[".c", ".txt", ".vault"],
                excluded_source_patterns=["*.vault"],
            )
            self.assertEqual(access.read(str(source), 2)["line"], 2)
            self.assertEqual(access.read(str(notes), 1)["line"], 1)
            with self.assertRaises(SourceAccessError):
                access.read(str(excluded), 1)
            with self.assertRaises(SourceAccessError):
                access.read("/etc/passwd", 1)

    def test_symbol_index_skips_excluded_source_files(self) -> None:
        """Excluded files cannot leak symbols through navigation indexes."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hidden = root / "secret_module.c"
            hidden.write_text("void hidden_symbol(void) {}\n", encoding="utf-8")
            access = SourceAccess([root])
            self.assertNotIn("hidden_symbol", access.available_symbols())
            with self.assertRaises(SourceAccessError):
                access.find_symbol("hidden_symbol")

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

    def test_configured_source_is_preferred_over_compiled_fullname(self) -> None:
        """A compiled path cannot override an available configured source."""
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            product_root = base / "checkout"
            source_root = product_root / "src" / "server" / "ram" / "index"
            source_root.mkdir(parents=True)
            configured_source = source_root / "server.c"
            configured_source.write_text("configured\n", encoding="utf-8")
            compiled_source = base / "build-source" / "server.c"
            compiled_source.parent.mkdir()
            compiled_source.write_text("compiled\n", encoding="utf-8")
            resolved = resolve_gdb_source(
                str(compiled_source),
                "server.c",
                [source_root, product_root],
            )
            self.assertEqual(resolved, str(configured_source.resolve()))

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

    def test_debug_trace_uses_profile_redaction_patterns(self) -> None:
        """Custom identifier rules apply before trace payload serialization."""
        with tempfile.TemporaryDirectory() as directory:
            redactor = Redactor(
                [
                    {
                        "pattern": r"tenant-[0-9]+",
                        "replacement": "[REDACTED_TENANT]",
                    }
                ]
            )
            trace = DebugTraceLog(
                Path(directory) / "debug.log",
                redactor=redactor.redact,
            )
            trace.start_run({"target": "tenant-9876"})
            trace.finish("passed")
            content = trace.latest.read_text(encoding="utf-8")
            self.assertNotIn("tenant-9876", content)
            self.assertIn("[REDACTED_TENANT]", content)

if __name__ == "__main__":
    unittest.main()
