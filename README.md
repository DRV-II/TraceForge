# TraceForge

TraceForge is a local web interface for understanding native C and C++
execution through GDB. It shows the current source, complete call stack,
captured values, stop history, and optional guided workflow in one browser.

It attaches to an existing process and never asks GDB to kill the target.
The web server listens on loopback and protects every API request with a
random launch token.

## Requirements

- Linux
- Python 3.10 or newer
- GDB with Machine Interface support
- A target executable with debug symbols
- Permission to attach to the target process

TraceForge has no third-party Python dependencies.

## Quick start

```bash
python3 app.py \
  --profile profiles/generic.json \
  --program /absolute/path/to/program \
  --pid 12345 \
  --source-root /absolute/path/to/source \
  --breakpoint main
```

Repeat `--source-root` and `--breakpoint` as needed, then open the URL printed
by TraceForge.

The PID must belong to the current operating-system user. By default,
`/proc/<pid>/exe` must resolve to the configured program.

## Reusable profiles

Copy `profiles/generic.json` and configure stable values:

```json
{
  "id": "my-server",
  "title": "My Server Debugger",
  "description": "Request processing workflow",
  "program": "/project/bin/my_server",
  "pid": 12345,
  "source_roots": ["/project/src", "/project/include"],
  "symbol_globs": ["**/*.c", "**/*.h", "**/*.cpp", "**/*.hpp"],
  "symbol_name_pattern": "[A-Za-z_][A-Za-z0-9_]*",
  "source_extensions": [".c", ".h", ".cpp", ".hpp", ".json", ".md"],
  "excluded_source_patterns": [
    ".env",
    "*.pem",
    "*.key",
    "*credential*",
    "*secret*"
  ],
  "redaction_patterns": [],
  "debug_symbol": "main",
  "breakpoints": ["process_request", "write_response"],
  "runner": {
    "type": "none",
    "title": "Process output",
    "run_label": "No managed runner"
  }
}
```

`${NAME}` in a profile expands a required environment variable. Relative paths
are resolved from the profile file.

### Source access policy

`source_extensions` controls which text files the browser may display.
`excluded_source_patterns` rejects matching basenames or paths even when they
are under an approved source root. Set these fields explicitly when a project
needs additional file types or different exclusions.

The source-root boundary remains mandatory. A path or symlink that resolves
outside every configured source root is rejected.

### Output redaction

TraceForge always redacts private-key blocks, common secret fields, certificate
fingerprints, and passwords embedded in standard URIs. Project-specific opaque
identifiers can be protected without changing TraceForge:

```json
"redaction_patterns": [
  {
    "name": "tenant identifier",
    "pattern": "tenant-[0-9]+",
    "replacement": "[REDACTED_TENANT]"
  }
]
```

Custom patterns apply to debugger records, evaluated values, diagnostic errors,
managed-runner output, browser events, and trace logs. Profiles are trusted
local configuration; review regular expressions before sharing them.

## Managed command runner

An optional command runner can exercise an attached server after TraceForge
installs the breakpoints. Commands use an argument array and never invoke a
shell.

```json
"runner": {
  "type": "command",
  "title": "Client output",
  "run_label": "Send test request",
  "command": ["/project/bin/test_client", "--request", "hello"],
  "cwd": "/project",
  "success_exit_codes": [0],
  "success_marker": "PASS"
}
```

## Guided workflows

Stages add explanations and safe expressions to selected breakpoints:

```json
"stages": [
  {
    "id": "request",
    "order": 10,
    "title": "Receive request",
    "kind": "live",
    "functions": ["process_request"],
    "explanation": "The server validates the incoming request.",
    "expected_input": "Request buffer",
    "expected_output": "Validated request",
    "inspectors": [["Request length", "request_length"]]
  }
]
```

Stages may also use `occurrence` and `required_callers` to distinguish repeated
or context-dependent calls. Only configured inspector expressions are evaluated
by GDB.

## Logs and tests

Each managed run writes `debug.log/latest.log`. A new run archives the previous
log with a timestamp. The directory is ignored by Git.

```bash
python3 -m unittest discover -s tests -v
```

Use `--test-timeout-minutes 0` to disable the managed-runner timeout.
The same default may be set with `TRACEFORGE_TEST_TIMEOUT_MINUTES`.

## Security

- Keep TraceForge bound to `127.0.0.1` unless you understand the exposure.
- Do not commit local profiles containing secrets or internal paths.
- Review debugger expressions before adding them to a shared workflow.
- TraceForge verifies target ownership and, by default, the target executable.
