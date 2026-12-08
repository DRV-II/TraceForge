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

## Security

- Keep TraceForge bound to `127.0.0.1` unless you understand the exposure.
- Do not commit local profiles containing secrets or internal paths.
- Review debugger expressions before adding them to a shared workflow.
- TraceForge verifies target ownership and, by default, the target executable.
