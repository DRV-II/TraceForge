"use strict";

const params = new URLSearchParams(window.location.search);
const token = params.get("token") || sessionStorage.getItem("native-debug-token") || "";
if (token) {
  sessionStorage.setItem("native-debug-token", token);
  history.replaceState({}, document.title, window.location.pathname);
}

const ui = {
  statePill: document.getElementById("state-pill"),
  appTitle: document.getElementById("app-title"),
  viewLabel: document.getElementById("view-label"),
  pidLabel: document.getElementById("pid-label"),
  start: document.getElementById("start-button"),
  run: document.getElementById("run-button"),
  continue: document.getElementById("continue-button"),
  detach: document.getElementById("detach-button"),
  advanced: [...document.querySelectorAll("[data-action]")],
  actionMessage: document.getElementById("action-message"),
  stageList: document.getElementById("stage-list"),
  testTitle: document.getElementById("test-title"),
  progress: document.getElementById("progress-label"),
  stageKind: document.getElementById("stage-kind"),
  stageTitle: document.getElementById("stage-title"),
  explanation: document.getElementById("stage-explanation"),
  functionName: document.getElementById("function-name"),
  expectedInput: document.getElementById("expected-input"),
  expectedOutput: document.getElementById("expected-output"),
  valuesSection: document.getElementById("values-section"),
  values: document.getElementById("observed-values"),
  sourceName: document.getElementById("source-name"),
  sourceLocation: document.getElementById("source-location"),
  sourceCode: document.getElementById("source-code"),
  stack: document.getElementById("stack-list"),
  sqlOutput: document.getElementById("sql-output"),
  runnerTitle: document.getElementById("runner-title"),
  environment: document.getElementById("environment-list"),
  warnings: document.getElementById("warnings"),
  clearOutput: document.getElementById("clear-output"),
  previousStop: document.getElementById("previous-stop"),
  nextStop: document.getElementById("next-stop"),
  currentStop: document.getElementById("current-stop"),
  sourceBack: document.getElementById("source-back"),
  sourceForward: document.getElementById("source-forward"),
  sourceOrigin: document.getElementById("source-origin"),
};

let stages = [];
let stageStates = new Map();
let currentStage = null;
let currentStatus = { state: "LOADING" };
let requestPending = false;
let stopHistory = [];
let displayedHistoryIndex = -1;
let reviewingStaticStage = false;
let sourceRequestSerial = 0;
let sourceNavigation = [];
let sourceNavigationIndex = -1;
let navigableSymbols = new Set();
const nonFunctionTokens = new Set([
  "if", "for", "while", "switch", "sizeof", "return", "defined",
]);

async function api(path, method = "GET") {
  const separator = path.includes("?") ? "&" : "?";
  const response = await fetch(`${path}${separator}token=${encodeURIComponent(token)}`, {
    method,
    headers: { "X-Debug-Token": token },
  });
  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || `${response.status} ${response.statusText}`);
  }
  return payload;
}

function setActionMessage(message, isError = false) {
  ui.actionMessage.textContent = message;
  ui.actionMessage.style.color = isError ? "var(--red)" : "var(--muted)";
}

function stateClass(state) {
  if (["READY", "COMPLETED"].includes(state)) return "ready";
  if (["STARTING", "TEST_RUNNING", "RUNNING", "DETACHING"].includes(state)) return "running";
  if (state === "STOPPED") return "stopped";
  if (state === "ERROR") return "error";
  return "neutral";
}

function renderStatus(status) {
  currentStatus = status;
  ui.statePill.textContent = status.state;
  ui.statePill.className = `pill ${stateClass(status.state)}`;
  ui.viewLabel.textContent = status.profile_id;
  ui.pidLabel.textContent = status.target_pid ? `Target PID ${status.target_pid}` : "No target PID";

  const idle = status.state === "IDLE";
  const ready = ["READY", "COMPLETED"].includes(status.state);
  const stopped = status.state === "STOPPED";
  const attached = !["IDLE", "LOADING"].includes(status.state);
  const reviewingHistory = isReviewingHistory();
  ui.start.disabled = requestPending || !idle;
  ui.run.disabled = requestPending || !ready || !status.can_run;
  ui.continue.disabled = requestPending || !stopped || reviewingHistory;
  ui.detach.disabled = requestPending || !attached;
  ui.advanced.forEach((button) => {
    button.disabled = requestPending || !stopped || reviewingHistory;
  });

  renderEnvironment(status);
  updateHistoryControls();
}

function isReviewingHistory() {
  return reviewingStaticStage
    || (displayedHistoryIndex >= 0 && displayedHistoryIndex < stopHistory.length - 1);
}

function updateHistoryControls() {
  const lastIndex = stopHistory.length - 1;
  ui.previousStop.disabled = displayedHistoryIndex <= 0;
  ui.nextStop.disabled = displayedHistoryIndex < 0 || displayedHistoryIndex >= lastIndex;
  ui.currentStop.disabled = lastIndex < 0 || !isReviewingHistory();
}

function renderEnvironment(status) {
  if (status.environment) {
    ui.environment.replaceChildren();
    status.environment.forEach((entry) => {
      const dt = document.createElement("dt");
      const dd = document.createElement("dd");
      dt.textContent = entry.label;
      dd.textContent = entry.value ?? "—";
      ui.environment.append(dt, dd);
    });
    const warnings = status.breakpoint_warnings || [];
    ui.warnings.classList.toggle("hidden", warnings.length === 0);
    ui.warnings.textContent = warnings.join("\n");
    return;
  }
  const warnings = status.breakpoint_warnings || [];
  ui.warnings.classList.toggle("hidden", warnings.length === 0);
  ui.warnings.textContent = warnings.join("\n");
}

function renderStages() {
  ui.stageList.replaceChildren();
  stages.forEach((stage, index) => {
    const item = document.createElement("li");
    item.className = `stage-item ${stageStates.get(stage.id) || "waiting"}`;
    item.dataset.stageId = stage.id;
    item.tabIndex = 0;
    item.addEventListener("click", () => showStageHistory(stage));
    item.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        showStageHistory(stage);
      }
    });
    const marker = document.createElement("span");
    marker.className = "stage-marker";
    marker.textContent = stageStates.get(stage.id) === "complete" ? "✓" : String(index + 1);
    const copy = document.createElement("div");
    copy.className = "stage-copy";
    const title = document.createElement("strong");
    title.textContent = stage.title;
    const type = document.createElement("span");
    type.textContent = stage.kind === "mapped" ? "Mapped source stage" : "Live native breakpoint";
    copy.append(title, type);
    item.append(marker, copy);
    ui.stageList.append(item);
  });
  const completed = [...stageStates.values()].filter((value) => value === "complete").length;
  ui.progress.textContent = `${completed} / ${stages.length} stages`;
}

function resetStages(clearHistory = true) {
  stageStates = new Map(stages.map((stage) => [stage.id, "waiting"]));
  currentStage = null;
  if (clearHistory) {
    stopHistory = [];
    displayedHistoryIndex = -1;
    reviewingStaticStage = false;
  }
  renderStages();
  updateHistoryControls();
}

function activateStage(stage) {
  if (!stage) return;
  if (currentStage && currentStage.id !== stage.id) {
    stageStates.set(currentStage.id, "complete");
  }
  currentStage = stage;
  stageStates.set(stage.id, "current");
  renderStages();
  const active = ui.stageList.querySelector(`[data-stage-id="${CSS.escape(stage.id)}"]`);
  active?.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

function renderStage(stage, stop, values, activate = true, historyLabel = "") {
  if (!stage) {
    ui.stageKind.textContent = historyLabel || "Advanced stop";
    ui.stageTitle.textContent = "Stopped outside the guided workflow";
    ui.explanation.textContent = "Use the native stack and source view, then continue to the next guided breakpoint.";
    ui.expectedInput.textContent = "—";
    ui.expectedOutput.textContent = "Next guided breakpoint";
  } else {
    if (activate) activateStage(stage);
    ui.stageKind.textContent = historyLabel
      || (stage.kind === "mapped" ? "Mapped source stage" : "Observed native stage");
    ui.stageTitle.textContent = stage.title;
    ui.explanation.textContent = stage.explanation;
    ui.expectedInput.textContent = stage.expected_input;
    ui.expectedOutput.textContent = stage.expected_output;
  }
  ui.functionName.textContent = stop?.function || "No function";
  ui.values.replaceChildren();
  (values || []).forEach((item) => {
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = item.label;
    dd.textContent = item.value;
    ui.values.append(dt, dd);
  });
  ui.valuesSection.classList.toggle("hidden", !values || values.length === 0);
}

function renderStack(frames) {
  ui.stack.replaceChildren();
  if (!frames || frames.length === 0) {
    const item = document.createElement("li");
    item.className = "muted";
    item.textContent = "Stack unavailable.";
    ui.stack.append(item);
    return;
  }
  frames.forEach((frame) => {
    const item = document.createElement("li");
    const label = frame.error
      || `${frame.level ?? "?"}  ${frame.func ?? "unknown"}  ${frame.file ?? ""}:${frame.line ?? ""}`;
    if (
      !frame.error
      && frame.fullname
      && frame.line
      && navigableSymbols.has(frame.func)
    ) {
      const button = document.createElement("button");
      button.className = "stack-frame-link";
      button.textContent = label;
      button.title = `Open ${frame.func ?? frame.file} source`;
      button.addEventListener("click", () => {
        navigateToSource(frame.fullname, frame.line);
      });
      item.append(button);
    } else {
      item.textContent = label;
    }
    ui.stack.append(item);
  });
}

function resetSourceNavigation() {
  sourceNavigation = [];
  sourceNavigationIndex = -1;
  updateSourceNavigationControls();
}

function updateSourceNavigationControls() {
  ui.sourceBack.disabled = sourceNavigationIndex < 0;
  ui.sourceForward.disabled = sourceNavigationIndex < 0
    || sourceNavigationIndex >= sourceNavigation.length - 1;
  ui.sourceOrigin.disabled = sourceNavigationIndex <= 0;
}

function appendSourceText(row, sourceLine) {
  const text = sourceLine.text;
  const symbolPattern = /\b([A-Za-z_][A-Za-z0-9_]*)\b/g;
  let lastIndex = 0;
  let match;
  while ((match = symbolPattern.exec(text)) !== null) {
    row.append(document.createTextNode(text.slice(lastIndex, match.index)));
    const symbol = match[1];
    if (nonFunctionTokens.has(symbol) || !navigableSymbols.has(symbol)) {
      row.append(document.createTextNode(symbol));
    } else {
      const button = document.createElement("button");
      button.className = "source-symbol";
      button.textContent = symbol;
      button.title = `Open source for ${symbol}`;
      button.addEventListener("click", () => {
        navigateToSymbol(symbol, sourceLine.number);
      });
      row.append(button);
    }
    lastIndex = match.index + symbol.length;
  }
  row.append(document.createTextNode(text.slice(lastIndex)));
}

function displaySource(source) {
  ui.sourceName.textContent = source.path.split("/").pop();
  if (source.symbol) {
    const range = source.symbol_end
      ? `lines ${source.symbol_start}-${source.symbol_end}`
      : `line ${source.line}`;
    const kind = source.symbol_kind || "symbol";
    ui.sourceLocation.textContent = `${source.symbol} · ${kind} · ${range}${source.truncated ? " · truncated" : ""}`;
  } else {
    ui.sourceLocation.textContent = source.full_file
      ? `line ${source.line} · full file`
      : `line ${source.line}`;
  }
  ui.sourceCode.replaceChildren();
  source.lines.forEach((sourceLine) => {
    const row = document.createElement("span");
    row.className = `source-line ${sourceLine.number === source.line ? "current" : ""}`;
    const number = document.createElement("span");
    number.className = "line-number";
    number.textContent = sourceLine.number;
    row.append(number);
    appendSourceText(row, sourceLine);
    ui.sourceCode.append(row);
  });
  ui.sourceCode.querySelector(".current")?.scrollIntoView({ block: "center" });
}

function rememberSource(source, reset = false) {
  if (reset) {
    sourceNavigation = [{ ...source, navigationKind: "origin" }];
    sourceNavigationIndex = 0;
  } else {
    sourceNavigation = sourceNavigation.slice(0, sourceNavigationIndex + 1);
    sourceNavigation.push(source);
    sourceNavigationIndex = sourceNavigation.length - 1;
  }
  displaySource(source);
  updateSourceNavigationControls();
}

async function navigateToSource(path, line, reset = false) {
  const requestSerial = ++sourceRequestSerial;
  try {
    const source = await api(`/api/source?path=${encodeURIComponent(path)}&line=${line}&full=1`);
    if (requestSerial !== sourceRequestSerial) return;
    rememberSource(
      reset ? source : { ...source, navigationKind: "location" },
      reset,
    );
    if (!reset) setActionMessage(`Showing ${source.path.split("/").pop()}:${source.line}. GDB has not moved.`);
  } catch (error) {
    if (requestSerial !== sourceRequestSerial) return;
    setActionMessage(error.message, true);
  }
}

async function navigateToSymbol(symbol, callLine) {
  const requestSerial = ++sourceRequestSerial;
  const callerSource = sourceNavigation[sourceNavigationIndex];
  setActionMessage(`Finding definition of ${symbol}…`);
  try {
    const source = await api(`/api/symbol?name=${encodeURIComponent(symbol)}`);
    if (requestSerial !== sourceRequestSerial) return;
    if (callerSource && callLine && callerSource.line !== callLine) {
      // Preserve the exact line selected by the user as a separate history
      // entry. Return to call can then restore it without losing Stop source.
      rememberSource({
        ...callerSource,
        line: callLine,
        navigationKind: "callsite",
      });
    }
    rememberSource({ ...source, navigationKind: "definition" });
    setActionMessage(`Showing ${symbol}. GDB remains at the current stop.`);
  } catch (error) {
    if (requestSerial !== sourceRequestSerial) return;
    setActionMessage(error.message, true);
  }
}

function showSourceNavigation(index, message = "Reviewing source navigation history. GDB has not moved.") {
  if (index < 0 || index >= sourceNavigation.length) return;
  sourceRequestSerial += 1;
  sourceNavigationIndex = index;
  displaySource(sourceNavigation[index]);
  updateSourceNavigationControls();
  setActionMessage(message);
}

function returnToSourceCall() {
  if (sourceNavigationIndex < 0) return;
  const current = sourceNavigation[sourceNavigationIndex];
  if (current.navigationKind === "definition" && sourceNavigationIndex > 0) {
    showSourceNavigation(
      sourceNavigationIndex - 1,
      "Returned to the original call site. GDB has not moved.",
    );
    return;
  }
  sourceRequestSerial += 1;
  displaySource(current);
  updateSourceNavigationControls();
  setActionMessage("Recentered the saved call line. GDB has not moved.");
}

function renderSource(stop) {
  if (!stop?.fullname || !stop?.line) {
    sourceRequestSerial += 1;
    resetSourceNavigation();
    ui.sourceName.textContent = stop?.file || "Source unavailable";
    ui.sourceLocation.textContent = stop?.line ? `line ${stop.line}` : "—";
    ui.sourceCode.textContent = "GDB did not provide a readable source path for this stop.";
    return;
  }
  navigateToSource(stop.fullname, stop.line, true);
}

function renderHistoryStop(index, activate = false) {
  if (index < 0 || index >= stopHistory.length) return;
  displayedHistoryIndex = index;
  reviewingStaticStage = false;
  const event = stopHistory[index];
  const position = `Stop ${index + 1} of ${stopHistory.length}`;
  renderStage(event.stage, event.stop, event.values, activate, position);
  renderStack(event.frames);
  renderSource(event.stop);
  setActionMessage(index === stopHistory.length - 1
    ? "Showing the current debugger stop."
    : `Reviewing ${position}. The debugger remains at the current stop.`);
  renderStatus(currentStatus);
}

function showCurrentStop() {
  renderHistoryStop(stopHistory.length - 1);
}

function showStageHistory(stage) {
  for (let index = stopHistory.length - 1; index >= 0; index -= 1) {
    if (stopHistory[index].stage?.id === stage.id) {
      renderHistoryStop(index);
      return;
    }
  }

  reviewingStaticStage = true;
  displayedHistoryIndex = -1;
  renderStage(stage, null, [], false, "Stage overview · no captured stop");
  renderStack([]);
  renderSource(null);
  setActionMessage("This stage has not produced a captured debugger stop in the current run.");
  renderStatus(currentStatus);
}

function restoreStageProgress() {
  stageStates = new Map(stages.map((stage) => [stage.id, "waiting"]));
  currentStage = null;
  stopHistory.forEach((event) => {
    if (!event.stage) return;
    if (currentStage && currentStage.id !== event.stage.id) {
      stageStates.set(currentStage.id, "complete");
    }
    currentStage = event.stage;
    stageStates.set(event.stage.id, "current");
  });
  if (currentStatus.state === "COMPLETED" && currentStage) {
    stageStates.set(currentStage.id, "complete");
  }
  renderStages();
}

function appendRunnerOutput(line) {
  const current = ui.sqlOutput.textContent === "Waiting for runner output…" ? "" : ui.sqlOutput.textContent;
  const updated = `${current}${current ? "\n" : ""}${line}`;
  ui.sqlOutput.textContent = updated.slice(-100000);
  ui.sqlOutput.scrollTop = ui.sqlOutput.scrollHeight;
}

async function post(path, message) {
  if (requestPending) return;
  requestPending = true;
  renderStatus(currentStatus);
  setActionMessage(message);
  try {
    const status = await api(path, "POST");
    renderStatus(status);
  } catch (error) {
    setActionMessage(error.message, true);
  } finally {
    requestPending = false;
    renderStatus(currentStatus);
  }
}

function handleEvent(event) {
  if (event.type === "session.state") {
    renderStatus(event.status);
  } else if (event.type === "session.ready") {
    setActionMessage(`Ready. ${event.breakpoints_installed} breakpoints installed.`);
  } else if (event.type === "test.started") {
    resetStages();
    const plsql = stages.find((stage) => stage.id === "plsql_api");
    if (plsql) activateStage(plsql);
    setActionMessage("Test is running. Waiting for the first native breakpoint.");
  } else if (event.type === "debug.stopped") {
    stopHistory.push(event);
    if (stopHistory.length > 500) stopHistory = stopHistory.slice(-500);
    renderHistoryStop(stopHistory.length - 1, true);
    setActionMessage("Stopped. Review this stage, then continue.");
  } else if (event.type === "debug.resumed") {
    setActionMessage(`Running after ${event.action}.`);
  } else if (event.type === "sql.output") {
    appendRunnerOutput(event.line);
  } else if (event.type === "runner.output") {
    appendRunnerOutput(event.line);
  } else if (event.type === "test.completed") {
    if (currentStage) stageStates.set(currentStage.id, "complete");
    const finalStage = stages.find((stage) => stage.id === "flow_complete");
    if (finalStage) stageStates.set(finalStage.id, "complete");
    renderStages();
    setActionMessage("Managed run passed. Detach safely when finished reviewing.");
  } else if (event.type === "test.failed" || event.type === "error") {
    setActionMessage(event.message || "The test failed.", true);
  } else if (event.type === "session.detached") {
    setActionMessage("Debugger detached. The database was left running.");
  }
}

async function initialize() {
  if (!token) {
    setActionMessage("Missing launch token. Open the complete URL printed by app.py.", true);
    return;
  }
  try {
    const [status, stagePayload, historyPayload, symbolPayload] = await Promise.all([
      api("/api/status"),
      api("/api/stages"),
      api("/api/history"),
      api("/api/symbols"),
    ]);
    stages = stagePayload.stages;
    ui.appTitle.textContent = stagePayload.app_title || "Native Debug Explorer";
    document.title = stagePayload.app_title || "Native Debug Explorer";
    navigableSymbols = new Set(symbolPayload.symbols || []);
    ui.testTitle.textContent = stagePayload.test_title;
    ui.run.textContent = stagePayload.run_label || "Run managed command";
    ui.runnerTitle.textContent = stagePayload.runner_title || "Process output";
    currentStatus = status;
    resetStages(false);
    stopHistory = historyPayload.stops || [];
    restoreStageProgress();
    if (stopHistory.length > 0) {
      renderHistoryStop(stopHistory.length - 1);
    }
    renderStatus(status);
    const events = new EventSource(`/api/events?token=${encodeURIComponent(token)}`);
    events.onmessage = (message) => handleEvent(JSON.parse(message.data));
    events.onerror = () => setActionMessage("Live event connection interrupted; the browser will retry.", true);
  } catch (error) {
    setActionMessage(error.message, true);
  }
}

ui.start.addEventListener("click", () => post("/api/session/start", "Attaching GDB to the configured target…"));
ui.run.addEventListener("click", () => post("/api/test/run", "Starting managed runner…"));
ui.continue.addEventListener("click", () => post("/api/debug/continue", "Continuing to the next stage…"));
ui.detach.addEventListener("click", () => post("/api/session/stop", "Detaching GDB safely…"));
ui.advanced.forEach((button) => {
  button.addEventListener("click", () => post(`/api/debug/${button.dataset.action}`, `${button.textContent}…`));
});
ui.clearOutput.addEventListener("click", () => { ui.sqlOutput.textContent = ""; });
ui.previousStop.addEventListener("click", () => renderHistoryStop(displayedHistoryIndex - 1));
ui.nextStop.addEventListener("click", () => renderHistoryStop(displayedHistoryIndex + 1));
ui.currentStop.addEventListener("click", showCurrentStop);
ui.sourceBack.addEventListener("click", returnToSourceCall);
ui.sourceForward.addEventListener("click", () => showSourceNavigation(sourceNavigationIndex + 1));
ui.sourceOrigin.addEventListener("click", () => showSourceNavigation(0));

initialize();
