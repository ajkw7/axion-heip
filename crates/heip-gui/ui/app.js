// Frontend logic — the display/interaction layer only. Every actual HE
// operation happens in heip-server (reached through the Rust commands in
// src/commands.rs); this file never talks to the backend directly, only
// through invoke(). Mirrors the callback wiring the old Slint version did
// in main.rs, including the command palette dispatching straight to each
// action's underlying function rather than a disabled button's .click()
// (which browsers silently no-op) — same reasoning the Slint version had
// for calling `ui.invoke_*()` directly: a palette-run action should hit
// the same "create a context first"-style error path a real click would,
// not silently do nothing just because the button happens to be disabled
// right now.

const invoke = window.__TAURI__.core.invoke;
const el = (id) => document.getElementById(id);

// --- State ----------------------------------------------------------------

let busy = false;
let contextReady = false;
let canCompute = false;
let currentTab = 0;
let selectedPreset = "Balanced";
let pipelineOps = [];

// --- Execution log ----------------------------------------------------------

function inferLevel(line) {
  if (line.startsWith("[error]")) return "error";
  if (line.startsWith("[ok]")) return "ok";
  if (line.startsWith("[ppml]") || line.startsWith("[benchmark]") || line.startsWith("[pipeline]")) return "section";
  return "info";
}

function pushLogLines(lines, levelOverride) {
  const list = el("logList");
  const scroll = el("logScroll");
  const wasAtBottom = scroll.scrollTop + scroll.clientHeight >= scroll.scrollHeight - 4;
  for (const line of lines) {
    const row = document.createElement("div");
    row.className = `log-row level-${levelOverride ?? inferLevel(line)}`;
    const bar = document.createElement("div");
    bar.className = "bar";
    const text = document.createElement("div");
    text.className = "text";
    text.textContent = line;
    row.append(bar, text);
    list.appendChild(row);
  }
  if (wasAtBottom) {
    requestAnimationFrame(() => { scroll.scrollTop = scroll.scrollHeight; });
  }
}

el("clearLogBtn").addEventListener("click", () => { el("logList").innerHTML = ""; });

// --- Busy / button state -----------------------------------------------------

// Shows the busy state on the button that was actually clicked, not off
// in a header status pill disconnected from whatever's running - restores
// its original label once done. Reuses the same pulsing-dots animation
// that used to live in the header, just relocated onto the button itself.
// Stays disabled like every other button during busy (see updateButtonStates)
// but keeps full opacity via .busy:disabled in app.css, so it still reads
// clearly instead of dimming along with the ones that are just blocked.
function setButtonBusy(btnId, v) {
  if (!btnId) return;
  const btn = el(btnId);
  if (v) {
    btn.dataset.label = btn.textContent;
    btn.classList.add("busy");
    btn.innerHTML = `Working<span class="busy-dots"><i></i><i></i><i></i></span>`;
  } else if (btn.dataset.label !== undefined) {
    btn.textContent = btn.dataset.label;
    delete btn.dataset.label;
    btn.classList.remove("busy");
  }
}

function setBusy(v, btnId) {
  busy = v;
  setButtonBusy(btnId, v);
  updateButtonStates();
}

// Sets both the disabled state and a `title` tooltip explaining *why* —
// greying a button out without saying what unblocks it just moves the
// confusion from "why won't this work" to "why is this grey", which
// isn't actually more intuitive. `reason` is only ever shown while the
// button is disabled; it's cleared otherwise so hovering an enabled
// button doesn't show stale leftover text.
function setBtn(id, disabled, reason) {
  const btn = el(id);
  btn.disabled = disabled;
  btn.title = disabled ? reason ?? "" : "";
}

function updateButtonStates() {
  const busyReason = "Working — please wait for the current operation to finish";
  setBtn("createContextBtn", busy, busyReason);
  setBtn("encryptABtn", busy || !contextReady, busy ? busyReason : "Create a context first");
  setBtn("encryptBBtn", busy || !contextReady, busy ? busyReason : "Create a context first");
  const computeReason = busy ? busyReason : "Encrypt both Vector A and Vector B first";
  setBtn("opAddBtn", busy || !canCompute, computeReason);
  setBtn("opMulBtn", busy || !canCompute, computeReason);
  setBtn("opDotBtn", busy || !canCompute, computeReason);
  setBtn("runBenchmarkBtn", busy || !contextReady, busy ? busyReason : "Create a context first");
  setBtn("runPpmlLinearBtn", busy, busyReason);
  setBtn("runPpmlLogisticBtn", busy, busyReason);
  setBtn("runPpmlNnBtn", busy, busyReason);
  document.querySelectorAll(".btn[data-op]").forEach((btn) => { btn.disabled = busy; btn.title = busy ? busyReason : ""; });
  const pipelineReason = busy ? busyReason : "Add at least one op from the palette above first";
  setBtn("runPipelineBtn", busy || pipelineOps.length === 0, pipelineReason);
  setBtn("pipelineClearBtn", busy || pipelineOps.length === 0, pipelineReason);
}

async function run(commandName, args, btnId) {
  setBusy(true, btnId);
  try {
    const result = await invoke(commandName, args);
    applyResult(result);
  } catch (e) {
    pushLogLines([`[error] ${e}`]);
  } finally {
    setBusy(false, btnId);
  }
}

function applyResult(result) {
  if (!result) return;
  if (result.log_lines) pushLogLines(result.log_lines);
  if ("context_info" in result) el("contextInfo").textContent = result.context_info;
  if ("context_ready" in result) contextReady = result.context_ready;
  if ("can_compute" in result) canCompute = result.can_compute;
  if ("ct_a_info" in result) el("ctAInfo").textContent = result.ct_a_info;
  if ("ct_b_info" in result) el("ctBInfo").textContent = result.ct_b_info;
  updateButtonStates();
}

// --- Tabs -------------------------------------------------------------------

const tabs = Array.from(document.querySelectorAll(".tab"));
const panels = Array.from(document.querySelectorAll(".tab-panel"));

function setTab(i) {
  currentTab = i;
  tabs.forEach((t, idx) => t.classList.toggle("active", idx === i));
  panels.forEach((p, idx) => p.classList.toggle("active", idx === i));
  const activeTab = tabs[i];
  const underline = el("tabUnderline");
  underline.style.width = `${activeTab.offsetWidth}px`;
  underline.style.transform = `translateX(${activeTab.offsetLeft}px)`;
}
tabs.forEach((t, i) => t.addEventListener("click", () => setTab(i)));
window.addEventListener("resize", () => setTab(currentTab));

// --- Theme --------------------------------------------------------------

const root = document.documentElement;
function toggleTheme() {
  const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  el("themeBtn").textContent = next === "dark" ? "🌙 Dark" : "☀️ Light";
}
el("themeBtn").addEventListener("click", toggleTheme);

// --- Context tab --------------------------------------------------------

document.querySelectorAll(".chip[data-preset]").forEach((chip) => {
  chip.addEventListener("click", () => {
    selectedPreset = chip.dataset.preset;
    document.querySelectorAll(".chip[data-preset]").forEach((c) => c.classList.toggle("selected", c === chip));
  });
});

function doCreateContext() { run("create_context", { preset: selectedPreset }, "createContextBtn"); }
el("createContextBtn").addEventListener("click", doCreateContext);

// --- Encrypted arithmetic tab ---------------------------------------------

function doEncryptA() { run("encrypt_a", { vector: el("vectorA").value }, "encryptABtn"); }
function doEncryptB() { run("encrypt_b", { vector: el("vectorB").value }, "encryptBBtn"); }
function doOpAdd() { run("op_add", undefined, "opAddBtn"); }
function doOpMul() { run("op_mul", undefined, "opMulBtn"); }
function doOpDot() { run("op_dot", undefined, "opDotBtn"); }
el("encryptABtn").addEventListener("click", doEncryptA);
el("encryptBBtn").addEventListener("click", doEncryptB);
el("opAddBtn").addEventListener("click", doOpAdd);
el("opMulBtn").addEventListener("click", doOpMul);
el("opDotBtn").addEventListener("click", doOpDot);

// --- Benchmark & PPML tab ------------------------------------------------

function doRunBenchmark() { run("run_benchmark", { vectorA: el("vectorA").value, vectorB: el("vectorB").value }, "runBenchmarkBtn"); }
function doPpmlLinear() { run("run_ppml_linear", undefined, "runPpmlLinearBtn"); }
function doPpmlLogistic() { run("run_ppml_logistic", undefined, "runPpmlLogisticBtn"); }
function doPpmlNn() { run("run_ppml_nn", undefined, "runPpmlNnBtn"); }
el("runBenchmarkBtn").addEventListener("click", doRunBenchmark);
el("runPpmlLinearBtn").addEventListener("click", doPpmlLinear);
el("runPpmlLogisticBtn").addEventListener("click", doPpmlLogistic);
el("runPpmlNnBtn").addEventListener("click", doPpmlNn);

// --- Pipeline builder tab --------------------------------------------------

function renderPipeline() {
  const container = el("pipelineChips");
  el("pipelineLabel").textContent = `PIPELINE (encrypt → ${pipelineOps.length === 0 ? "…" : ""})`;
  container.innerHTML = "";
  if (pipelineOps.length === 0) {
    const empty = document.createElement("span");
    empty.className = "dim";
    empty.id = "pipelineEmpty";
    empty.textContent = "(empty — add ops from the palette above)";
    container.appendChild(empty);
  } else {
    const enc = document.createElement("span");
    enc.className = "dim";
    enc.textContent = "encrypt";
    container.appendChild(enc);
    for (const op of pipelineOps) {
      const arrow = document.createElement("span");
      arrow.className = "dim";
      arrow.textContent = "→";
      const chip = document.createElement("span");
      chip.className = "chip glass selected";
      chip.style.cursor = "default";
      chip.textContent = op;
      container.append(arrow, chip);
    }
  }
  updateButtonStates();
}

document.querySelectorAll(".btn[data-op]").forEach((btn) => {
  btn.addEventListener("click", () => {
    pipelineOps.push(btn.dataset.op);
    renderPipeline();
  });
});
function doPipelineClear() { pipelineOps = []; renderPipeline(); }
function doRunPipeline() { run("run_pipeline", { ops: pipelineOps }, "runPipelineBtn"); }
el("pipelineClearBtn").addEventListener("click", doPipelineClear);
el("runPipelineBtn").addEventListener("click", doRunPipeline);

// --- Command palette (Ctrl+K) ---------------------------------------------
//
// Kept as one flat list so a keyboard-only user can reach any action
// (including ones on a tab they haven't switched to) without navigating
// tabs first — same rationale as the Slint version's PALETTE_COMMANDS.

const PALETTE_COMMANDS = [
  "Go to: Workspace tab",
  "Go to: PPML Demos tab",
  "Go to: Pipeline Builder tab",
  "Create Context",
  "Encrypt A",
  "Encrypt B",
  "Add (A + B)",
  "Multiply (A * B)",
  "Dot Product (A . B)",
  "Run Benchmark Suite",
  "Run Linear Regression Demo",
  "Run Logistic Regression Demo",
  "Run Neural Net Demo",
  "Clear Pipeline",
  "Run Pipeline",
  "Toggle Dark/Light Theme",
  "Clear Execution Log",
];

function dispatchPaletteCommand(command) {
  switch (command) {
    case "Go to: Workspace tab": setTab(0); break;
    case "Go to: PPML Demos tab": setTab(1); break;
    case "Go to: Pipeline Builder tab": setTab(2); break;
    case "Create Context": doCreateContext(); break;
    case "Encrypt A": doEncryptA(); break;
    case "Encrypt B": doEncryptB(); break;
    case "Add (A + B)": doOpAdd(); break;
    case "Multiply (A * B)": doOpMul(); break;
    case "Dot Product (A . B)": doOpDot(); break;
    case "Run Benchmark Suite": doRunBenchmark(); break;
    case "Run Linear Regression Demo": doPpmlLinear(); break;
    case "Run Logistic Regression Demo": doPpmlLogistic(); break;
    case "Run Neural Net Demo": doPpmlNn(); break;
    case "Clear Pipeline": doPipelineClear(); break;
    case "Run Pipeline": doRunPipeline(); break;
    case "Toggle Dark/Light Theme": toggleTheme(); break;
    case "Clear Execution Log": el("clearLogBtn").click(); break;
  }
}

let paletteMatches = PALETTE_COMMANDS;
let paletteHighlight = 0;

function renderPalette() {
  const list = el("paletteList");
  list.innerHTML = "";
  if (paletteMatches.length === 0) {
    const empty = document.createElement("div");
    empty.className = "palette-empty";
    empty.textContent = "No matching commands";
    list.appendChild(empty);
    return;
  }
  paletteMatches.forEach((cmd, i) => {
    const item = document.createElement("div");
    item.className = `palette-item${i === paletteHighlight ? " highlighted" : ""}`;
    item.textContent = cmd;
    item.addEventListener("click", () => runPaletteCommand(cmd));
    list.appendChild(item);
  });
}

function runPaletteCommand(cmd) {
  dispatchPaletteCommand(cmd);
  closePalette();
}

function openPalette() {
  el("paletteOverlay").hidden = false;
  el("paletteInput").value = "";
  paletteMatches = PALETTE_COMMANDS;
  paletteHighlight = 0;
  renderPalette();
  el("paletteInput").focus();
}
function closePalette() {
  el("paletteOverlay").hidden = true;
}

el("paletteBtn").addEventListener("click", openPalette);
el("paletteOverlay").addEventListener("click", (e) => { if (e.target === el("paletteOverlay")) closePalette(); });
el("paletteInput").addEventListener("input", () => {
  const q = el("paletteInput").value.toLowerCase();
  paletteMatches = q === "" ? PALETTE_COMMANDS : PALETTE_COMMANDS.filter((c) => c.toLowerCase().includes(q));
  paletteHighlight = 0;
  renderPalette();
});
el("paletteInput").addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") { e.preventDefault(); paletteHighlight = Math.min(paletteHighlight + 1, paletteMatches.length - 1); renderPalette(); }
  else if (e.key === "ArrowUp") { e.preventDefault(); paletteHighlight = Math.max(paletteHighlight - 1, 0); renderPalette(); }
  else if (e.key === "Enter" && paletteMatches.length > 0) { runPaletteCommand(paletteMatches[paletteHighlight]); }
});

// --- Global keyboard shortcuts --------------------------------------------

document.addEventListener("keydown", (e) => {
  const paletteOpen = !el("paletteOverlay").hidden;
  if (e.key === "Escape" && paletteOpen) { closePalette(); return; }
  if (paletteOpen) return; // let the palette's own input handle typing

  if (e.ctrlKey && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
  else if (e.ctrlKey && e.key.toLowerCase() === "l") { e.preventDefault(); el("clearLogBtn").click(); }
  else if (e.ctrlKey && e.key === "1") { setTab(0); }
  else if (e.ctrlKey && e.key === "2") { setTab(1); }
  else if (e.ctrlKey && e.key === "3") { setTab(2); }
});

// --- Init -----------------------------------------------------------------

pushLogLines(["Welcome to HEIP."], "section");
renderPipeline();
requestAnimationFrame(() => setTab(0));
