// The demo page: controls, step logs, results, and downloads. All the work
// happens in worker.js (Haskell and Python); this file only talks to it.

const $ = (id) => document.getElementById(id);

// Worker calls ------------------------------------------------------------------------

const worker = new Worker("worker.js", { type: "module" });
const pending = new Map();
let nextId = 1;

worker.onmessage = (e) => {
  const { id, kind } = e.data;
  const p = pending.get(id);
  if (!p) return;
  if (kind === "event") {
    const ev = e.data.event;
    if (ev.type === "keys") showKeys(ev.info);
    else if (p.onEvent) p.onEvent(ev);
  } else {
    pending.delete(id);
    if (kind === "done") p.resolve(e.data.result);
    else p.reject(new Error(e.data.message));
  }
};

function call(cmd, args, onEvent) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject, onEvent });
    worker.postMessage({ id, cmd, args });
  });
}

// One operation at a time: the worker runs them in turn anyway.
let busy = false;
let loaded = false;

function setEnabled() {
  for (const el of document.querySelectorAll(".needs-engine")) el.disabled = busy || !loaded;
  for (const el of document.querySelectorAll(".run-scenario")) el.disabled = busy || !loaded;
  $("load").disabled = busy || loaded;
}

async function exclusive(errorBox, fn) {
  if (busy) return;
  busy = true;
  setEnabled();
  if (errorBox) errorBox.innerHTML = "";
  try {
    return await fn();
  } catch (err) {
    if (errorBox) errorBox.append(el("p", { class: "error" }, "Error: " + err.message));
    else throw err;
  } finally {
    busy = false;
    setEnabled();
  }
}

// DOM helpers ---------------------------------------------------------------------------------

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of children) if (c !== null && c !== undefined) e.append(c);
  return e;
}

const typeset = (node) => window.typeset && window.typeset(node);

const LONG = 40;

// A long value is shortened, with a link to show all of it.
function valueNode(v) {
  if (v === null || v === undefined) return el("span", { class: "mono" }, "none");
  if (Array.isArray(v)) {
    const full = el("div", { class: "mono list", hidden: "" }, ...v.map((x) => el("div", {}, x)));
    const first = v.length ? shortText(v[0]) + (v.length > 1 ? ", …" : "") : "";
    const head = el("span", { class: "mono" }, `${v.length} value${v.length === 1 ? "" : "s"}: ${first} `);
    const link = el("a", { href: "#" }, "[show all]");
    link.onclick = (e) => {
      e.preventDefault();
      full.hidden = !full.hidden;
      link.textContent = full.hidden ? "[show all]" : "[hide]";
    };
    return el("span", {}, head, link, full);
  }
  const s = String(v);
  if (s.length <= LONG) return el("span", { class: "mono" }, s);
  const span = el("span", { class: "mono" }, shortText(s));
  const link = el("a", { href: "#" }, " [more]");
  link.onclick = (e) => {
    e.preventDefault();
    const open = link.textContent === " [less]";
    span.textContent = open ? shortText(s) : s;
    link.textContent = open ? " [more]" : " [less]";
  };
  return el("span", {}, span, link);
}

function shortText(s) {
  return s.length <= LONG ? s : s.slice(0, 32) + "…";
}

function dataList(data) {
  return el("div", {}, ...(data || []).map(([label, value]) => el("div", { class: "datum" }, el("span", { class: "label" }, label + ": "), valueNode(value))));
}

function partyClass(party) {
  const p = party.toLowerCase();
  for (const name of ["alice", "bob", "charlie", "victor", "attacker"]) if (p.startsWith(name)) return name;
  return "";
}

// A log table: Step | Party | Action | Data | Time.
function newLog(container) {
  container.innerHTML = "";
  const body = el("tbody");
  container.append(el("table", { class: "log" },
    el("thead", {}, el("tr", {}, el("th", {}, "Step"), el("th", {}, "Party"), el("th", {}, "Action"), el("th", {}, "Data"), el("th", {}, "Time"))),
    body));
  return (row) => {
    const action = el("td", {}, row.action || "");
    if (row.details) {
      action.append(el("details", {}, el("summary", {}, row.details.title), dataList(row.details.data)));
    }
    const tr = el("tr", {},
      el("td", { class: "step" }, row.step || ""),
      el("td", { class: "party " + partyClass(row.party || "") }, row.party || ""),
      action,
      el("td", { class: "data" }, dataList(row.data)),
      el("td", { class: "time" }, row.ms === undefined ? "" : (row.ms / 1000).toFixed(1) + " s"));
    body.append(tr);
    typeset(tr);
  };
}

function outcomeBox(container, outcome, distance, tau) {
  const text = {
    EXACT: "EXACT: these exact pixels were witnessed by a trusted Charlie and signed by Alice.",
    PERCEPTUAL: `PERCEPTUAL: the image looks like a witnessed one (pHash distance ${distance} ≤ τ = ${tau}). This is a weaker claim than EXACT and is not cryptographic.`,
    NONE: distance !== null && distance !== undefined
      ? `NONE: the watermark's signature verifies, but the image looks different (pHash distance ${distance} > τ = ${tau}).`
      : "NONE: no valid signature was found for this image.",
  }[outcome];
  container.append(el("div", { class: "outcome " + outcome.toLowerCase() }, text));
}

function showOutputs(container, outputs) {
  const list = el("ul", { class: "downloads" });
  for (const o of outputs) {
    const blob = new Blob([o.data], { type: o.mime });
    const url = URL.createObjectURL(blob);
    const li = el("li", {}, el("a", { href: url, download: o.name }, o.name), ` (${(blob.size / 1024).toFixed(1)} KB)` + (o.note ? ": " : ""), o.note || "");
    if (o.preview) li.append(el("br"), el("img", { src: url, class: "preview", alt: o.name }));
    list.append(li);
  }
  container.append(el("p", {}, el("b", {}, "Downloads:")), list);
  typeset(list);
}

// Image choices -------------------------------------------------------------------------------

const choices = {};

function fileChoice(inputId, key, labelId) {
  $(inputId).addEventListener("change", async () => {
    const file = $(inputId).files[0];
    if (!file) return;
    choices[key] = { kind: "upload", bytes: new Uint8Array(await file.arrayBuffer()), stem: file.name.replace(/\.[^.]+$/, "") };
    if (labelId) $(labelId).textContent = "Chosen: " + file.name;
  });
}

function sampleChoice(buttonId, key, inputId, labelId) {
  $(buttonId).addEventListener("click", () => {
    const seed = 1 + Math.floor(Math.random() * 999);
    choices[key] = { kind: "sample", seed, stem: `sample-${seed}` };
    $(inputId).value = "";
    $(labelId).textContent = `Chosen: synthetic sample #${seed} (640×480)`;
  });
}

// Loading and keys --------------------------------------------------------------------------------

$("load").addEventListener("click", () => exclusive(null, async () => {
  const status = $("load-status");
  const t0 = performance.now();
  try {
    await call("init", {}, (ev) => { if (ev.type === "status") status.textContent = ev.text; });
  } catch (err) {
    status.textContent = "Loading failed: " + err.message;
    return;
  }
  loaded = true;
  status.textContent = `Ready (loaded in ${((performance.now() - t0) / 1000).toFixed(0)} s).`;
  showScenarios(await call("scenarios"));
}));

function showKeys(info) {
  const s = info.summary;
  $("keys-text").value = JSON.stringify(info.keys, null, 2);
  const rows = [
    ["Profile", `${s.profile} ($k = ${s.k}$-bit modulus, $n = ${s.n_bits}$-bit digest)`],
    ["Alice's public key", null, [["$N$", s.N], ["$e$", String(s.e)]]],
    ["Membership tree", `epoch ${s.epoch}, ${s.member_slots} slots; Charlie is at $i_T = ${s.member_index}$`, [["$T$", s.T]]],
    ["Charlie", `${s.leaves_used} of ${s.leaves_total} one-time keys used`, [["$R_C$", s.root_c]]],
    ["Circuit $\\mathcal{C}_{N,T}$", `${s.gates.and.toLocaleString("en")} AND, ${s.gates.xor.toLocaleString("en")} XOR, ${s.gates.inv.toLocaleString("en")} INV gates; ${s.bob_inputs.toLocaleString("en")} input bits for Bob (one OT each); ${(s.table_bytes / 1048576).toFixed(1)} MB of garbled tables`],
  ];
  const table = el("table", { class: "summary" }, ...rows.map(([k, text, data]) =>
    el("tr", {}, el("th", {}, k), el("td", {}, text || "", data ? dataList(data) : null))));
  $("keys-summary").replaceChildren(table);
  typeset(table);
}

$("keys-new").addEventListener("click", () => exclusive(null, async () => {
  const profile = document.querySelector("input[name=profile]:checked").value;
  const status = $("load-status");
  try {
    await call("newKeys", { profile }, (ev) => { if (ev.type === "status") status.textContent = ev.text; });
    status.textContent = `New ${profile} keys ready.`;
  } catch (err) {
    status.textContent = "Key generation failed: " + err.message;
  }
}));

$("keys-use").addEventListener("click", () => exclusive(null, async () => {
  try {
    await call("useKeys", { text: $("keys-text").value });
    $("load-status").textContent = "Using the pasted keys.";
  } catch (err) {
    alert("These keys cannot be used: " + err.message);
  }
}));

$("keys-copy").addEventListener("click", () => navigator.clipboard.writeText($("keys-text").value));

// 1. Sign ----------------------------------------------------------------------------------------

fileChoice("sign-file", "sign", "sign-chosen");
sampleChoice("sign-sample", "sign", "sign-file", "sign-chosen");

$("sign-run").addEventListener("click", () => exclusive($("sign-out"), async () => {
  const image = choices.sign;
  if (!image) throw new Error("choose an image or a sample first");
  const mode = document.querySelector("input[name=mode]:checked").value;
  const row = newLog($("sign-log"));
  const prog = $("sign-progress");
  const bar = prog.querySelector("progress");
  const label = prog.querySelector("span");
  prog.hidden = false;
  bar.value = 0;
  label.textContent = "";
  try {
    const res = await call("sign", { image, mode, stem: image.stem }, (ev) => {
      if (ev.type === "row") row(ev.row);
      else if (ev.type === "progress") {
        bar.value = ev.bytes / ev.total;
        label.textContent = `garbled tables: ${(ev.bytes / 1048576).toFixed(1)} of ${(ev.total / 1048576).toFixed(1)} MB`;
      }
    });
    showOutputs($("sign-out"), res.outputs);
  } finally {
    prog.hidden = true;
  }
}));

// 2. Verify ---------------------------------------------------------------------------------------

fileChoice("verify-file", "verify", "verify-chosen");
sampleChoice("verify-sample", "verify", "verify-file", "verify-chosen");
$("verify-sidecar-clear").addEventListener("click", () => { $("verify-sidecar").value = ""; });

$("verify-run").addEventListener("click", () => exclusive($("verify-out"), async () => {
  const image = choices.verify;
  if (!image) throw new Error("choose an image or a sample first");
  const side = $("verify-sidecar").files[0];
  const sidecarText = side ? await side.text() : null;
  const row = newLog($("verify-log"));
  const res = await call("verify", { image, sidecarText }, (ev) => { if (ev.type === "row") row(ev.row); });
  outcomeBox($("verify-out"), res.outcome, res.distance, res.tau);
}));

// 3. Transplant -----------------------------------------------------------------------------------

fileChoice("tp-source", "tpSource", "tp-source-chosen");
fileChoice("tp-target", "tpTarget", "tp-target-chosen");
sampleChoice("tp-sample", "tpTarget", "tp-target", "tp-target-chosen");

$("tp-run").addEventListener("click", () => exclusive($("tp-out"), async () => {
  if (!choices.tpSource) throw new Error("choose the signed image first");
  if (!choices.tpTarget) throw new Error("choose a target image or a sample first");
  const row = newLog($("tp-log"));
  const res = await call("transplant", { source: choices.tpSource, target: choices.tpTarget, stem: choices.tpTarget.stem }, (ev) => { if (ev.type === "row") row(ev.row); });
  outcomeBox($("tp-out"), res.outcome, res.distance, res.tau);
  showOutputs($("tp-out"), res.outputs);
}));

// Adversary demos -----------------------------------------------------------------------------------

function showScenarios({ haskell, python }) {
  const all = [
    ...haskell.map((s) => ({ ...s, lang: "haskell" })),
    ...python.map((s) => ({ ...s, lang: "python", party: "Victor", goal: "—" })),
  ];
  const body = el("tbody");
  for (const s of all) {
    const log = el("pre", { class: "scenario-log" });
    const logRow = el("tr", { hidden: "" }, el("td", { colspan: "5" }, log));
    const button = el("button", { class: "run-scenario" }, "Run");
    button.onclick = () => exclusive(null, async () => {
      logRow.hidden = false;
      log.textContent = "";
      try {
        const r = await call("runScenario", { lang: s.lang, id: s.id }, (ev) => { if (ev.type === "line") log.textContent += ev.text + "\n"; });
        log.textContent += `\n${r.ok ? "Behaved as expected." : "UNEXPECTED outcome."}\n`;
      } catch (err) {
        log.textContent += "\nError: " + err.message + "\n";
      }
    });
    body.append(
      el("tr", {},
        el("td", { class: "party " + partyClass(s.party) }, s.party),
        el("td", {}, el("b", {}, s.title), el("br"), el("span", { class: "small" }, s.description)),
        el("td", {}, s.goal),
        el("td", {}, s.expected),
        el("td", {}, button)),
      logRow);
  }
  const table = el("table", { class: "log scenarios" },
    el("thead", {}, el("tr", {}, el("th", {}, "Party"), el("th", {}, "Scenario"), el("th", {}, "Goal"), el("th", {}, "Expected"), el("th", {}, ""))),
    body);
  $("attacks").replaceChildren(
    el("p", {}, "Goals G1–G5 are listed in the specification (§2.1). Protocol-level scenarios use a fixed test setup, independent of the keys above."),
    table);
  setEnabled();
}

setEnabled();
