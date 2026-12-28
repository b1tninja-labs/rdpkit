// The page: a form, a canvas and input. The protocol is all in the wasm module. Nothing is stored (no localStorage, no
// cookie) and nothing is logged; the password goes from its field into wasm memory and the field is emptied.
"use strict";

const $ = (id) => document.getElementById(id);
const canvas = $("screen");
const g = canvas.getContext("2d", { alpha: false });
const encoder = new TextEncoder();
const decoder = new TextDecoder();
let bridge = null;
let phase = "starting";
let lastStatus = "";
let stopped = "";
let probed = "";
let follow = false, asked = "", notice = "";

function showError(text) {
  $("error").textContent = text;
  $("error").hidden = !text;
}

// ---- status and picture ----

// The state line is one line, cut short when long (style.css says why); its tooltip has all of it.
function showState(size) {
  const text = phase + size + (notice ? " - " + notice : "");
  $("state").textContent = text;
  $("state").title = text;
}

function status(text) {
  if (text === lastStatus) return;
  lastStatus = text;
  const values = {};
  const targets = [];
  for (const line of text.split("\n")) {
    const at = line.indexOf("=");
    if (at < 0) continue;
    const name = line.slice(0, at), value = line.slice(at + 1);
    if (name === "target") targets.push(value);
    else values[name] = value;
  }
  const was = phase;
  phase = values.phase;
  const select = $("target");
  if (select.options.length !== targets.length) {
    select.replaceChildren(...targets.map((t) => new Option(t, t)));
  }
  const session = phase === "active";
  const busy = !["ready", "probed"].includes(phase);
  probed = values.probed || "";
  $("probe").disabled = busy;
  $("accept").hidden = !(phase === "probed" && probed === select.value);
  $("fingerprint").textContent = values.fingerprint || "";
  if (!session) asked = "";
  $("setup").hidden = session;
  $("main").hidden = !session;
  $("cad").disabled = !session;
  $("disconnect").disabled = ["starting", "ready", "probed"].includes(phase);
  notice = values.notice || "";
  showState(session ? ` ${canvas.width}x${canvas.height}` : "");
  showError(values.error || "");
  if (session && was !== "active") canvas.focus();
}

function pointer(bytes) {
  const v = new DataView(bytes.buffer);
  const kind = v.getUint8(0);
  if (kind === 1) { canvas.style.cursor = "none"; return; }
  const w = v.getUint16(2, true), h = v.getUint16(4, true);
  if (kind !== 2 || !w || !h || bytes.length < 10 + w * h * 4) { canvas.style.cursor = "default"; return; }
  const c = document.createElement("canvas");
  c.width = w;
  c.height = h;
  c.getContext("2d").putImageData(new ImageData(new Uint8ClampedArray(bytes.buffer, 10, w * h * 4), w, h), 0, 0);
  const x = Math.min(v.getUint16(6, true), w - 1), y = Math.min(v.getUint16(8, true), h - 1);
  canvas.style.cursor = `url(${c.toDataURL()}) ${x} ${y}, default`;
}

function frame(bytes) {
  const v = new DataView(bytes.buffer);
  const width = v.getUint16(0, true), height = v.getUint16(2, true);
  if (canvas.width !== width || canvas.height !== height) {
    canvas.width = width;
    canvas.height = height;
    showState(` ${width}x${height}`);
  }
  const x = v.getUint16(4, true), y = v.getUint16(6, true);
  const w = v.getUint16(8, true), h = v.getUint16(10, true);
  g.putImageData(new ImageData(new Uint8ClampedArray(bytes.buffer, 12, w * h * 4), w, h), x, y);
}

function draw() {
  bridge.call((x, stage, out) => {
    const f = x.rdp_frame();
    if (f) frame(out(f));
    const p = x.rdp_pointer();
    if (p) pointer(out(p));
    status(decoder.decode(out(x.rdp_status())));
  });
}

// Hands `text` to an export of the module; the encoded copy is wiped afterwards.
function give(name, text) {
  if (!bridge) return;
  bridge.call((x, stage) => {
    const bytes = encoder.encode(text);
    x[name](stage(bytes));
    bytes.fill(0);
  });
}

// ---- resize: the remote desktop follows the window, when asked for at sign-in ----

// The module clamps the size, waits for it to be quiet and for the server. offsetWidth counts any scrollbars, so an
// old, larger picture does not shrink the request. Unhiding <main> is itself a size change, which sends the first one.
new ResizeObserver(() => {
  const m = $("main");
  const text = `${m.offsetWidth}x${m.offsetHeight}`;
  if (!follow || phase !== "active" || !m.offsetWidth || !m.offsetHeight || text === asked) return;
  asked = text;
  give("rdp_resize", text);
}).observe($("main"));

// ---- input ----

const held = new Set();
let buttons = 0, synced = false;

function put(line) {
  if (phase === "active") give("rdp_input", line);
}

function release() {
  held.clear();
  buttons = 0;
  synced = false;
  put("r");
}

function position(e) {
  const r = canvas.getBoundingClientRect();
  const clamp = (v, max) => Math.max(0, Math.min(max - 1, Math.floor(v)));
  return clamp((e.clientX - r.left) * canvas.width / r.width, canvas.width) + " " +
    clamp((e.clientY - r.top) * canvas.height / r.height, canvas.height);
}

canvas.addEventListener("mousemove", (e) => put("m " + position(e)));
window.addEventListener("mousemove", (e) => { if (buttons && e.target !== canvas) put("m " + position(e)); });
canvas.addEventListener("mousedown", (e) => {
  e.preventDefault();
  canvas.focus();
  buttons |= 1 << e.button;
  put(`b d ${e.button} ${position(e)}`);
});
window.addEventListener("mouseup", (e) => {
  if (!(buttons & (1 << e.button))) return;
  e.preventDefault();
  buttons &= ~(1 << e.button);
  put(`b u ${e.button} ${position(e)}`);
});
canvas.addEventListener("contextmenu", (e) => e.preventDefault());
canvas.addEventListener("auxclick", (e) => e.preventDefault());

// One notch of a wheel is about 100 pixels or 3 lines here and 120 units there.
const rest = { v: 0, h: 0 };
canvas.addEventListener("wheel", (e) => {
  e.preventDefault();
  const scale = e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? 120 : 1.2;
  for (const [axis, delta] of [["v", -e.deltaY], ["h", e.deltaX]]) {
    rest[axis] += delta * scale;
    const units = Math.max(-255, Math.min(255, Math.trunc(rest[axis])));
    if (units) {
      rest[axis] = 0;
      put(`w ${axis} ${units} ${position(e)}`);
    }
  }
}, { passive: false });

const LOCKS = ["CapsLock", "NumLock", "ScrollLock"];
canvas.addEventListener("keydown", (e) => {
  e.preventDefault();
  if (!e.code) return;
  // The first key after the focus came tells the server the lock keys. It also means "all keys up" there, so it is
  // not sent while anything is held.
  if (!synced && !held.size && !buttons && !LOCKS.includes(e.code)) {
    const m = (k) => (e.getModifierState(k) ? 1 : 0);
    put(`s ${m("ScrollLock") | (m("NumLock") << 1) | (m("CapsLock") << 2)}`);
    synced = true;
  }
  held.add(e.code);
  put("k d " + e.code);
});
canvas.addEventListener("keyup", (e) => {
  e.preventDefault();
  if (!e.code) return;
  held.delete(e.code);
  put("k u " + e.code);
});
canvas.addEventListener("blur", release);
window.addEventListener("blur", release);
document.addEventListener("visibilitychange", () => { if (document.hidden) release(); });

// ---- the form ----

$("probe").addEventListener("click", () => give("rdp_probe", $("target").value));
$("target").addEventListener("change", () => { $("accept").hidden = probed !== $("target").value; });
$("connect").addEventListener("click", () => {
  const password = $("password").value;
  $("password").value = "";
  follow = $("follow").checked;
  asked = "";
  give("rdp_connect", [
    $("target").value, $("fingerprint").textContent, $("width").value, $("height").value, follow ? "1" : "0",
    $("domain").value, $("user").value, password,
  ].join("\0"));
});
$("password").addEventListener("keydown", (e) => { if (e.key === "Enter") $("connect").click(); });
$("fit").addEventListener("change", (e) => $("main").classList.toggle("fit", e.target.checked));
$("cad").addEventListener("click", () => { put("cad"); canvas.focus(); });
$("disconnect").addEventListener("click", () => {
  release();
  if (bridge) bridge.call((x) => x.rdp_disconnect());
});
window.addEventListener("pagehide", () => {
  if (bridge) bridge.call((x) => x.rdp_disconnect());
});

wasihost.start({
  wasm: "client.wasm",
  update: (why) => {
    if (why) {
      stopped = why;
      $("state").textContent = "stopped";
      $("state").title = why;
      showError(why);
      for (const id of ["probe", "connect", "cad", "disconnect"]) $(id).disabled = true;
    }
  },
}).then((b) => {
  bridge = b;
  const loop = setInterval(() => (stopped ? clearInterval(loop) : draw()), 33);
}).catch(() => showError("the WebAssembly module could not be started"));
