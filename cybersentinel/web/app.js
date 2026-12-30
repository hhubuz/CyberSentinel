"use strict";
const $ = (id) => document.getElementById(id);

// Kalit havolaning # qismida keladi: u serverga ham, brauzer tarixiga ham yozilmaydi.
let key = location.hash.slice(1);
try {
  if (key) sessionStorage.setItem("key", key);
  else key = sessionStorage.getItem("key") || "";
} catch { /* xotira o'chirilgan bo'lsa, kalit faqat shu sahifada qoladi */ }
history.replaceState(null, "", "/");

const NAMES = {
  PORT_SCAN: "Port skanerlash", STEALTH_SCAN: "Yashirin skanerlash", TRAP_PORT: "Tuzoq portga urinish",
  SYN_FLOOD: "SYN flood", SYN_FLOOD_TOTAL: "Tarqoq SYN flood", ICMP_FLOOD: "Ping flood",
  ARP_SPOOF: "ARP spoofing", SSH_BRUTE: "SSH parol terish", SSH_ACCESS: "Shubhali SSH kirish",
  WEB_PROBE: "Shubhali veb-so'rov", WEB_ATTACK: "Veb-hujum", WEB_SCAN: "Veb-skanerlash",
};
for (const [code, name] of Object.entries(NAMES)) $("filter").add(new Option(name, code));

let events = [], last = 0, masked = false, state = null;

const hide = (text) => !masked ? String(text) : String(text)
  .replace(/\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g, "$1.$2.x.x")
  .replace(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])/gi, (m) => /^\d\d:\d\d:\d\d$/.test(m) ? m : m.split(":")[0] + ":x:x");

const speed = (kbit) => kbit >= 1000 ? (kbit / 1000).toFixed(1) + " Mbit/s" : Math.round(kbit) + " Kbit/s";

function left(seconds) {
  seconds = Math.max(0, Math.round(seconds));
  if (seconds >= 86400) return Math.floor(seconds / 86400) + " kun";
  if (seconds >= 3600) return Math.floor(seconds / 3600) + " soat " + Math.floor(seconds % 3600 / 60) + " daq";
  return Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0");
}

async function api(path, body) {
  const response = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { Authorization: "Bearer " + key },
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(8000),
  });
  if (response.status === 401) throw new Error("Kalit noto'g'ri. Havolani qayta oling: sudo cybersentinel panel");
  if (!response.ok) throw new Error("Server xatosi: " + response.status);
  return response.json();
}

function cell(row, text, className) {
  const td = row.insertCell();
  td.textContent = text;
  if (className) td.className = className;
}

function drawEvents() {
  const body = $("rows"), kind = $("filter").value;
  body.replaceChildren();
  for (const e of events.filter((e) => !kind || e.kind === kind).slice(0, 200)) {
    const row = body.insertRow();
    cell(row, new Date(e.ts * 1000).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }), "time");
    cell(row, NAMES[e.kind] || e.kind, "level-" + e.severity);
    cell(row, hide(e.src || "aniqlanmadi"), "src");
    cell(row, e.port || "");
    cell(row, hide(e.action), e.action.startsWith("bloklandi") ? "state-blocked" : "");
    cell(row, hide(e.detail));
  }
  if (!body.rows.length) {
    const td = body.insertRow().insertCell();
    td.colSpan = 6;
    td.className = "empty";
    td.textContent = "Hali hujum aniqlanmadi.";
  }
}

function drawBans() {
  const list = $("bans"), items = [];
  for (const ban of state.bans) {
    const li = document.createElement("li"), info = document.createElement("div");
    const ip = document.createElement("b"), note = document.createElement("small"), button = document.createElement("button");
    ip.textContent = hide(ban.ip);
    note.textContent = ban.reason + ", " + left(ban.until - state.now) + " qoldi";
    info.append(ip, note);
    button.textContent = "Blokdan chiqarish";
    button.onclick = () => command("unblock " + ban.ip);
    li.append(info, button);
    items.push(li);
  }
  if (!items.length) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "Hozir hech kim bloklanmagan.";
    items.push(li);
  }
  // Tugma fokusda turganda ro'yxat almashtirilmaydi.
  if (!list.contains(document.activeElement) || list.children.length !== items.length) list.replaceChildren(...items);
}

function drawGraph() {
  const canvas = $("graph"), scale = devicePixelRatio || 1;
  const w = canvas.clientWidth, h = canvas.clientHeight, c = canvas.getContext("2d");
  canvas.width = w * scale;
  canvas.height = h * scale;
  c.scale(scale, scale);
  const max = Math.max(10, ...state.graph.flat());
  c.strokeStyle = "#265049";
  c.beginPath(); c.moveTo(0, h - .5); c.lineTo(w, h - .5); c.stroke();
  ["#79dcb1", "#e3bd62"].forEach((color, n) => {
    c.strokeStyle = color; c.lineWidth = 2; c.lineJoin = "round";
    c.beginPath();
    state.graph.forEach((point, i) => c.lineTo(w - (state.graph.length - 1 - i) * w / 119, h - 2 - point[n] / max * (h - 24)));
    c.stroke();
  });
  c.fillStyle = "#a3bab2"; c.font = "12px sans-serif";
  c.fillText("eng yuqori " + speed(max), 0, 12);
  const now = state.graph.at(-1) || [0, 0];
  $("rx").textContent = speed(now[0]);
  $("tx").textContent = speed(now[1]);
}

function draw() {
  const total = Object.values(state.totals).reduce((a, b) => a + b, 0);
  const recent = events.find((e) => state.now - e.ts < 60);
  $("headline").textContent = recent ? (NAMES[recent.kind] || recent.kind) + ": " + hide(recent.src || "ko'p manba") : "Tarmoq tinch";
  document.querySelector(".verdict").classList.toggle("danger", !!recent);
  $("summary").textContent = `24 soatda ${total} ta hodisa. ${state.packets} paket tekshirildi, ${state.dropped} tasi to'xtatildi.`;
  $("version").textContent = state.version;
  $("sensors").textContent = Object.entries(state.sensors).map(([k, v]) => k + ": " + v).join(".  ");
  for (const button of document.querySelectorAll("[data-mode]")) button.setAttribute("aria-pressed", button.dataset.mode === state.mode);
  problem(state.errors.join(". "));
  drawBans();
  drawGraph();
}

function problem(text) {
  $("alert").hidden = !text;
  $("alert").textContent = hide(text);
}

async function refresh() {
  try {
    state = await api("/api/state?after=" + last);
    if (state.events.length) {
      events = [...state.events, ...events].slice(0, 1000);
      last = events[0].id;
    }
    if (state.events.length || !$("rows").rows.length) drawEvents();
    draw();
  } catch (error) {
    $("headline").textContent = "Aloqa yo'q";
    problem(error.name === "TypeError" || error.name === "TimeoutError" ? "CyberSentinel javob bermayapti. Tekshirish: sudo systemctl status cybersentinel" : error.message);
  }
}

const log = [];
function print(text, className) {
  log.push([text, className]);
  if (log.length > 200) log.shift();
  drawLog();
}
function drawLog() {
  $("output").replaceChildren(...log.map(([text, className]) => {
    const line = document.createElement("div");
    line.textContent = hide(text);
    if (className) line.className = className;
    return line;
  }));
  $("output").scrollTop = $("output").scrollHeight;
}

let queue = Promise.resolve();
function command(line) {
  queue = queue.then(async () => {
    print("sentinel > " + line, "cmd");
    try {
      const reply = await api("/api/command", { cmd: line });
      print(reply.text, reply.ok ? "" : "bad");
    } catch (error) {
      print(error.message, "bad");
    }
    document.activeElement?.closest?.("#bans") && document.activeElement.blur();
    await refresh();
  });
}

const past = [];
let cursor = 0;
$("form").onsubmit = (event) => {
  event.preventDefault();
  const line = $("line").value.trim();
  $("line").value = "";
  if (!line) return;
  past.push(line);
  cursor = past.length;
  if (line === "clear") { log.length = 0; drawLog(); } else command(line);
};
$("line").onkeydown = (event) => {
  if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
  event.preventDefault();
  cursor = Math.min(past.length, Math.max(0, cursor + (event.key === "ArrowUp" ? -1 : 1)));
  $("line").value = past[cursor] || "";
};
for (const button of document.querySelectorAll("[data-mode]")) button.onclick = () => command("mode " + button.dataset.mode);
$("filter").onchange = drawEvents;
$("mask").onclick = () => {
  masked = !masked;
  $("mask").setAttribute("aria-pressed", masked);
  drawEvents(); drawLog();
  if (state) draw();
};

(async function loop() {
  await refresh();
  setTimeout(loop, document.hidden ? 5000 : 1000);
})();
