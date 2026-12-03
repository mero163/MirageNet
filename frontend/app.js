"use strict";
/* MirageNet SOC console. All untrusted values are rendered with textContent / DOM APIs only. */

const SVG_NS = "http://www.w3.org/2000/svg";
const REDUCED_MOTION = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const LEVEL_LABEL = { LOW: "Low", MEDIUM: "Medium", HIGH: "High", CRITICAL: "Critical" };
const LEVEL_COLOR = { LOW: "#3FD8C2", MEDIUM: "#EADBC0", HIGH: "#F4B54A", CRITICAL: "#FF4F6E" };
const SCENARIO_STEPS = { recon: 4, canary_exfil: 3, sqli_admin: 2, privesc: 3 };
const SCENARIO_NAMES = {
  recon: "Reconnaissance",
  canary_exfil: "Steal cloud keys",
  sqli_admin: "SQL injection",
  privesc: "Privilege escalation",
};

const state = {
  activeSessionId: null,
  auth: null, // { token, username, role, display_name }
  latestReport: null,
  snapshot: null,
  scope: "all",
  seenEvents: new Set(),
  seenEvidence: new Set(),
  seenTriggers: new Set(),
  firstRender: true,
  history: [],
  historyIdx: -1,
  scenario: null, // { id, total, done }
  lastLatestKey: null,
  version: null,
  wsOpen: false,
  pollTimer: null,
  lastStoreErrorToast: 0,
};

const $ = (id) => document.getElementById(id);
const els = {
  sessionSelect: $("sessionSelect"),
  newSessionBtn: $("newSessionBtn"),
  closeSessionBtn: $("closeSessionBtn"),
  verifyEvidenceBtn: $("verifyEvidenceBtn"),
  generateReportBtn: $("generateReportBtn"),
  rbacLoginBtn: $("rbacLoginBtn"),
  authRoleBadge: $("authRoleBadge"),
  authSub: $("authSub"),
  authAvatar: $("authAvatar"),
  kpiSessions: $("kpiSessions"),
  kpiEvents: $("kpiEvents"),
  kpiCanaries: $("kpiCanaries"),
  kpiRisk: $("kpiRisk"),
  kpiIntegrity: $("kpiIntegrity"),
  ciaIBar: $("ciaIBar"),
  ciaIVal: $("ciaIVal"),
  wsStatus: $("wsStatus"),
  terminalOutput: $("terminalOutput"),
  terminalForm: $("terminalForm"),
  terminalInput: $("terminalInput"),
  terminalPrompt: $("terminalPrompt"),
  decoyAdminForm: $("decoyAdminForm"),
  decoyUser: $("decoyUser"),
  decoyPass: $("decoyPass"),
  decoyQuery: $("decoyQuery"),
  runDecoyQueryBtn: $("runDecoyQueryBtn"),
  decoyAdminOutput: $("decoyAdminOutput"),
  honeyfilesList: $("honeyfilesList"),
  honeyCountLabel: $("honeyCountLabel"),
  testerIp: $("testerIp"),
  aiCategory: $("aiCategory"),
  aiNarrative: $("aiNarrative"),
  aiMitre: $("aiMitre"),
  aiRec: $("aiRec"),
  latestRiskBadge: $("latestRiskBadge"),
  gaugeArc: $("gaugeArc"),
  gaugeScore: $("gaugeScore"),
  gaugeTicks: $("gaugeTicks"),
  sparkPath: $("sparkPath"),
  sparkArea: $("sparkArea"),
  sparkCount: $("sparkCount"),
  eventsFeed: $("eventsFeed"),
  eventsEmpty: $("eventsEmpty"),
  evidenceList: $("evidenceList"),
  chainEmpty: $("chainEmpty"),
  vaultCount: $("vaultCount"),
  reportModal: $("reportModal"),
  reportContent: $("reportContent"),
  reportMeta: $("reportMeta"),
  downloadReportBtn: $("downloadReportBtn"),
  decryptModal: $("decryptModal"),
  decryptContent: $("decryptContent"),
  decryptMeta: $("decryptMeta"),
  authModal: $("authModal"),
  authForm: $("authForm"),
  authUser: $("authUser"),
  authPass: $("authPass"),
  authSubmit: $("authSubmit"),
  logoutBtn: $("logoutBtn"),
  authStatusMsg: $("authStatusMsg"),
  toastStack: $("toastStack"),
  scenarioBar: $("scenarioBar"),
  storageNote: $("storageNote"),
  fxLayer: $("fxLayer"),
  gridDots: $("gridDots"),
};

/* ---------------- DOM helpers ---------------- */
function h(tag, className = "", text = "") {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== "" && text !== null && text !== undefined) element.textContent = String(text);
  return element;
}

function svg(tag, attrs = {}) {
  const element = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) element.setAttribute(key, String(value));
  return element;
}

function safeLevel(level) {
  return LEVELS.includes(level) ? level : "LOW";
}

function levelClass(level) {
  return `level level-${safeLevel(level).toLowerCase()}`;
}

function shortTime(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function restartAnimation(element, className) {
  element.classList.remove(className);
  void element.offsetWidth; // force reflow so the animation replays
  element.classList.add(className);
}

async function requestJson(url, options = {}) {
  let response;
  try {
    response = await fetch(url, options);
  } catch {
    throw new Error("Can't reach the MirageNet server. Check that it is running, then try again.");
  }
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    let detail = payload.detail;
    if (Array.isArray(detail)) detail = detail.map((d) => d.msg).join("; ");
    const error = new Error(detail || `Request failed with status ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return payload;
}

function postJson(url, body, extraHeaders = {}) {
  return requestJson(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...extraHeaders },
    body: JSON.stringify(body),
  });
}

async function withBusy(button, task) {
  if (button) {
    button.classList.add("is-busy");
    button.disabled = true;
  }
  try {
    return await task();
  } finally {
    if (button) {
      button.classList.remove("is-busy");
      button.disabled = false;
    }
  }
}

/* ---------------- Number animation ---------------- */
const numberAnims = new WeakMap();
function animateNumber(element, to, { duration = 900, suffix = "" } = {}) {
  const from = Number(element.dataset.value || 0);
  element.dataset.value = String(to);
  if (from === to) {
    element.textContent = `${to}${suffix}`;
    return;
  }
  if (from !== to && !state.firstRender) restartAnimation(element, "bump");
  if (REDUCED_MOTION) {
    element.textContent = `${to}${suffix}`;
    return;
  }
  cancelAnimationFrame(numberAnims.get(element));
  const start = performance.now();
  const tick = (now) => {
    const t = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - t, 3);
    element.textContent = `${Math.round(from + (to - from) * eased)}${suffix}`;
    if (t < 1) numberAnims.set(element, requestAnimationFrame(tick));
  };
  numberAnims.set(element, requestAnimationFrame(tick));
}

/* ---------------- Toasts ---------------- */
function toast(title, body = "", tone = "ok", ms = 4200) {
  const item = h("div", `toast toast-${tone}`);
  const content = h("div");
  content.appendChild(h("div", "toast-title", title));
  if (body) content.appendChild(h("div", "toast-body", body));
  item.appendChild(content);
  const timer = h("i", "toast-timer");
  timer.style.animationDuration = `${ms}ms`;
  item.appendChild(timer);
  els.toastStack.appendChild(item);
  while (els.toastStack.children.length > 4) els.toastStack.firstElementChild.remove();
  const dismiss = () => {
    item.classList.add("leaving");
    setTimeout(() => item.remove(), 350);
  };
  item.addEventListener("click", dismiss);
  setTimeout(dismiss, ms);
}

/* ---------------- Modals ---------------- */
let lastFocus = null;
function openModal(modal) {
  lastFocus = document.activeElement;
  modal.classList.remove("hidden", "closing");
  const focusTarget = modal.querySelector("input, button:not([data-close])") || modal.querySelector("button");
  if (focusTarget) setTimeout(() => focusTarget.focus(), 50);
}

function closeModal(modal) {
  if (modal.classList.contains("hidden")) return;
  modal.classList.add("closing");
  setTimeout(() => {
    modal.classList.add("hidden");
    modal.classList.remove("closing");
    if (lastFocus && document.body.contains(lastFocus)) lastFocus.focus();
  }, REDUCED_MOTION ? 0 : 240);
}

document.addEventListener("click", (event) => {
  const closer = event.target.closest("[data-close]");
  if (closer) closeModal($(closer.dataset.close));
});

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    document.querySelectorAll(".modal:not(.hidden)").forEach(closeModal);
  }
});

/* Button ripple */
document.addEventListener("pointerdown", (event) => {
  const button = event.target.closest(".btn");
  if (!button || button.disabled || REDUCED_MOTION) return;
  const rect = button.getBoundingClientRect();
  const size = Math.max(rect.width, rect.height);
  const ripple = h("span", "ripple");
  ripple.style.width = ripple.style.height = `${size}px`;
  ripple.style.left = `${event.clientX - rect.left - size / 2}px`;
  ripple.style.top = `${event.clientY - rect.top - size / 2}px`;
  button.appendChild(ripple);
  setTimeout(() => ripple.remove(), 650);
});

/* ---------------- Map (topology) ---------------- */
const NODE_POS = {
  "virtual-server": { x: 700, y: 70 },
  "honeyfile-vault": { x: 700, y: 170 },
  "synthetic-db": { x: 700, y: 270 },
};

function mapNode(targetNode) {
  if (targetNode === "decoy-admin") return "synthetic-db";
  return NODE_POS[targetNode] ? targetNode : "virtual-server";
}

function buildMapDecor() {
  for (let x = 20; x < 860; x += 40) {
    for (let y = 20; y < 340; y += 40) {
      els.gridDots.appendChild(svg("circle", { cx: x, cy: y, r: 1.2 }));
    }
  }
  // Gauge ticks
  for (let i = 0; i <= 10; i++) {
    const angle = Math.PI - (i / 10) * Math.PI;
    const r1 = 92;
    const r2 = i % 5 === 0 ? 100 : 97;
    els.gaugeTicks.appendChild(svg("line", {
      x1: 100 + r1 * Math.cos(angle), y1: 105 - r1 * Math.sin(angle),
      x2: 100 + r2 * Math.cos(angle), y2: 105 - r2 * Math.sin(angle),
    }));
  }
  els.gaugeTicks.setAttribute("class", "gauge-ticks");
}

function travel(pathEl, color, duration) {
  return new Promise((resolve) => {
    const length = pathEl.getTotalLength();
    const trail = [];
    for (let i = 0; i < 6; i++) {
      const dot = svg("circle", { r: 6 - i * 0.8, fill: color, opacity: 1 - i * 0.15, class: i === 0 ? "packet" : "" });
      els.fxLayer.appendChild(dot);
      trail.push(dot);
    }
    if (REDUCED_MOTION) {
      trail.forEach((d) => d.remove());
      resolve();
      return;
    }
    const start = performance.now();
    const frame = (now) => {
      const t = Math.min(1, (now - start) / duration);
      trail.forEach((dot, i) => {
        const lagT = Math.max(0, t - i * 0.035);
        const eased = lagT < 0.5 ? 2 * lagT * lagT : 1 - Math.pow(-2 * lagT + 2, 2) / 2;
        const p = pathEl.getPointAtLength(eased * length);
        dot.setAttribute("cx", p.x);
        dot.setAttribute("cy", p.y);
      });
      if (t < 1) {
        requestAnimationFrame(frame);
      } else {
        trail.forEach((d) => d.remove());
        resolve();
      }
    };
    requestAnimationFrame(frame);
  });
}

function shockwave(x, y, color, rings = 3) {
  if (REDUCED_MOTION) return;
  for (let i = 0; i < rings; i++) {
    const ring = svg("circle", { cx: x, cy: y, r: 26, stroke: color, class: "shockwave" });
    ring.style.animationDelay = `${i * 180}ms`;
    els.fxLayer.appendChild(ring);
    setTimeout(() => ring.remove(), 1400 + i * 180);
  }
}

function floatTag(x, y, text, color) {
  const tag = svg("text", { x, y, "text-anchor": "middle", fill: color, class: "map-tag" });
  tag.textContent = text;
  els.fxLayer.appendChild(tag);
  setTimeout(() => tag.remove(), 2500);
}

async function animatePacket(event) {
  const node = mapNode(event.target_node);
  const level = safeLevel(event.risk_level);
  const isCanary = Boolean(event.canary_trigger);
  const isAlert = isCanary || event.risk_score >= 65;
  const color = isCanary ? LEVEL_COLOR.HIGH : (isAlert ? LEVEL_COLOR.CRITICAL : "#9A8CFF");
  const gwPath = $("path-gw");
  const destPath = $(`path-${node}`);
  const nodeEl = $(`node-${node}`);

  gwPath.classList.add("hot");
  destPath.classList.add("hot");
  destPath.classList.toggle("hot-critical", level === "CRITICAL" && !isCanary);
  await travel(gwPath, color, 520);
  await travel(destPath, color, 620);
  gwPath.classList.remove("hot");
  destPath.classList.remove("hot", "hot-critical");

  const pos = NODE_POS[node];
  nodeEl.classList.remove("flash", "alert", "alert-amber");
  void nodeEl.getBoundingClientRect();
  if (isCanary) {
    nodeEl.classList.add("alert-amber");
    shockwave(pos.x, pos.y, LEVEL_COLOR.HIGH, 3);
    floatTag(pos.x, pos.y - 40, event.canary_trigger.canary_id, LEVEL_COLOR.HIGH);
  } else if (isAlert) {
    nodeEl.classList.add("alert");
    shockwave(pos.x, pos.y, LEVEL_COLOR.CRITICAL, 2);
    floatTag(pos.x, pos.y - 40, event.mitre_id, LEVEL_COLOR.CRITICAL);
  } else {
    nodeEl.classList.add("flash");
    floatTag(pos.x, pos.y - 40, event.mitre_id, "#B9AE9A");
  }
  setTimeout(() => nodeEl.classList.remove("flash", "alert", "alert-amber"), 2800);
}

/* ---------------- Threat profile ---------------- */
function setGauge(score, level) {
  const safe = safeLevel(level);
  els.gaugeArc.style.strokeDashoffset = String(100 - Math.max(0, Math.min(100, score)));
  els.gaugeArc.style.opacity = score > 0 ? "1" : "0";
  els.gaugeArc.style.stroke = LEVEL_COLOR[safe];
  els.gaugeArc.style.color = LEVEL_COLOR[safe];
  animateNumber(els.gaugeScore, score);
  els.gaugeScore.style.color = LEVEL_COLOR[safe];
}

function renderSparkline(events) {
  const points = events.slice(0, 24).reverse().map((e) => e.risk_score);
  els.sparkCount.textContent = points.length ? `${points.length} events` : "";
  if (points.length < 2) {
    els.sparkPath.setAttribute("d", "");
    els.sparkArea.setAttribute("d", "");
    return;
  }
  const step = 300 / (points.length - 1);
  const coords = points.map((v, i) => [i * step, 56 - (v / 100) * 52]);
  let d = `M${coords[0][0]},${coords[0][1]}`;
  for (let i = 1; i < coords.length; i++) {
    const [px, py] = coords[i - 1];
    const [x, y] = coords[i];
    const mx = (px + x) / 2;
    d += ` C${mx},${py} ${mx},${y} ${x},${y}`;
  }
  const prev = els.sparkPath.getAttribute("d");
  if (prev === d) return;
  els.sparkPath.setAttribute("d", d);
  els.sparkArea.setAttribute("d", `${d} L300,60 L0,60 Z`);
  if (!REDUCED_MOTION) {
    const len = els.sparkPath.getTotalLength();
    els.sparkPath.style.setProperty("--len", String(len));
    restartAnimation(els.sparkPath, "draw");
  }
}

function renderProfile(events) {
  if (!events.length) {
    setGauge(0, "LOW");
    els.latestRiskBadge.className = "level level-low";
    els.latestRiskBadge.textContent = "Quiet";
    renderSparkline([]);
    return;
  }
  const latest = events[0];
  const key = `${latest.session_id}:${latest.event_id}`;
  setGauge(latest.risk_score, latest.risk_level);
  els.latestRiskBadge.className = levelClass(latest.risk_level);
  els.latestRiskBadge.textContent = LEVEL_LABEL[safeLevel(latest.risk_level)];
  if (key !== state.lastLatestKey) {
    state.lastLatestKey = key;
    els.aiCategory.textContent = latest.category;
    els.aiNarrative.textContent = latest.explanation;
    els.aiMitre.textContent = `${latest.mitre_id} ${latest.mitre_name} (${latest.mitre_tactic})`;
    els.aiRec.textContent = latest.recommendation;
    if (!state.firstRender) {
      restartAnimation(els.aiCategory, "swap");
      restartAnimation(els.aiNarrative, "swap");
    }
  }
  renderSparkline(events);
}

/* ---------------- Timeline ---------------- */
function renderTimeline(events) {
  const scoped = state.scope === "session"
    ? events.filter((e) => e.session_id === state.activeSessionId)
    : events;
  let newCount = 0;
  els.eventsFeed.replaceChildren(...scoped.map((e) => {
    const key = `${e.session_id}:${e.event_id}`;
    const level = safeLevel(e.risk_level);
    const item = h("li", `tl-item sev-${level.toLowerCase()}`);
    if (!state.seenEvents.has(key)) {
      item.classList.add("is-new");
      item.style.setProperty("--n", String(Math.min(newCount++, 12)));
    }
    item.appendChild(h("span", "tl-dot"));
    const top = h("div", "tl-top");
    top.appendChild(h("span", "tl-cat", e.category));
    top.appendChild(h("span", "tl-score", `${LEVEL_LABEL[level]} ${e.risk_score}`));
    item.appendChild(top);
    item.appendChild(h("div", "tl-input", e.raw_input));
    item.appendChild(h("div", "tl-meta", `${shortTime(e.timestamp)}  ·  ${e.mitre_id}  ·  ${e.session_id}`));
    if (e.canary_trigger) {
      item.appendChild(h("div", "tl-canary", `Canary ${e.canary_trigger.canary_id} tripped on ${e.canary_trigger.path}`));
    }
    return item;
  }));
  events.forEach((e) => state.seenEvents.add(`${e.session_id}:${e.event_id}`));
  els.eventsEmpty.classList.toggle("hidden", scoped.length > 0);
}

/* ---------------- Evidence chain ---------------- */
function lockIcon() {
  const icon = svg("svg", { viewBox: "0 0 24 24", class: "lock", "aria-hidden": "true" });
  icon.appendChild(svg("path", { class: "shackle", d: "M8 11V8a4 4 0 0 1 8 0v3", fill: "none", stroke: "currentColor", "stroke-width": 2 }));
  icon.appendChild(svg("rect", { x: 5, y: 11, width: 14, height: 10, rx: 2, fill: "currentColor" }));
  return icon;
}

function renderChain(records, integrity) {
  let added = false;
  els.evidenceList.replaceChildren(...records.map((r) => {
    const level = safeLevel(r.risk_level);
    const block = h("li", `block sev-${level.toLowerCase()}`);
    block.dataset.id = r.evidence_id;
    if (!state.seenEvidence.has(r.evidence_id)) {
      if (!state.firstRender) block.classList.add("is-new");
      added = true;
    }
    if (integrity.failures?.some((f) => f.evidence_id === r.evidence_id)) block.classList.add("failed");
    const top = h("div", "block-top");
    top.appendChild(h("span", "block-id", r.evidence_id));
    top.appendChild(lockIcon());
    block.appendChild(top);
    block.appendChild(h("div", "block-type", `${r.event_type.replaceAll("_", " ")} · ${LEVEL_LABEL[level]}`));
    const hash = h("div", "block-hash", `sha256 ${r.record_hash}`);
    hash.title = r.record_hash;
    block.appendChild(hash);
    block.appendChild(h("div", "block-hash", `prev ${r.prev_hash}`));
    const button = h("button", "btn btn-quiet btn-sm", "Decrypt");
    button.type = "button";
    button.addEventListener("click", () => decryptEvidence(r.evidence_id, button));
    block.appendChild(button);
    return block;
  }));
  records.forEach((r) => state.seenEvidence.add(r.evidence_id));
  els.chainEmpty.classList.toggle("hidden", records.length > 0);
  if (added) {
    const scroller = els.evidenceList.parentElement;
    scroller.scrollTo({ left: scroller.scrollWidth, behavior: REDUCED_MOTION ? "auto" : "smooth" });
  }
}

function renderIntegrity(integrity) {
  els.vaultCount.textContent = `${integrity.total_records} sealed`;
  els.kpiIntegrity.dataset.ok = String(integrity.integrity_ok);
  els.kpiIntegrity.textContent = integrity.integrity_ok
    ? `Verified ${integrity.verified_records}/${integrity.total_records}`
    : "Tampering detected";
  els.ciaIBar.classList.toggle("broken", !integrity.integrity_ok);
  els.ciaIVal.textContent = integrity.integrity_ok ? "Chain verified" : "Chain broken";
}

/* ---------------- Honeyfiles ---------------- */
function renderHoneyfiles(honeyfiles, triggers) {
  const hits = {};
  triggers.forEach((t) => { hits[t.canary_id] = (hits[t.canary_id] || 0) + 1; });
  els.honeyCountLabel.textContent = `${honeyfiles.length} honeyfiles`;
  els.honeyfilesList.replaceChildren(...honeyfiles.map((hf) => {
    const item = h("div", "honey-item");
    item.dataset.canary = hf.canary_id;
    const critical = hf.sensitivity === "CRITICAL";
    const icon = h("div", `honey-icon${critical ? " crit" : ""}`);
    const glyph = svg("svg", { viewBox: "0 0 24 24", width: 18, height: 18, "aria-hidden": "true" });
    glyph.appendChild(svg("path", { d: "M6 3h8l4 4v14H6z M14 3v4h4", fill: "none", stroke: "currentColor", "stroke-width": 1.8, "stroke-linejoin": "round" }));
    icon.appendChild(glyph);
    item.appendChild(icon);

    const body = h("div");
    body.appendChild(h("div", "honey-path", hf.path));
    body.appendChild(h("div", "honey-desc", `${hf.description}. ${LEVEL_LABEL[safeLevel(hf.sensitivity)]} sensitivity, ${hf.canary_id}.`));
    const count = hits[hf.canary_id] || 0;
    if (count) body.appendChild(h("div", "honey-hits", `Tripped ${count} time${count === 1 ? "" : "s"}`));
    item.appendChild(body);

    const button = h("button", "btn btn-amber btn-sm", "Open beacon link");
    button.type = "button";
    button.addEventListener("click", () => fireCanaryBeacon(hf.canary_id, button));
    item.appendChild(button);
    return item;
  }));
}

function flashHoneyfile(canaryId) {
  const item = els.honeyfilesList.querySelector(`[data-canary="${CSS.escape(canaryId)}"]`);
  if (item) restartAnimation(item, "tripped");
}

/* ---------------- Dashboard render ---------------- */
function renderSessions(sessions) {
  const prev = state.activeSessionId;
  els.sessionSelect.replaceChildren(...sessions.map((s) => {
    const opt = document.createElement("option");
    opt.value = s.session_id;
    const status = s.status === "ACTIVE" ? "" : " (closed)";
    opt.textContent = `${s.session_id} · ${s.tester_label} · risk ${s.max_risk_score}${status}`;
    return opt;
  }));
  if (prev && sessions.some((s) => s.session_id === prev)) {
    els.sessionSelect.value = prev;
  } else {
    const firstActive = sessions.find((s) => s.status === "ACTIVE") || sessions[0];
    state.activeSessionId = firstActive ? firstActive.session_id : null;
    if (firstActive) els.sessionSelect.value = firstActive.session_id;
  }

  const active = sessions.find((s) => s.session_id === state.activeSessionId);
  const isActive = Boolean(active && active.status === "ACTIVE");
  els.terminalInput.disabled = !isActive;
  els.terminalForm.querySelector("button").disabled = !isActive;
  els.decoyAdminForm.querySelectorAll("input, button").forEach((c) => { c.disabled = !isActive; });
  els.closeSessionBtn.disabled = !isActive;
  els.generateReportBtn.disabled = !active;
  document.querySelectorAll("[data-scenario]").forEach((b) => { b.disabled = !isActive || Boolean(state.scenario); });
  els.terminalPrompt.textContent = isActive ? `admin@mirage:${active.cwd}$` : "session closed$";
  els.terminalInput.placeholder = isActive ? "type a command" : "Start a new session to keep probing";
  if (active) els.testerIp.textContent = active.source_ip;
}

function renderDashboard(snap) {
  if (!snap) return;
  state.snapshot = snap;
  renderSessions(snap.sessions);

  const activeCount = snap.sessions.filter((s) => s.status === "ACTIVE").length;
  const maxRisk = snap.sessions.reduce((acc, s) => Math.max(acc, s.max_risk_score), 0);
  const totalEvents = snap.sessions.reduce((acc, s) => acc + s.event_count, 0);
  animateNumber(els.kpiSessions, activeCount);
  animateNumber(els.kpiEvents, totalEvents);
  animateNumber(els.kpiCanaries, snap.canary_triggers.length);
  animateNumber(els.kpiRisk, maxRisk);

  if (typeof snap.version === "number") state.version = snap.version;
  renderStorage(snap.storage);

  // Events this client has not seen yet drive the map animation. Diffing the state (rather than
  // relying on push messages) works the same over WebSocket, polling, or after a serverless hop.
  if (!state.firstRender) {
    const fresh = snap.events.filter((e) => !state.seenEvents.has(`${e.session_id}:${e.event_id}`));
    fresh.slice(0, 3).reverse().forEach((event, i) => setTimeout(() => animatePacket(event), i * 420));
  }

  renderHoneyfiles(snap.honeyfiles, snap.canary_triggers);
  renderProfile(snap.events);
  renderTimeline(snap.events);
  renderIntegrity(snap.integrity);
  renderChain(snap.evidence_records, snap.integrity);

  // Canary toasts for triggers that are new since the last render
  snap.canary_triggers.forEach((t) => {
    const key = `${t.canary_id}|${t.timestamp}|${t.session_id}`;
    if (state.seenTriggers.has(key)) return;
    state.seenTriggers.add(key);
    if (!state.firstRender) {
      toast(`Canary ${t.canary_id} tripped`, `${t.path} was accessed via ${t.action} in ${t.session_id}.`, "warn", 5200);
      flashHoneyfile(t.canary_id);
    }
  });

  if (state.firstRender) {
    state.firstRender = false;
    document.body.classList.remove("booting");
  }
}

function renderStorage(storage) {
  if (!storage) return;
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  if (storage.shared) {
    els.storageNote.textContent = "Data is kept in shared Redis storage.";
    els.storageNote.dataset.tone = "ok";
  } else if (local) {
    els.storageNote.textContent = "Data is kept in server memory and resets when the server restarts.";
    els.storageNote.dataset.tone = "";
  } else {
    els.storageNote.textContent = "No shared storage is connected, so sessions can reset or go missing between requests. Connect Upstash Redis to this deployment to keep them.";
    els.storageNote.dataset.tone = "warn";
  }
}

async function refreshState({ full = false } = {}) {
  const since = !full && state.version !== null ? `?since=${state.version}` : "";
  const snap = await requestJson(`/api/dashboard/state${since}`);
  if (!snap.unchanged) renderDashboard(snap);
  return snap;
}

function handleSyncError(error) {
  if (error.status === 503 && Date.now() - state.lastStoreErrorToast > 60000) {
    state.lastStoreErrorToast = Date.now();
    toast("Storage unavailable", error.message, "error", 7000);
  }
}

/* Polling keeps every tab in step even when requests land on different server instances. */
function schedulePoll(delay) {
  clearTimeout(state.pollTimer);
  state.pollTimer = setTimeout(poll, delay);
}

async function poll() {
  if (document.hidden) {
    schedulePoll(4000);
    return;
  }
  try {
    await refreshState();
    if (!state.wsOpen) setLive("live", "Live");
  } catch (error) {
    if (!state.wsOpen) setLive("down", "Reconnecting");
    handleSyncError(error);
  }
  schedulePoll(state.wsOpen ? 8000 : 4000);
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden) schedulePoll(0);
});

function refreshSoon() {
  refreshState().catch(handleSyncError);
}

/* ---------------- WebSocket ---------------- */
let reconnectDelay = 1000;
function setLive(stateName, text) {
  els.wsStatus.dataset.state = stateName;
  els.wsStatus.querySelector(".live-text").textContent = text;
}

function connectWebSocket() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/soc`);
  ws.onopen = () => {
    reconnectDelay = 1000;
    state.wsOpen = true;
    setLive("live", "Live");
  };
  ws.onmessage = (msg) => {
    let data;
    try {
      data = JSON.parse(msg.data);
    } catch {
      return;
    }
    if (data.state) renderDashboard(data.state);
  };
  ws.onclose = () => {
    // Polling carries on meanwhile, so the dashboard stays live without the socket.
    state.wsOpen = false;
    setTimeout(connectWebSocket, reconnectDelay);
    reconnectDelay = Math.min(reconnectDelay * 2, 30000);
  };
}

/* ---------------- Tabs ---------------- */
const tabs = [...document.querySelectorAll(".tab")];
const tabInk = document.querySelector(".tab-ink");
function moveInk(tab) {
  tabInk.style.width = `${tab.offsetWidth}px`;
  tabInk.style.transform = `translateX(${tab.offsetLeft}px)`;
}
tabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    tabs.forEach((t) => {
      t.classList.toggle("active", t === tab);
      t.setAttribute("aria-selected", String(t === tab));
    });
    document.querySelectorAll(".pane").forEach((p) => p.classList.toggle("active", p.id === tab.dataset.tab));
    moveInk(tab);
  });
});
window.addEventListener("resize", () => moveInk(document.querySelector(".tab.active")));

document.querySelectorAll(".seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
    state.scope = btn.dataset.scope;
    if (state.snapshot) renderTimeline(state.snapshot.events);
  });
});

/* ---------------- Terminal ---------------- */
let termQueue = Promise.resolve();

function typeLine(text, cls) {
  return new Promise((resolve) => {
    const line = h("div", `term-line enter ${cls}`.trim());
    els.terminalOutput.appendChild(line);
    const scroll = () => { els.terminalOutput.scrollTop = els.terminalOutput.scrollHeight; };
    if (REDUCED_MOTION || text.length < 2) {
      line.textContent = text;
      scroll();
      resolve();
      return;
    }
    line.classList.add("term-caret");
    const perFrame = Math.max(2, Math.ceil(text.length / 28));
    let i = 0;
    const frame = () => {
      i = Math.min(text.length, i + perFrame);
      line.textContent = text.slice(0, i);
      scroll();
      if (i < text.length) {
        requestAnimationFrame(frame);
      } else {
        line.classList.remove("term-caret");
        resolve();
      }
    };
    requestAnimationFrame(frame);
  });
}

function termWrite(text, cls = "") {
  termQueue = termQueue.then(() => typeLine(String(text), cls));
  return termQueue;
}

function termInstant(text, cls = "") {
  termQueue = termQueue.then(() => {
    const line = h("div", `term-line enter ${cls}`.trim(), text);
    els.terminalOutput.appendChild(line);
    els.terminalOutput.scrollTop = els.terminalOutput.scrollHeight;
    if (cls.includes("term-alert")) line.classList.add("flash");
  });
  return termQueue;
}

els.terminalForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const cmd = els.terminalInput.value.trim();
  if (!cmd || !state.activeSessionId) return;
  els.terminalInput.value = "";
  state.history.push(cmd);
  state.historyIdx = state.history.length;

  if (cmd === "clear") {
    termQueue = termQueue.then(() => els.terminalOutput.replaceChildren());
    return;
  }
  termInstant(`${els.terminalPrompt.textContent} ${cmd}`, "term-cmd");
  try {
    const data = await postJson(`/api/sessions/${encodeURIComponent(state.activeSessionId)}/terminal`, { command: cmd });
    if (data.terminal?.output) termWrite(data.terminal.output);
    if (data.terminal?.cwd) els.terminalPrompt.textContent = `admin@mirage:${data.terminal.cwd}$`;
    if (data.terminal?.canary_trigger) {
      termInstant(`[canary] ${data.terminal.canary_trigger.message}`, "term-alert");
    }
    refreshSoon();
  } catch (error) {
    termInstant(error.message, "term-alert");
  }
});

els.terminalInput.addEventListener("keydown", (event) => {
  if (event.key === "ArrowUp" && state.history.length) {
    event.preventDefault();
    state.historyIdx = Math.max(0, state.historyIdx - 1);
    els.terminalInput.value = state.history[state.historyIdx];
  } else if (event.key === "ArrowDown" && state.history.length) {
    event.preventDefault();
    state.historyIdx = Math.min(state.history.length, state.historyIdx + 1);
    els.terminalInput.value = state.history[state.historyIdx] || "";
  }
});

/* ---------------- Decoy admin portal ---------------- */
function renderAdminResult(result) {
  const box = h("div", `admin-result${result.sqli_detected ? " sqli" : ""}`);
  const head = h("div", "admin-result-head");
  head.appendChild(h("span", "", result.message));
  if (result.sqli_detected) head.appendChild(h("span", "level level-critical", "SQL injection detected"));
  else if (result.authenticated) head.appendChild(h("span", "level level-high", "Decoy login accepted"));
  else head.appendChild(h("span", "level level-low", "Rejected"));
  box.appendChild(head);

  if (Array.isArray(result.rows) && result.rows.length) {
    const table = h("table", "data-table");
    const columns = Object.keys(result.rows[0]);
    const thead = h("thead");
    const headRow = h("tr");
    columns.forEach((c) => headRow.appendChild(h("th", "", c)));
    thead.appendChild(headRow);
    const tbody = h("tbody");
    result.rows.forEach((row, i) => {
      const tr = h("tr");
      tr.style.animationDelay = `${i * 70}ms`;
      columns.forEach((c) => tr.appendChild(h("td", "", row[c])));
      tbody.appendChild(tr);
    });
    table.append(thead, tbody);
    box.appendChild(h("div", "muted small", `Synthetic table: ${result.table}`));
    box.appendChild(table);
  } else if (Array.isArray(result.tables)) {
    box.appendChild(h("div", "muted small", `Tables visible to the intruder: ${result.tables.join(", ")}`));
  }
  els.decoyAdminOutput.replaceChildren(box);
}

async function sendDecoyAdmin(queryMode, button) {
  if (!state.activeSessionId) return;
  const payload = {
    username: els.decoyUser.value,
    password: els.decoyPass.value,
    query: queryMode ? (els.decoyQuery.value || "SELECT * FROM api_tokens") : "",
  };
  await withBusy(button, async () => {
    try {
      const data = await postJson(`/api/sessions/${encodeURIComponent(state.activeSessionId)}/decoy-admin`, payload);
      renderAdminResult(data.admin_result);
      refreshSoon();
      if (!data.admin_result.authenticated) restartAnimation(els.decoyAdminForm, "shake");
    } catch (error) {
      els.decoyAdminOutput.replaceChildren(h("p", "term-alert", error.message));
    }
  });
}

els.decoyAdminForm.addEventListener("submit", (event) => {
  event.preventDefault();
  sendDecoyAdmin(false, event.submitter || els.decoyAdminForm.querySelector("button[type=submit]"));
});
els.runDecoyQueryBtn.addEventListener("click", () => sendDecoyAdmin(true, els.runDecoyQueryBtn));

/* ---------------- Scenarios ---------------- */
document.querySelectorAll("[data-scenario]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    if (!state.activeSessionId || state.scenario) return;
    const scenarioId = btn.dataset.scenario;
    state.scenario = { id: scenarioId, sessionId: state.activeSessionId, total: SCENARIO_STEPS[scenarioId] || 1, done: 0 };
    document.querySelectorAll("[data-scenario]").forEach((b) => { b.disabled = b !== btn; });
    btn.classList.add("is-running");
    els.scenarioBar.style.opacity = "1";
    els.scenarioBar.style.transition = "none";
    els.scenarioBar.style.width = "0";
    void els.scenarioBar.offsetWidth;
    els.scenarioBar.style.transition = `width ${state.scenario.total * 0.3}s linear, opacity 0.6s`;
    els.scenarioBar.style.width = "90%";
    termInstant(`# scenario: ${SCENARIO_NAMES[scenarioId] || scenarioId}`, "term-muted");
    try {
      const data = await postJson(`/api/sessions/${encodeURIComponent(state.activeSessionId)}/scenario`, { scenario_id: scenarioId });
      for (const r of data.results || []) {
        if (r.command) termInstant(`$ ${r.command}`, "term-cmd");
        if (r.admin) termInstant(`[admin portal] ${r.admin}`, "term-cmd");
        if (r.output) termWrite(r.output);
        if (r.event?.canary_trigger) termInstant(`[canary] ${r.event.canary_trigger.message}`, "term-alert");
      }
      if (data.completed === false) {
        toast("Scenario stopped early", "The session was closed while the scenario was running.", "warn");
      } else {
        toast(`${SCENARIO_NAMES[scenarioId]} finished`, `${data.steps_executed} steps recorded and sealed as evidence.`, "info");
      }
    } catch (error) {
      termInstant(error.message, "term-alert");
      toast("Scenario failed", error.message, "error");
    } finally {
      refreshSoon();
      els.scenarioBar.style.transition = "";
      els.scenarioBar.style.width = "100%";
      setTimeout(() => {
        els.scenarioBar.style.opacity = "0";
        setTimeout(() => { els.scenarioBar.style.width = "0"; }, 600);
      }, 500);
      btn.classList.remove("is-running");
      state.scenario = null;
      if (state.snapshot) renderSessions(state.snapshot.sessions);
    }
  });
});

/* ---------------- Sessions ---------------- */
els.newSessionBtn.addEventListener("click", () => withBusy(els.newSessionBtn, async () => {
  try {
    const n = (state.snapshot?.sessions.length || 0) + 1;
    const data = await postJson("/api/sessions", { tester_label: `Interactive-Tester-${n}`, source_ip: `198.51.100.${(60 + n) % 255}` });
    state.activeSessionId = data.session_id;
    await refreshState();
    termInstant(`# switched to new session ${data.session_id}`, "term-muted");
    toast("Session started", `${data.session_id} is ready in a fresh decoy filesystem.`, "ok");
  } catch (error) {
    toast("Couldn't start a session", error.message, "error");
  }
}));

els.closeSessionBtn.addEventListener("click", () => withBusy(els.closeSessionBtn, async () => {
  if (!state.activeSessionId) return;
  const id = state.activeSessionId;
  try {
    await requestJson(`/api/sessions/${encodeURIComponent(id)}/close`, { method: "POST" });
    await refreshState();
    toast("Session closed", `${id} no longer accepts commands. Its evidence and report stay available.`, "info");
  } catch (error) {
    toast("Couldn't close the session", error.message, "error");
  }
}));

els.sessionSelect.addEventListener("change", () => {
  state.activeSessionId = els.sessionSelect.value;
  termInstant(`# switched to session ${state.activeSessionId}`, "term-muted");
  if (state.snapshot) {
    renderSessions(state.snapshot.sessions);
    renderTimeline(state.snapshot.events);
  }
});

/* ---------------- Canary beacon ---------------- */
async function fireCanaryBeacon(canaryId, button) {
  if (!state.activeSessionId) return;
  await withBusy(button, async () => {
    try {
      await requestJson(`/api/canary/beacon/${encodeURIComponent(canaryId)}?session_id=${encodeURIComponent(state.activeSessionId)}`);
      refreshSoon();
    } catch (error) {
      toast("Beacon not recorded", error.message, "error");
    }
  });
}

/* ---------------- Evidence verification & decryption ---------------- */
els.verifyEvidenceBtn.addEventListener("click", () => withBusy(els.verifyEvidenceBtn, async () => {
  try {
    const data = await requestJson("/api/evidence/verify");
    const blocks = [...els.evidenceList.querySelectorAll(".block")];
    const failed = new Set((data.failures || []).map((f) => f.evidence_id));
    const stagger = REDUCED_MOTION ? 0 : Math.min(90, 1400 / Math.max(1, blocks.length));
    for (const block of blocks) {
      block.classList.add(failed.has(block.dataset.id) ? "failed" : "verifying");
      block.scrollIntoView({ block: "nearest", inline: "nearest", behavior: REDUCED_MOTION ? "auto" : "smooth" });
      if (stagger) await new Promise((r) => setTimeout(r, stagger));
    }
    setTimeout(() => blocks.forEach((b) => b.classList.remove("verifying")), 1200);
    renderIntegrity(data);
    if (data.integrity_ok) {
      toast("Evidence chain verified", `${data.verified_records} of ${data.total_records} records have valid hashes and signatures.`, "ok");
    } else {
      toast("Tampering detected", `${data.failures.length} record(s) failed verification: ${data.failures[0].reason}.`, "error", 7000);
    }
  } catch (error) {
    toast("Verification failed", error.message, "error");
  }
}));

function scrambleReveal(element, finalText) {
  if (REDUCED_MOTION) {
    element.textContent = finalText;
    return;
  }
  const glyphs = "0123456789abcdef/+=";
  const start = performance.now();
  const duration = 750;
  element.classList.add("scrambling");
  const frame = (now) => {
    const t = Math.min(1, (now - start) / duration);
    const revealed = Math.floor(finalText.length * t);
    let out = finalText.slice(0, revealed);
    for (let i = revealed; i < finalText.length; i++) {
      const ch = finalText[i];
      out += ch === "\n" || ch === " " ? ch : glyphs[(Math.random() * glyphs.length) | 0];
    }
    element.textContent = out;
    if (t < 1) requestAnimationFrame(frame);
    else {
      element.textContent = finalText;
      element.classList.remove("scrambling");
    }
  };
  requestAnimationFrame(frame);
}

async function decryptEvidence(evidenceId, button) {
  if (!state.auth) {
    toast("Admin sign-in needed", "Decrypting evidence requires the soc_admin role. Sign in to continue.", "warn");
    openAuth();
    return;
  }
  await withBusy(button, async () => {
    try {
      const data = await requestJson(`/api/evidence/${encodeURIComponent(evidenceId)}/decrypt`, {
        headers: { "X-Auth-Token": state.auth.token },
      });
      els.decryptMeta.textContent = `${evidenceId}, decrypted by ${data.decrypted_by}. The read was written to the audit log.`;
      openModal(els.decryptModal);
      scrambleReveal(els.decryptContent, JSON.stringify(data.payload, null, 2));
    } catch (error) {
      if (error.status === 403) {
        toast("Not allowed", `${error.message}. Sign in as soc_admin to decrypt.`, "error");
      } else {
        toast("Couldn't decrypt", error.message, "error");
      }
    }
  });
}

/* ---------------- Incident report ---------------- */
function reportSection(title, items, n) {
  const section = h("section", "report-section");
  section.style.setProperty("--n", String(n));
  section.appendChild(h("h3", "", title));
  if (!items.length) {
    section.appendChild(h("p", "muted small", "None recorded."));
    return section;
  }
  const list = h("ul", "report-list");
  items.forEach((text) => list.appendChild(h("li", "", text)));
  section.appendChild(list);
  return section;
}

function renderReport(report) {
  const level = safeLevel(report.overall_risk_level);
  els.reportMeta.textContent = `${report.report_id} · ${report.tester_label} from ${report.source_ip} · generated ${shortTime(report.generated_at)}`;

  const hero = h("div", "report-hero");
  const score = h("div", "report-score", report.max_risk_score);
  score.style.color = LEVEL_COLOR[level];
  hero.appendChild(score);
  const heroText = h("div");
  heroText.appendChild(h("span", levelClass(level), `${LEVEL_LABEL[level]} risk`));
  heroText.appendChild(h("p", "profile-text", report.executive_summary));
  hero.appendChild(heroText);

  const stats = h("div", "report-stats");
  [
    [report.timeline.length, "events"],
    [report.canary_triggers.length, "canary hits"],
    [report.mitre_attack_techniques.length, "techniques"],
    [report.cryptographic_evidence.integrity_verified ? "Intact" : "Broken", "evidence chain"],
  ].forEach(([value, label], i) => {
    const stat = h("div", "report-stat");
    stat.style.setProperty("--n", String(i + 1));
    stat.appendChild(h("b", "", value));
    stat.appendChild(h("span", "", label));
    stats.appendChild(stat);
  });

  els.reportContent.replaceChildren(
    hero,
    stats,
    reportSection("MITRE ATT&CK techniques", report.mitre_attack_techniques, 5),
    reportSection("Timeline", report.timeline.map((e) => `${shortTime(e.timestamp)}  ${e.mitre_id}  ${LEVEL_LABEL[safeLevel(e.risk_level)]} ${e.risk_score}  ${e.raw_input}`), 6),
    reportSection("Canary alerts", report.canary_triggers.map((t) => `${t.canary_id} on ${t.path} (${t.action})`), 7),
    reportSection("Resources touched", report.accessed_resources, 8),
    reportSection("Recommended actions", report.recommendations, 9),
  );
}

els.generateReportBtn.addEventListener("click", () => withBusy(els.generateReportBtn, async () => {
  if (!state.activeSessionId) return;
  try {
    const report = await requestJson(`/api/sessions/${encodeURIComponent(state.activeSessionId)}/report`);
    state.latestReport = report;
    renderReport(report);
    openModal(els.reportModal);
  } catch (error) {
    toast("Couldn't build the report", error.message, "error");
  }
}));

els.downloadReportBtn.addEventListener("click", () => {
  if (!state.latestReport) return;
  const blob = new Blob([JSON.stringify(state.latestReport, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${state.latestReport.report_id}.json`;
  link.click();
  URL.revokeObjectURL(url);
  toast("Report downloaded", `${state.latestReport.report_id}.json`, "ok", 2600);
});

/* ---------------- Auth ---------------- */
function initials(name) {
  return name.split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join("") || "?";
}

function renderAuth() {
  const signedIn = Boolean(state.auth);
  els.authRoleBadge.textContent = signedIn ? state.auth.display_name : "Demo analyst";
  els.authSub.textContent = signedIn ? `${state.auth.username} · ${state.auth.role}` : "Sign in to decrypt";
  els.authAvatar.textContent = signedIn ? initials(state.auth.display_name) : "DA";
  els.rbacLoginBtn.dataset.role = signedIn ? state.auth.role : "";
  els.logoutBtn.classList.toggle("hidden", !signedIn);
}

function openAuth() {
  els.authStatusMsg.textContent = state.auth ? `Signed in as ${state.auth.display_name}.` : "";
  els.authStatusMsg.className = "auth-msg";
  openModal(els.authModal);
}

els.rbacLoginBtn.addEventListener("click", openAuth);

document.querySelectorAll("[data-user]").forEach((chip) => {
  chip.addEventListener("click", () => {
    els.authUser.value = chip.dataset.user;
    els.authPass.focus();
  });
});

els.authForm.addEventListener("submit", (event) => {
  event.preventDefault();
  withBusy(els.authSubmit, async () => {
    try {
      const data = await postJson("/api/auth/login", { username: els.authUser.value.trim(), password: els.authPass.value });
      state.auth = data;
      els.authPass.value = "";
      renderAuth();
      els.authStatusMsg.textContent = `Signed in as ${data.display_name}.`;
      els.authStatusMsg.className = "auth-msg ok";
      toast("Signed in", `${data.display_name} (${data.role})`, "ok", 2800);
      setTimeout(() => closeModal(els.authModal), 500);
    } catch (error) {
      els.authStatusMsg.textContent = error.status === 401
        ? "That username and password don't match a SOC account."
        : error.message;
      els.authStatusMsg.className = "auth-msg err";
      restartAnimation(els.authForm, "shake");
    }
  });
});

els.logoutBtn.addEventListener("click", async () => {
  if (state.auth) {
    await requestJson("/api/auth/logout", { method: "POST", headers: { "X-Auth-Token": state.auth.token } }).catch(() => {});
  }
  state.auth = null;
  renderAuth();
  closeModal(els.authModal);
  toast("Signed out", "Back to the demo analyst view.", "info", 2600);
});

/* ---------------- Boot ---------------- */
buildMapDecor();
renderAuth();
requestAnimationFrame(() => moveInk(document.querySelector(".tab.active")));
document.fonts?.ready.then(() => moveInk(document.querySelector(".tab.active")));
refreshState({ full: true })
  .then(() => setLive("live", "Live"))
  .catch((error) => {
    setLive("down", "Offline");
    document.body.classList.remove("booting");
    toast("Can't load the dashboard", error.message, "error", 8000);
  })
  .finally(() => schedulePoll(4000));
connectWebSocket();
