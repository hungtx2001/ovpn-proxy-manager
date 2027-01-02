"use strict";

const $ = (selector) => document.querySelector(selector);
const CSRF = { "X-Requested-With": "ovpn-manager" };
const SVG_NS = "http://www.w3.org/2000/svg";
const SECRET_IDS = [
  "secret-id",
  "secret-port",
  "secret-user",
  "secret-pass",
  "secret-http",
  "secret-socks",
];

let allProfiles = [];
let listError = "";
let copyTimer = null;
let configuredPublicHost = "";
const pingCache = new Map();

function makeIcon(paths) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.75");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  for (const d of paths) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    svg.append(path);
  }
  return svg;
}

function clearSensitiveView() {
  allProfiles = [];
  listError = "";
  $("#profiles").replaceChildren();
  for (const id of SECRET_IDS) {
    $("#" + id).textContent = "";
  }
  $("#secret-box").hidden = true;
  $("#list-error").hidden = true;
  $("#form-error").hidden = true;
  $("#form-status").textContent = "";
  $("#search").value = "";
  $("#stat-total").textContent = "0";
  $("#stat-running").textContent = "0";
  $("#stat-other").textContent = "0";
  $("#profiles-count").textContent = "0 profiles";
}

function showLogin(message) {
  clearSensitiveView();
  $("#login-view").hidden = false;
  $("#app-view").hidden = true;
  $("#logout-btn").hidden = true;
  const status = $("#login-status");
  status.textContent = message || "";
  status.classList.toggle("error", Boolean(message));
  if (message) status.focus();
}

function showApp() {
  $("#login-view").hidden = true;
  $("#app-view").hidden = false;
  $("#logout-btn").hidden = false;
  $("#login-status").textContent = "";
  $("#login-pass").value = "";
}

async function api(path, options = {}) {
  const { skipAuthRedirect = false, ...fetchOptions } = options;
  const response = await fetch(path, {
    credentials: "same-origin",
    ...fetchOptions,
  });
  if (response.status === 204) return null;
  let body = null;
  try {
    body = await response.json();
  } catch (_) {
    body = null;
  }
  if (!response.ok) {
    if (response.status === 401 && !skipAuthRedirect) {
      showLogin("Session expired. Sign in again.");
    }
    const message = body && body.error ? body.error : `request failed (${response.status})`;
    throw new Error(message);
  }
  return body;
}

function badge(status) {
  const span = document.createElement("span");
  span.className = "badge";
  if (status === "running") span.classList.add("ok");
  else if (status === "exited" || status === "dead" || status === "removing") {
    span.classList.add("bad");
  }
  const dot = document.createElement("span");
  dot.className = "dot";
  dot.setAttribute("aria-hidden", "true");
  span.append(dot, document.createTextNode(status));
  return span;
}

function cell(label, className) {
  const td = document.createElement("td");
  if (className) td.className = className;
  td.dataset.label = label;
  return td;
}

function formatCreated(raw) {
  const time = document.createElement("time");
  time.dateTime = raw || "";
  if (!raw) {
    time.textContent = "—";
    return time;
  }
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) {
    time.textContent = raw;
    return time;
  }
  time.textContent = parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
  return time;
}

function updateStats() {
  const total = allProfiles.length;
  const running = allProfiles.filter((profile) => profile.status === "running").length;
  $("#stat-total").textContent = String(total);
  $("#stat-running").textContent = String(running);
  $("#stat-other").textContent = String(total - running);
}

function visibleProfiles() {
  const query = $("#search").value.trim().toLowerCase();
  if (!query) return allProfiles;
  return allProfiles.filter((profile) => {
    const haystack = [
      profile.name,
      profile.id,
      String(profile.port),
      profile.status,
      profile.lan ? "public 0.0.0.0" : "local loopback 127.0.0.1",
      profile.created,
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(query);
  });
}

function renderProfiles() {
  updateStats();
  const visible = visibleProfiles();
  const total = allProfiles.length;
  $("#profiles-count").textContent =
    visible.length === total
      ? `${total} profile${total === 1 ? "" : "s"}`
      : `${visible.length} of ${total} profiles shown`;

  const tbody = $("#profiles");
  tbody.replaceChildren();
  const hasFilter = $("#search").value.trim() !== "";
  const empty = visible.length === 0;
  const emptyBox = $("#empty");
  emptyBox.hidden = !empty;
  if (empty) {
    $("#empty-title").textContent = hasFilter ? "No matching profiles" : "No profiles yet";
    $("#empty-hint").textContent = hasFilter
      ? "Clear or change the filter to see other profiles."
      : "Import a .ovpn file above to start your first tunnel.";
  }

  for (const profile of visible) {
    const tr = document.createElement("tr");

    const nameCell = cell("Name", "name-cell");
    nameCell.textContent = profile.name || "—";
    tr.append(nameCell);

    const idCell = cell("ID", "id-cell");
    idCell.textContent = profile.id;
    tr.append(idCell);

    const portCell = cell("Port", "port");
    portCell.textContent = String(profile.port);
    tr.append(portCell);

    const statusCell = cell("Status");
    statusCell.append(badge(profile.status));
    tr.append(statusCell);

    const pingCell = cell("Latency", "ping-cell");
    const pingBtn = document.createElement("button");
    pingBtn.type = "button";
    pingBtn.className = "ping-btn";
    pingBtn.setAttribute("aria-label", `Ping profile ${profile.name || profile.id}`);
    renderPingButton(pingBtn, profile);
    pingBtn.addEventListener("click", () => runPing(profile, pingBtn));
    pingCell.append(pingBtn);
    tr.append(pingCell);

    if (profile.status === "running" && !pingCache.has(profile.id)) {
      runPing(profile, pingBtn);
    }

    const createdCell = cell("Created", "created");
    createdCell.append(formatCreated(profile.created));
    tr.append(createdCell);

    const actions = cell("Actions", "actions-cell");
    const copyHttp = document.createElement("button");
    copyHttp.type = "button";
    copyHttp.className = "btn btn-ghost btn-sm";
    copyHttp.setAttribute("aria-label", `Copy HTTP proxy URL for ${profile.name || profile.id}`);
    copyHttp.append(makeIcon(["M8 8h12v12H8z", "M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"]));
    copyHttp.append(document.createTextNode("HTTP"));
    copyHttp.addEventListener("click", () => copyProxyUrl(profile, "http", copyHttp));

    const copySocks = document.createElement("button");
    copySocks.type = "button";
    copySocks.className = "btn btn-ghost btn-sm";
    copySocks.setAttribute("aria-label", `Copy SOCKS5 proxy URL for ${profile.name || profile.id}`);
    copySocks.append(makeIcon(["M8 8h12v12H8z", "M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"]));
    copySocks.append(document.createTextNode("SOCKS5"));
    copySocks.addEventListener("click", () => copyProxyUrl(profile, "socks5", copySocks));

    const del = document.createElement("button");
    del.type = "button";
    del.className = "btn btn-danger";
    del.setAttribute("aria-label", `Delete profile ${profile.name || profile.id}`);
    del.append(makeIcon(["M3 6h18", "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6", "M10 11v6", "M14 11v6", "M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"]));
    del.append(document.createTextNode("Delete"));
    del.addEventListener("click", () => deleteProfile(profile));

    const btnGroup = document.createElement("span");
    btnGroup.className = "row-actions";
    btnGroup.append(copyHttp, copySocks, del);
    actions.append(btnGroup);
    tr.append(actions);
    tbody.append(tr);
  }
}

async function loadConfig() {
  const note = $("#lan-capability");
  const lan = $("#lan");
  try {
    const cfg = await api("/api/config");
    configuredPublicHost = cfg.public_host || "";
    lan.disabled = !cfg.lan_enabled;
    $("#stat-lan").textContent = cfg.lan_enabled ? "Enabled" : "Disabled";
    if (!cfg.lan_enabled) {
      lan.checked = false;
      note.textContent =
        "Public publishing is disabled on the manager. Configure allowed CIDRs and host firewall rules to enable it.";
    } else {
      lan.checked = true;
      note.textContent = `Allowed sources: ${cfg.lan_allowed_cidrs.join(", ")}`;
    }
  } catch (err) {
    lan.disabled = true;
    lan.checked = false;
    $("#stat-lan").textContent = "Unknown";
    note.textContent = `Could not load public access configuration: ${err.message}`;
  }
}

async function loadProfiles() {
  const errorBox = $("#list-error");
  try {
    const profiles = await api("/api/profiles");
    allProfiles = Array.isArray(profiles) ? profiles : [];
    listError = "";
    errorBox.hidden = true;
    renderProfiles();
  } catch (err) {
    listError = err.message;
    errorBox.textContent = listError;
    errorBox.hidden = false;
  }
}

function renderPingButton(btn, profile) {
  const entry = pingCache.get(profile.id);
  btn.classList.remove("ping-ok", "ping-warn", "ping-bad", "ping-loading");
  if (!entry) {
    btn.textContent = "Ping";
    btn.title = "Click to measure proxy latency";
    return;
  }
  const hasResult = typeof entry.ok === "boolean";
  if (entry.loading && !hasResult) {
    btn.classList.add("ping-loading");
    btn.textContent = "...";
    btn.title = "Measuring latency...";
    return;
  }
  if (entry.ok) {
    const ms = entry.latency_ms;
    btn.classList.add(ms < 300 ? "ping-ok" : ms < 800 ? "ping-warn" : "ping-bad");
    btn.textContent = entry.country ? `${ms} ms · ${entry.country}` : `${ms} ms`;
    btn.title = entry.exit_ip ? `Exit IP: ${entry.exit_ip} (click to re-ping)` : "Click to re-ping";
  } else {
    btn.classList.add("ping-bad");
    btn.textContent = "Timeout";
    btn.title = `${entry.error || "Unreachable"} (click to retry)`;
  }
}

async function runPing(profile, btn) {
  const prev = pingCache.get(profile.id);
  pingCache.set(profile.id, { ...(prev || {}), loading: true });
  renderPingButton(btn, profile);
  btn.disabled = true;
  try {
    const res = await api(`/api/profiles/${profile.id}/ping`);
    pingCache.set(profile.id, res);
  } catch (err) {
    pingCache.set(profile.id, { ok: false, error: err.message });
  } finally {
    btn.disabled = false;
    renderPingButton(btn, profile);
  }
}

async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (_) {}
  const area = document.createElement("textarea");
  area.value = text;
  area.className = "sr-only";
  document.body.append(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch (_) {}
  area.remove();
  return ok;
}

async function copyProxyUrl(profile, scheme, button) {
  const originalLabel = scheme.toUpperCase();
  button.disabled = true;
  try {
    const creds = await api(`/api/profiles/${profile.id}/credentials`);
    const host = proxyHost();
    const auth = `${encodeURIComponent(creds.proxy_username)}:${encodeURIComponent(creds.proxy_password)}`;
    const url = `${scheme}://${auth}@${host}:${creds.port}`;
    const ok = await copyText(url);
    const labelNode = button.lastChild;
    if (labelNode && labelNode.nodeType === Node.TEXT_NODE) {
      labelNode.textContent = ok ? "Copied!" : "Failed";
      window.setTimeout(() => {
        labelNode.textContent = originalLabel;
      }, 1800);
    }
  } catch (err) {
    const errorBox = $("#list-error");
    errorBox.textContent = err.message;
    errorBox.hidden = false;
  } finally {
    button.disabled = false;
  }
}

async function deleteProfile(profile) {
  const label = profile.name || profile.id;
  if (!window.confirm(`Delete profile "${label}"? Its tunnel container and .ovpn file are removed.`)) {
    return;
  }
  try {
    await api(`/api/profiles/${profile.id}`, { method: "DELETE", headers: CSRF });
    await loadProfiles();
  } catch (err) {
    const errorBox = $("#list-error");
    errorBox.textContent = err.message;
    errorBox.hidden = false;
  }
}

function proxyHost() {
  if (configuredPublicHost) return configuredPublicHost;
  const host = window.location.hostname;
  if (host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1") {
    return "HOST";
  }
  return host;
}

function showSecret(created) {
  const host = proxyHost();
  $("#secret-id").textContent = created.id;
  $("#secret-port").textContent = String(created.port);
  $("#secret-user").textContent = created.proxy_username;
  $("#secret-pass").textContent = created.proxy_password;
  const auth = `${encodeURIComponent(created.proxy_username)}:${encodeURIComponent(created.proxy_password)}`;
  $("#secret-http").textContent = `http://${auth}@${host}:${created.port}`;
  $("#secret-socks").textContent = `socks5://${auth}@${host}:${created.port}`;
  $("#copy-status").textContent = "";
  const box = $("#secret-box");
  box.hidden = false;
  box.setAttribute("tabindex", "-1");
  box.focus();
}

function setFormStatus(text) {
  $("#form-status").textContent = text;
}

function showFormError(message) {
  const errorBox = $("#form-error");
  errorBox.textContent = message;
  errorBox.hidden = false;
  errorBox.focus();
  setFormStatus("");
}

function hideFormError() {
  const errorBox = $("#form-error");
  errorBox.hidden = true;
  errorBox.textContent = "";
}

async function handleImport(event) {
  event.preventDefault();
  const fileInput = $("#file");
  if (!fileInput.files || fileInput.files.length === 0) {
    showFormError("Choose a .ovpn file first.");
    fileInput.focus();
    return;
  }
  const button = $("#import-btn");
  button.disabled = true;
  hideFormError();
  setFormStatus("Importing…");
  $("#secret-box").hidden = true;

  const form = new FormData();
  form.append("file", fileInput.files[0]);
  const name = $("#name").value.trim();
  if (name) form.append("name", name);
  const username = $("#username").value;
  if (username) form.append("username", username);
  const password = $("#password").value;
  if (password) form.append("password", password);
  if ($("#lan").checked) form.append("lan", "1");

  try {
    const created = await api("/api/profiles", { method: "POST", headers: CSRF, body: form });
    showSecret(created);
    setFormStatus("Tunnel started.");
    const keepLan = $("#lan").checked;
    $("#import-form").reset();
    $("#lan").checked = keepLan;
    await loadProfiles();
  } catch (err) {
    showFormError(err.message);
  } finally {
    button.disabled = false;
  }
}

async function handleLogin(event) {
  event.preventDefault();
  const status = $("#login-status");
  const button = $("#login-btn");
  const username = $("#login-user").value.trim();
  const password = $("#login-pass").value;
  status.textContent = "";
  status.classList.remove("error");
  if (!username || !password) {
    status.textContent = "Enter your username and password.";
    status.classList.add("error");
    (username ? $("#login-pass") : $("#login-user")).focus();
    return;
  }
  button.disabled = true;
  button.textContent = "Signing in…";
  const priorLabel = "Sign in";
  try {
    await api("/api/login", {
      method: "POST",
      headers: { ...CSRF, "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
      skipAuthRedirect: true,
    });
    $("#login-form").reset();
    showApp();
    await Promise.all([loadConfig(), loadProfiles()]);
  } catch (err) {
    status.textContent = err.message;
    status.classList.add("error");
    status.focus();
  } finally {
    button.disabled = false;
    button.textContent = priorLabel;
  }
}

async function handleLogout() {
  try {
    await api("/api/logout", { method: "POST", headers: CSRF, skipAuthRedirect: true });
  } catch (_) {
    // Local view is cleared regardless of the network result.
  }
  showLogin("");
  $("#login-user").focus();
}

async function copyFromTarget(targetId, label) {
  const text = $("#" + targetId).textContent;
  if (!text) return;
  let ok = false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch (_) {
    ok = false;
  }
  if (!ok) {
    const area = document.createElement("textarea");
    area.value = text;
    area.className = "sr-only";
    document.body.append(area);
    area.select();
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    area.remove();
  }
  const status = $("#copy-status");
  status.textContent = ok ? `Copied ${label}.` : "Could not copy; select the value manually.";
  if (copyTimer) window.clearTimeout(copyTimer);
  copyTimer = window.setTimeout(() => {
    status.textContent = "";
  }, 3000);
}

function setupThemeToggle() {
  const btn = $("#theme-btn");
  if (!btn) return;
  const apply = (theme) => {
    document.documentElement.dataset.theme = theme;
    btn.querySelector(".icon-sun").hidden = theme === "light";
    btn.querySelector(".icon-moon").hidden = theme === "dark";
    btn.setAttribute("aria-label", theme === "dark" ? "Switch to light theme" : "Switch to dark theme");
  };
  const saved = window.localStorage.getItem("ovpn-theme");
  apply(saved === "light" ? "light" : "dark");
  btn.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    window.localStorage.setItem("ovpn-theme", next);
    apply(next);
  });
}

function setupPasswordToggle() {
  const toggle = $("#toggle-pass");
  const input = $("#login-pass");
  toggle.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    toggle.setAttribute("aria-pressed", String(show));
    toggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
    toggle.querySelector(".icon-eye").hidden = show;
    toggle.querySelector(".icon-eye-off").hidden = !show;
  });
}

async function bootstrap() {
  try {
    await api("/api/config", { skipAuthRedirect: true });
  } catch (_) {
    showLogin("");
    $("#login-user").focus();
    return;
  }
  showApp();
  await Promise.all([loadConfig(), loadProfiles()]);
}

document.addEventListener("DOMContentLoaded", () => {
  $("#login-form").addEventListener("submit", handleLogin);
  $("#logout-btn").addEventListener("click", handleLogout);
  $("#import-form").addEventListener("submit", handleImport);
  $("#refresh-btn").addEventListener("click", loadProfiles);
  $("#search").addEventListener("input", renderProfiles);
  $("#secret-close").addEventListener("click", () => {
    $("#secret-box").hidden = true;
  });
  for (const button of document.querySelectorAll(".copy-btn")) {
    button.addEventListener("click", () => {
      const label = (button.getAttribute("aria-label") || "value")
        .replace(/^Copy\s+/i, "")
        .toLowerCase();
      copyFromTarget(button.dataset.copy, label);
    });
  }
  setupThemeToggle();
  setupPasswordToggle();
  bootstrap();
  window.setInterval(() => {
    if (!document.hidden && !$("#app-view").hidden) loadProfiles();
  }, 10000);
  window.setInterval(() => {
    if (document.hidden || $("#app-view").hidden) return;
    for (const profile of allProfiles) {
      if (profile.status !== "running") continue;
      const entry = pingCache.get(profile.id);
      if (entry && entry.loading) continue;
      pingCache.set(profile.id, { ...(entry || {}), loading: true });
      api(`/api/profiles/${profile.id}/ping`)
        .then((res) => pingCache.set(profile.id, res))
        .catch((err) => pingCache.set(profile.id, { ok: false, error: err.message }))
        .finally(() => renderProfiles());
    }
  }, 30000);
});
