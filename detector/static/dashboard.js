"use strict";

const byId = (id) => document.getElementById(id);
const dashboard = document.querySelector("main");
const riskNames = { normal: "Normal", suspicious: "Suspicious", high: "High risk" };
const localTime = (seconds) => new Date(seconds * 1000).toLocaleTimeString();
const incidentButtons = new Map();
let selectedIncident;
let nextRefresh;
let lastUpdate;

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function renderActivity(activity) {
  const series = ["writes", "renames", "deletes"];
  const total = (bucket) => series.reduce((sum, kind) => sum + bucket[kind], 0);
  const peak = Math.max(1, ...activity.map(total));
  const graph = byId("graph");
  graph.replaceChildren(...activity.map((bucket) => {
    const bar = element("div");
    bar.title = `${localTime(bucket.timestamp)} · ${bucket.writes} writes, ${bucket.renames} renames, ${bucket.deletes} deletes`;
    for (const kind of series) {
      const part = element("span", undefined, kind);
      part.style.height = `${100 * bucket[kind] / peak}%`;
      bar.append(part);
    }
    return bar;
  }));
  const count = activity.reduce((sum, bucket) => sum + total(bucket), 0);
  graph.setAttribute("aria-label", `${count} recorded events in the last minute`);
  byId("activity-empty").hidden = count > 0;
}

function eventPath(event) {
  return event.destination ? `${event.path} → ${event.destination}` : event.path;
}

function entropy(event) {
  const { entropy_before: before, entropy_after: after } = event;
  if (before === null && after === null) return "—";
  const sample = (value) => value === null ? "—" : value.toFixed(2);
  return `${sample(before)} → ${sample(after)}`;
}

function eventTable(events) {
  const table = element("table");
  const heading = table.createTHead().insertRow();
  for (const title of ["Time", "Action", "Path", "Entropy (bits/byte)"]) {
    const column = element("th", title);
    column.scope = "col";
    heading.append(column);
  }
  const body = table.createTBody();
  for (const event of events) {
    const row = body.insertRow();
    for (const value of [localTime(event.timestamp), event.kind, eventPath(event), entropy(event)]) {
      row.insertCell().textContent = value;
    }
    if (event.canary) {
      row.cells[2].append(element("span", `Canary ${event.canary.path} · ${event.canary.reason}`, "files"));
    }
  }
  const wrapper = element("div", undefined, "table-scroll");
  wrapper.append(table);
  return wrapper;
}

function signalList(signals) {
  const list = element("ul", undefined, "signals");
  for (const signal of signals) {
    const rule = element("li", `${signal.label} (+${signal.weight})`);
    rule.append(element("span", signal.files.join(", "), "files"));
    list.append(rule);
  }
  return list;
}

function renderIncidents(incidents) {
  const list = byId("incident-list");
  const snapshot = JSON.stringify(incidents.map(({ id, peak_level, closed_at }) => [id, peak_level, closed_at]));
  if (list.dataset.snapshot === snapshot) return;
  list.dataset.snapshot = snapshot;
  if (!incidents.length) {
    list.replaceChildren(element("p", "No incidents recorded yet."));
    return;
  }
  const buttons = element("div", undefined, "incident-picker");
  const visibleIds = new Set(incidents.map((incident) => incident.id));
  const focused = document.activeElement;
  for (const id of incidentButtons.keys()) {
    if (!visibleIds.has(id)) incidentButtons.delete(id);
  }
  for (const incident of incidents) {
    const state = incident.closed_at === null ? "Open" : "Closed";
    let button = incidentButtons.get(incident.id);
    if (!button) {
      button = element("button");
      button.type = "button";
      button.setAttribute("aria-controls", "incident-detail");
      button.addEventListener("click", () => selectIncident(incident.id));
      incidentButtons.set(incident.id, button);
    }
    button.textContent = `#${incident.id} · ${riskNames[incident.peak_level]} · ${state}`;
    button.setAttribute("aria-pressed", String(incident.id === selectedIncident?.id));
    buttons.append(button);
  }
  list.replaceChildren(buttons);
  if (list.contains(focused)) focused.focus();
}

function selectIncident(id) {
  if (id !== selectedIncident?.id) {
    incidentButtons.get(selectedIncident?.id)?.setAttribute("aria-pressed", "false");
    selectedIncident = { id };
    incidentButtons.get(id)?.setAttribute("aria-pressed", "true");
    byId("incident-content").replaceChildren();
    byId("incident-detail").hidden = false;
  }
  loadIncident(selectedIncident);
}

function incidentRevision(incident) {
  return `${incident.last_event_id}:${incident.closed_at}`;
}

async function loadIncident(selection) {
  if (selection.busy) return;
  selection.busy = true;
  const { id } = selection;
  const message = byId("incident-message");
  const content = byId("incident-content");
  const retry = byId("incident-retry");
  retry.disabled = true;
  if (!content.firstChild) message.textContent = `Loading incident #${id}…`;
  try {
    const response = await fetch(dashboard.dataset.incidentUrl.replace(/0$/, id), {
      cache: "no-store", signal: AbortSignal.timeout(3500),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const incident = await response.json();
    if (selectedIncident !== selection) return;
    const openFiles = new Set(Array.from(content.querySelectorAll("details[open]"), (group) => group.dataset.file));
    const focused = document.activeElement.closest("details")?.dataset.file;
    const title = element("h3", `Incident #${id} · ${riskNames[incident.peak_level]} · ${incident.peak_score} points`);
    const opened = new Date(incident.started_at * 1000).toLocaleString();
    message.textContent = incident.closed_at === null ? "Incident open" : "Incident closed";
    const closed = incident.closed_at === null ? "" : ` · Closed ${new Date(incident.closed_at * 1000).toLocaleString()}`;
    content.replaceChildren(title, element("p", `Started ${opened}${closed}`), signalList(incident.signals));
    if (incident.truncated) content.append(element("p", "Showing the latest 200 events in this incident."));
    for (const file of incident.files) {
      const latest = file.events.at(-1);
      const group = element("details");
      const summary = element("summary", latest.destination || latest.path);
      group.dataset.file = file.file_id ? `id:${file.file_id}` : `path:${file.events[0].path}`;
      group.open = openFiles.has(group.dataset.file);
      group.append(summary, eventTable(file.events));
      content.append(group);
      if (group.dataset.file === focused) summary.focus();
    }
    selection.revision = incidentRevision(incident);
    selection.failed = false;
    if (document.activeElement === retry) byId("incident-close").focus();
    retry.hidden = true;
  } catch {
    if (selectedIncident === selection) {
      selection.failed = true;
      message.textContent = content.firstChild ? "Could not refresh incident details." : "Could not load incident details.";
      retry.hidden = false;
    }
  } finally {
    selection.busy = false;
    if (selectedIncident === selection) retry.disabled = false;
  }
}

function renderStatus(data) {
  const assessment = data.assessment;
  byId("risk").textContent = riskNames[assessment.level];
  byId("risk").dataset.risk = assessment.level;
  byId("score").textContent = assessment.score;
  byId("writes").textContent = assessment.writes;
  byId("renames").textContent = assessment.renames;
  byId("entropy").textContent = assessment.entropy_changes;
  renderActivity(data.activity);
  byId("events").replaceChildren(data.events.length ? eventTable(data.events) : element("p", "No file events recorded yet."));
  const alerts = data.alerts.map((alert) => {
    const card = element("article", undefined, "alert");
    const title = element("strong", `${riskNames[alert.level]} · ${alert.score} points`);
    title.dataset.risk = alert.level;
    card.append(title, element("p", localTime(alert.timestamp)), signalList(alert.signals));
    return card;
  });
  byId("alerts").replaceChildren(...(alerts.length ? alerts : [element("p", "No alerts recorded yet.")]));
  renderIncidents(data.incidents);
  const current = data.incidents.find((incident) => incident.id === selectedIncident?.id);
  if (current && !selectedIncident.failed && selectedIncident.revision !== incidentRevision(current)) {
    loadIncident(selectedIncident);
  }
}

function setConnection(state, caption) {
  const indicator = byId("connection");
  indicator.dataset.state = state;
  if (indicator.textContent !== caption) indicator.textContent = caption;
}

async function refresh() {
  clearTimeout(nextRefresh);
  const retry = byId("status-retry");
  retry.disabled = true;
  try {
    const response = await fetch(dashboard.dataset.statusUrl, {
      cache: "no-store", signal: AbortSignal.timeout(3500),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    renderStatus(data);
    lastUpdate = Date.now() / 1000;
    byId("last-update").textContent = `Last update ${localTime(lastUpdate)}`;
    if (document.activeElement === retry) byId("connection").focus();
    retry.hidden = true;
    if (data.healthy) {
      setConnection("live", "Monitoring live");
    } else {
      setConnection("offline", data.error ? `Monitor issue · ${data.error}` : "Monitor is stopped");
    }
  } catch {
    setConnection("offline", "Dashboard disconnected · retrying…");
    byId("last-update").textContent = lastUpdate ? `Showing last update from ${localTime(lastUpdate)}` : "Waiting for the first update.";
    retry.hidden = false;
  } finally {
    retry.disabled = false;
    nextRefresh = setTimeout(refresh, 1000);
  }
}

byId("status-retry").addEventListener("click", refresh);
byId("incident-retry").addEventListener("click", () => loadIncident(selectedIncident));
byId("incident-close").addEventListener("click", () => {
  const button = incidentButtons.get(selectedIncident.id);
  selectedIncident = undefined;
  byId("incident-detail").hidden = true;
  button?.setAttribute("aria-pressed", "false");
  (button || byId("incidents-title")).focus();
});

refresh();
