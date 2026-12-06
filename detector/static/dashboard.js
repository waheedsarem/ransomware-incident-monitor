"use strict";

const byId = (id) => document.getElementById(id);
const dashboard = document.querySelector("main");
const riskNames = { normal: "Normal", suspicious: "Suspicious", high: "High risk" };
const localTime = (seconds) => new Date(seconds * 1000).toLocaleTimeString();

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
  const snapshot = JSON.stringify(incidents);
  if (list.dataset.snapshot === snapshot) return;
  list.dataset.snapshot = snapshot;
  const buttons = element("div", undefined, "incident-picker");
  for (const incident of incidents) {
    const state = incident.closed_at === null ? "Open" : "Closed";
    const button = element("button", `#${incident.id} · ${riskNames[incident.peak_level]} · ${state}`);
    button.type = "button";
    button.addEventListener("click", () => showIncident(incident.id));
    buttons.append(button);
  }
  list.replaceChildren(incidents.length ? buttons : element("p", "No incidents recorded yet."));
}

async function showIncident(id) {
  const detail = byId("incident-detail");
  detail.hidden = false;
  detail.dataset.id = id;
  detail.replaceChildren(element("p", "Loading incident…"));
  try {
    const response = await fetch(dashboard.dataset.incidentUrl.replace(/0$/, id), {
      cache: "no-store", signal: AbortSignal.timeout(3500),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const incident = await response.json();
    if (detail.dataset.id !== String(id)) return;
    const title = element("h3", `Incident #${id} · ${riskNames[incident.peak_level]} · ${incident.peak_score} points`);
    const opened = new Date(incident.started_at * 1000).toLocaleString();
    const closed = incident.closed_at === null ? "Still open" : `Closed ${new Date(incident.closed_at * 1000).toLocaleString()}`;
    detail.replaceChildren(title, element("p", `Started ${opened} · ${closed}`), signalList(incident.signals));
    if (incident.truncated) detail.append(element("p", "Showing the latest 200 events in this incident."));
    for (const file of incident.files) {
      const latest = file.events.at(-1);
      const group = element("details");
      group.append(element("summary", latest.destination || latest.path), eventTable(file.events));
      detail.append(group);
    }
  } catch {
    if (detail.dataset.id === String(id)) detail.replaceChildren(element("p", "Unable to load this incident."));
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
}

function setConnection(state, caption) {
  const indicator = byId("connection");
  indicator.dataset.state = state;
  if (indicator.textContent !== caption) indicator.textContent = caption;
}

async function refresh() {
  try {
    const response = await fetch(dashboard.dataset.statusUrl, {
      cache: "no-store", signal: AbortSignal.timeout(3500),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    renderStatus(data);
    if (data.healthy) {
      setConnection("live", "Monitoring live");
    } else {
      setConnection("offline", data.error ? `Monitor issue · ${data.error}` : "Monitor is stopped");
    }
  } catch {
    setConnection("offline", "Dashboard disconnected · retrying…");
  } finally {
    setTimeout(refresh, 1000);
  }
}

refresh();
