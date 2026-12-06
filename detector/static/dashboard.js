"use strict";

const byId = (id) => document.getElementById(id);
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
}

function setConnection(state, caption) {
  const indicator = byId("connection");
  indicator.dataset.state = state;
  if (indicator.textContent !== caption) indicator.textContent = caption;
}

async function refresh() {
  try {
    const response = await fetch(document.querySelector("main").dataset.statusUrl, {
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
