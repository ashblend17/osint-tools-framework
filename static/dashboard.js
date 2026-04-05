const state = {
  runs: [],
  selectedRunId: null,
};

function byId(id) {
  return document.getElementById(id);
}

function formatNumber(value, digits = 3) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) {
    return "-";
  }
  return Number(value).toFixed(digits);
}

function severityFromRisk(risk) {
  const numeric = Number(risk || 0);
  if (numeric >= 0.7) {
    return "high";
  }
  if (numeric >= 0.4) {
    return "medium";
  }
  return "low";
}

function setStatus(message, isError = false) {
  const statusLine = byId("statusLine");
  statusLine.textContent = message;
  statusLine.classList.toggle("error", isError);
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = data.error || `Request failed with ${response.status}`;
    throw new Error(message);
  }
  return data;
}

function renderOverview(metrics) {
  byId("metricTotalRuns").textContent = metrics.total_runs ?? 0;
  byId("metricAvgRisk").textContent = formatNumber(metrics.avg_overall_risk, 3);
  byId("metricHighRisk").textContent = metrics.high_risk_iocs ?? 0;
  byId("metricSources").textContent = metrics.tracked_sources ?? 0;
}

function riskClass(risk) {
  const level = severityFromRisk(risk);
  return `risk-${level}`;
}

function renderRecentRuns(runs) {
  const tbody = byId("recentRunsBody");
  tbody.innerHTML = "";

  if (!Array.isArray(runs) || runs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" class="muted">No runs found.</td></tr>';
    return;
  }

  for (const run of runs) {
    const tr = document.createElement("tr");
    tr.className = "clickable";
    tr.dataset.runId = String(run.run_id);

    tr.innerHTML = `
      <td>${run.run_id}</td>
      <td title="${run.input_text}">${(run.input_text || "").slice(0, 70)}</td>
      <td><span class="pill ${riskClass(run.overall_risk)}">${formatNumber(run.overall_risk, 3)}</span></td>
      <td>${run.created_at || "-"}</td>
    `;

    tr.addEventListener("click", () => {
      selectRun(run.run_id);
    });

    tbody.appendChild(tr);
  }
}

function renderRunDetail(run) {
  const title = byId("runDetailTitle");
  const tbody = byId("runDetailBody");

  title.textContent = `Run #${run.run_id} | overall risk ${formatNumber(run.overall_risk, 3)} | ${run.created_at || "-"}`;
  tbody.innerHTML = "";

  if (!Array.isArray(run.ioc_results) || run.ioc_results.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" class="muted">No IoC results in this run.</td></tr>';
    return;
  }

  for (const item of run.ioc_results) {
    const severity = severityFromRisk(item.final_risk);
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${item.type}</td>
      <td title="${item.value}">${item.value}</td>
      <td>${formatNumber(item.final_risk, 3)}</td>
      <td><span class="pill risk-${severity}">${severity}</span></td>
    `;
    tbody.appendChild(tr);
  }
}

function renderSources(sources) {
  const tbody = byId("sourceConfidenceBody");
  const bars = byId("sourceBars");
  tbody.innerHTML = "";
  bars.innerHTML = "";

  if (!Array.isArray(sources) || sources.length === 0) {
    tbody.innerHTML = '<tr><td colspan="3" class="muted">No source confidence data yet.</td></tr>';
    return;
  }

  const top = [...sources].sort((a, b) => Number(b.confidence) - Number(a.confidence)).slice(0, 8);

  for (const source of top) {
    const wrapper = document.createElement("div");
    wrapper.className = "bar-item";

    const label = document.createElement("span");
    label.textContent = source.source;

    const meter = document.createElement("div");
    meter.className = "bar-meter";

    const fill = document.createElement("div");
    fill.className = "bar-fill";
    fill.style.width = `${Math.max(0, Math.min(100, Number(source.confidence || 0) * 100))}%`;

    meter.appendChild(fill);
    wrapper.appendChild(label);
    wrapper.appendChild(meter);
    bars.appendChild(wrapper);
  }

  for (const source of sources) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${source.source}</td>
      <td>${formatNumber(source.confidence, 3)}</td>
      <td>${source.updated_at || "-"}</td>
    `;
    tbody.appendChild(tr);
  }
}

async function loadOverview() {
  const data = await fetchJson("/api/v2/metrics/overview");
  renderOverview(data.metrics || {});
}

async function loadSources() {
  const data = await fetchJson("/api/v2/metrics/sources");
  renderSources(data.sources || []);
}

async function loadRecentRuns() {
  const limit = byId("runsLimit").value || "20";
  const data = await fetchJson(`/api/v2/runs/recent?limit=${encodeURIComponent(limit)}`);
  state.runs = data.runs || [];
  renderRecentRuns(state.runs);

  if (state.runs.length > 0 && !state.selectedRunId) {
    await selectRun(state.runs[0].run_id);
  }
}

async function selectRun(runId) {
  state.selectedRunId = runId;
  const run = await fetchJson(`/api/v2/runs/${runId}`);
  renderRunDetail(run);
}

async function submitLookup(event) {
  event.preventDefault();

  const type = byId("lookupType").value;
  const value = byId("lookupValue").value.trim();
  const offline = byId("lookupOffline").checked;
  const output = byId("lookupResult");

  if (!value) {
    output.textContent = "Provide a value before lookup.";
    return;
  }

  output.textContent = "Looking up...";

  try {
    const data = await fetchJson("/api/v2/lookup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type, value, offline }),
    });
    output.textContent = JSON.stringify(data, null, 2);
  } catch (error) {
    output.textContent = error instanceof Error ? error.message : String(error);
  }
}

async function loadDashboard() {
  setStatus("Loading dashboard data...");
  try {
    await Promise.all([loadOverview(), loadSources(), loadRecentRuns()]);
    setStatus(`Updated at ${new Date().toLocaleString()}`);
  } catch (error) {
    setStatus(error instanceof Error ? error.message : String(error), true);
  }
}

function setupEvents() {
  byId("refreshBtn").addEventListener("click", loadDashboard);
  byId("runsLimit").addEventListener("change", loadRecentRuns);
  byId("lookupForm").addEventListener("submit", submitLookup);
}

document.addEventListener("DOMContentLoaded", async () => {
  setupEvents();
  await loadDashboard();
});
