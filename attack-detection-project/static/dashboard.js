const CHART_COLORS = {
  cyan: "#18dff5",
  amber: "#ee9d1b",
  red: "#80060a",
  violet: "#786ae6",
  green: "#117545",
  grid: "rgba(44, 42, 42, 0.06)",
  text: "#5f6f91",
};

Chart.defaults.font.family = "'JetBrains Mono', monospace";
Chart.defaults.color = CHART_COLORS.text;

const typeColor = (type) => {
  const t = (type || "").toLowerCase();
  if (t.includes("sql")) return CHART_COLORS.red;
  if (t.includes("cross") || t.includes("xss")) return CHART_COLORS.violet;
  if (t.includes("brute")) return CHART_COLORS.amber;
  return CHART_COLORS.green;
};

const tagClass = (type) => {
  const t = (type || "").toLowerCase();
  if (t.includes("sql")) return "tag tag-sql";
  if (t.includes("cross") || t.includes("xss")) return "tag tag-xss";
  if (t.includes("brute")) return "tag tag-brute";
  return "tag tag-normal";
};

async function fetchJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Failed to fetch ${url}`);
  return res.json();
}

async function loadSummary() {
  const s = await fetchJSON("/api/summary");
  document.getElementById("kpi-total").textContent = s.total_requests.toLocaleString();
  document.getElementById("kpi-attacks").textContent = s.attack_count.toLocaleString();
  document.getElementById("kpi-rate").textContent = s.attack_rate + "%";
  document.getElementById("kpi-ips").textContent = s.unique_ips;
  document.getElementById("kpi-attacker-ips").textContent = s.attacker_ips;
  document.getElementById("status-label").textContent = `LIVE · ${s.total_requests} EVENTS PARSED`;
}

async function loadTimeline() {
  const rows = await fetchJSON("/api/timeline");
  const ctx = document.getElementById("chart-timeline");
  new Chart(ctx, {
    type: "line",
    data: {
      labels: rows.map(r => r.hour.slice(5, 16).replace("T", " ")),
      datasets: [
        {
          label: "Attack",
          data: rows.map(r => r.Attack),
          borderColor: CHART_COLORS.red,
          backgroundColor: "rgba(232,85,91,0.12)",
          fill: true,
          tension: 0.25,
          pointRadius: 2,
        },
        {
          label: "Normal",
          data: rows.map(r => r.Normal),
          borderColor: CHART_COLORS.cyan,
          backgroundColor: "rgba(19, 230, 253, 0.08)",
          fill: true,
          tension: 0.25,
          pointRadius: 2,
        },
      ],
    },
    options: {
      responsive: true,
      interaction: { mode: "index", intersect: false },
      plugins: { legend: { labels: { boxWidth: 12 } } },
      scales: {
        x: { grid: { color: CHART_COLORS.grid }, ticks: { maxRotation: 60, minRotation: 60, autoSkip: true, maxTicksLimit: 16 } },
        y: { grid: { color: CHART_COLORS.grid }, beginAtZero: true },
      },
    },
  });
}

async function loadAttackTypes() {
  const rows = await fetchJSON("/api/attack-types");
  const ctx = document.getElementById("chart-types");
  new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: rows.map(r => r.type),
      datasets: [{
        data: rows.map(r => r.count),
        backgroundColor: rows.map(r => typeColor(r.type)),
        borderColor: "#0b1f46",
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      plugins: { legend: { position: "bottom", labels: { boxWidth: 10, padding: 12 } } },
    },
  });
}

async function loadStatusCodes() {
  const rows = await fetchJSON("/api/status-codes");
  const ctx = document.getElementById("chart-status");
  new Chart(ctx, {
    type: "bar",
    data: {
      labels: rows.map(r => r.status),
      datasets: [{
        data: rows.map(r => r.count),
        backgroundColor: CHART_COLORS.cyan,
        borderRadius: 4,
      }],
    },
    options: {
      responsive: true,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false } },
        y: { grid: { color: CHART_COLORS.grid }, beginAtZero: true },
      },
    },
  });
}

async function loadTopIPs() {
  const rows = await fetchJSON("/api/top-ips");
  const tbody = document.querySelector("#table-ips tbody");
  tbody.innerHTML = rows.map(r => `
    <tr>
      <td>${r.IP}</td>
      <td>${r.requests}</td>
      <td>${r.types.split(", ").map(t => `<span class="${tagClass(t)}">${t}</span>`).join(" ")}</td>
    </tr>
  `).join("");
}

// ---- All Logs: fetched once, then filtered/paginated client-side ----
const PAGE_SIZE = 50;
let allLogs = [];
let filteredLogs = [];
let currentPage = 1;

function applyLogFilters() {
  const q = document.getElementById("log-search").value.trim().toLowerCase();
  const pred = document.getElementById("log-filter").value;

  filteredLogs = allLogs.filter(r => {
    if (pred !== "all" && r.Prediction !== pred) return false;
    if (q && !(r.IP.toLowerCase().includes(q) || r.URL.toLowerCase().includes(q))) return false;
    return true;
  });
  currentPage = 1;
  renderLogPage();
}

function renderLogPage() {
  const totalPages = Math.max(1, Math.ceil(filteredLogs.length / PAGE_SIZE));
  currentPage = Math.min(currentPage, totalPages);
  const start = (currentPage - 1) * PAGE_SIZE;
  const pageRows = filteredLogs.slice(start, start + PAGE_SIZE);

  const tbody = document.querySelector("#table-logs tbody");
  tbody.innerHTML = pageRows.map(r => `
    <tr>
      <td>${r.Timestamp}</td>
      <td>${r.IP}</td>
      <td>${r.Method}</td>
      <td title="${r.URL}">${r.URL}</td>
      <td>${r.Status}</td>
      <td>${r.Size}</td>
      <td><span class="${tagClass(r["Attack Type"])}">${r["Attack Type"]}</span></td>
    </tr>
  `).join("");

  document.getElementById("log-count-label").textContent =
    `${filteredLogs.length.toLocaleString()} of ${allLogs.length.toLocaleString()} total entries`;
  document.getElementById("pager-label").textContent = `page ${currentPage} of ${totalPages}`;
  document.getElementById("pager-prev").disabled = currentPage <= 1;
  document.getElementById("pager-next").disabled = currentPage >= totalPages;
}

async function loadAllLogs() {
  allLogs = await fetchJSON("/api/logs");
  filteredLogs = allLogs;
  renderLogPage();

  document.getElementById("log-search").addEventListener("input", applyLogFilters);
  document.getElementById("log-filter").addEventListener("change", applyLogFilters);
  document.getElementById("pager-prev").addEventListener("click", () => { currentPage--; renderLogPage(); });
  document.getElementById("pager-next").addEventListener("click", () => { currentPage++; renderLogPage(); });
}

(async function init() {
  try {
    await Promise.all([
      loadSummary(),
      loadTimeline(),
      loadAttackTypes(),
      loadStatusCodes(),
      loadTopIPs(),
      loadAllLogs(),
    ]);
  } catch (e) {
    document.getElementById("status-label").textContent = "FEED ERROR — check console";
    document.querySelector(".dot").style.background = "#c01b21";
    console.error(e);
  }
})();
