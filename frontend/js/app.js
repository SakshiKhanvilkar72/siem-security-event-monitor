(() => {
  "use strict";

  const TYPES = {
  brute_force: { label: "Brute-force", color: "#4C8DF6" },
  privilege_escalation: { label: "Privilege escalation", color: "#8B7CF6" },
  data_exfiltration: { label: "Data exfiltration", color: "#3FB8AF" },
  credential_stuffing: { label: "Credential stuffing", color: "#D9A441" },
  dns_tunnelling: { label: "DNS tunnelling", color: "#4CB7A5" },
  powershell_exploitation: { label: "PowerShell exploitation", color: "#D9534F" },
};
  const SEVS = ["low", "medium", "high", "critical"];
  const SEV_COLORS = { low: "#6B83A8", medium: "#D9A441", high: "#E07B39", critical: "#D9534F" };
  const PAGE_SIZE = 10;
  const REFRESH_MS = 30000;

  const state = { q: "", range: "7d", type: "", severity: "", page: 1 };
  const $ = (id) => document.getElementById(id);
  const nf = new Intl.NumberFormat();
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  Chart.defaults.color = "#8B9BB8";
  Chart.defaults.borderColor = "#1E2D4A";
  Chart.defaults.font.family = '"IBM Plex Sans", "Segoe UI", sans-serif';
  Chart.defaults.animation.duration = 250;

  const timelineChart = new Chart($("timeline"), {
    type: "bar",
    data: { labels: [], datasets: Object.entries(TYPES).map(([k, v]) => ({
      key: k, label: v.label, data: [], backgroundColor: v.color, borderWidth: 0 })) },
    options: {
      responsive: true, maintainAspectRatio: false,
      scales: { x: { stacked: true, grid: { display: false }, ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 10 } },
                y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } },
      plugins: { legend: { position: "bottom", labels: { boxWidth: 10, boxHeight: 10 } } },
    },
  });

  const severityChart = new Chart($("severityChart"), {
    type: "doughnut",
    data: { labels: SEVS.map((s) => s[0].toUpperCase() + s.slice(1)),
            datasets: [{ data: [0, 0, 0, 0], backgroundColor: SEVS.map((s) => SEV_COLORS[s]), borderColor: "#111D33", borderWidth: 2 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: "62%",
               plugins: { legend: { position: "bottom", labels: { boxWidth: 10, boxHeight: 10 } } } },
  });

  async function api(path) {
    const p = new URLSearchParams();
    Object.entries(state).forEach(([k, v]) => { if (v !== "" && k !== "page") p.set(k, v); });
    if (path === "/api/alerts") { p.set("page", state.page); p.set("size", PAGE_SIZE); }
    let res;
    try {
      res = await fetch(`${path}?${p}`);
    } catch (e) {
      throw new Error("Cannot reach the Flask server. Make sure 'python app.py' is running.");
    }
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || `Request failed (${res.status})`);
    return body;
  }

  function setStatus(ok, text) {
    const el = $("status");
    el.textContent = text;
    el.className = "status " + (ok ? "status-ok" : "status-err");
  }
  function showError(msg) { const b = $("banner"); b.textContent = msg; b.hidden = false; setStatus(false, "Disconnected"); }
  function clearError() { $("banner").hidden = true; }

  function labelFor(t) {
    const d = new Date(t);
    if (state.range === "1h" || state.range === "24h") return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    if (state.range === "30d") return d.toLocaleDateString([], { month: "short", day: "numeric" });
    return d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit" });
  }

  function renderSummary(d) {
    $("v-total").textContent = nf.format(d.total);
    $("n-total").textContent = "in selected range";
    Object.keys(TYPES).forEach((k) => {
      const n = d.by_type[k] || 0;
      $("v-" + k).textContent = nf.format(n);
      $("n-" + k).textContent = d.total ? `${((n / d.total) * 100).toFixed(1)}% of events` : "no events";
    });

    timelineChart.data.labels = d.timeline.map((r) => labelFor(r.t));
    timelineChart.data.datasets.forEach((ds) => { ds.data = d.timeline.map((r) => r[ds.key]); });
    timelineChart.update();

    severityChart.data.datasets[0].data = SEVS.map((s) => d.by_severity[s] || 0);
    severityChart.update();

    const max = Math.max(1, ...d.top_ips.map((i) => i.count));
    $("top-ips").innerHTML = d.top_ips.length ? d.top_ips.map((i) => `
      <li class="ip-row">
        <div class="ip-head"><span class="ip-addr">${esc(i.ip)}</span><span>${nf.format(i.count)}</span></div>
        <div class="ip-bar"><span style="width:${(i.count / max) * 100}%"></span></div>
        <div class="ip-meta">Mostly ${esc((TYPES[i.main_type] || {}).label || "unknown")}</div>
      </li>`).join("") : '<li class="empty">No source IPs for these filters.</li>';
  }

  function renderAlerts(d) {
    $("alerts-body").innerHTML = d.alerts.length ? d.alerts.map((a) => `
      <tr>
        <td class="num">${esc(new Date(a["@timestamp"]).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }))}</td>
        <td><span class="sev sev-${esc(a.severity)}">${esc(a.severity)}</span></td>
        <td>${esc((TYPES[a.event_type] || {}).label || a.event_type)}</td>
        <td class="num">${esc(a.source_ip)}</td>
        <td>${esc(a.destination_host)}</td>
        <td>${esc(a.user)}</td>
        <td class="msg">${esc(a.message)}</td>
      </tr>`).join("") :
      '<tr><td colspan="7" class="empty">No events match these filters. Widen the time range or clear the search.</td></tr>';
    const from = d.total ? (d.page - 1) * d.size + 1 : 0;
    const to = Math.min(d.total, d.page * d.size);
    $("pager-info").textContent = `Showing ${from}–${to} of ${nf.format(d.total)}`;
    $("prev").disabled = d.page <= 1;
    $("next").disabled = to >= d.total;
  }

  async function load() {
    try {
      const [summary, alerts] = await Promise.all([api("/api/dashboard"), api("/api/alerts")]);
      clearError();
      renderSummary(summary);
      renderAlerts(alerts);
      setStatus(true, "Elasticsearch connected · updated " + new Date().toLocaleTimeString());
    } catch (e) {
      showError(e.message);
    }
  }

  function syncKpis() {
    document.querySelectorAll(".kpi-btn").forEach((b) =>
      b.setAttribute("aria-pressed", String(b.dataset.type === state.type)));
    $("type").value = state.type;
  }
  function changed() { state.page = 1; syncKpis(); load(); }

  let timer;
  $("q").addEventListener("input", (e) => { clearTimeout(timer); timer = setTimeout(() => { state.q = e.target.value.trim(); changed(); }, 350); });
  ["range", "type", "severity"].forEach((id) => $(id).addEventListener("change", (e) => { state[id] = e.target.value; changed(); }));
  document.querySelectorAll(".kpi-btn").forEach((b) => b.addEventListener("click", () => {
    state.type = state.type === b.dataset.type ? "" : b.dataset.type; changed();
  }));
  $("reset").addEventListener("click", () => {
    Object.assign(state, { q: "", range: "7d", type: "", severity: "", page: 1 });
    $("q").value = ""; $("range").value = "7d"; $("severity").value = ""; syncKpis(); load();
  });
  $("refresh").addEventListener("click", load);
  $("filters").addEventListener("submit", (e) => e.preventDefault());
  $("prev").addEventListener("click", () => { state.page = Math.max(1, state.page - 1); load(); });
  $("next").addEventListener("click", () => { state.page += 1; load(); });

  load();
  setInterval(load, REFRESH_MS);
})();
