(() => {
  "use strict";

  const state = {
    serverUrl: "https://localhost:7029",
    mode: "relay", // "relay" | "direct"
    token: "",
    role: "Viewer",
    username: "",
    agents: [],
    selectedAgentId: null,
    agentDetail: null,
    alerts: [],
    auditLogs: [],
    activeSection: "Overview",
    activeSubtab: "Disks",
    alertFilter: "ALL",
    showResolved: false,
    hours: 1,
    hubConn: null,
    lastConnectedAt: null,
    lastUpdatedAt: null,
    telemetryChart: null,
    networkChart: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }

  function escapeCsvCell(v) {
    let s = String(v ?? "");
    const trimmed = s.trimStart();
    if (trimmed.length > 0 && "=+-@\t\r".includes(trimmed[0])) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  }

  function fmtBytesRate(bps) {
    const v = Number(bps || 0);
    if (v >= 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(1)} MiB/s`;
    if (v >= 1024) return `${(v / 1024).toFixed(1)} KiB/s`;
    return `${v.toFixed(0)} B/s`;
  }

  function fmtBytesTotal(b) {
    const v = Number(b || 0);
    if (v >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(1)} GB`;
    if (v >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(1)} MB`;
    if (v >= 1024) return `${(v / 1024).toFixed(1)} KB`;
    return `${v} B`;
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleTimeString();
  }

  function fmtDateTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
  }

  function setStatus(msg, isError = false) {
    const el = $("globalStatusMsg");
    el.textContent = msg;
    el.className = isError ? "text-red" : "muted";
  }

  function apiBase() {
    return state.mode === "relay" ? "/relay" : state.serverUrl.replace(/\/+$/, "");
  }

  async function apiFetch(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
    if (state.mode === "relay") headers["X-Monitoring-Server"] = state.serverUrl;
    if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";

    const res = await fetch(`${apiBase()}${path}`, { ...opts, headers });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!res.ok) {
      const msg = (data && (data.message || data.Message || data.title)) || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  // ---------------- CHARTS & GAUGES ----------------
  function initCharts() {
    if (state.telemetryChart) state.telemetryChart.destroy();
    if (state.networkChart) state.networkChart.destroy();

    const commonOpts = {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: "#64748b", maxTicksLimit: 8, font: { size: 10 } }, grid: { color: "rgba(30,41,59,0.5)" } },
        y: { ticks: { color: "#64748b", font: { size: 10 } }, grid: { color: "rgba(30,41,59,0.5)" } },
      },
    };

    state.telemetryChart = new Chart($("telemetryChart"), {
      type: "line",
      data: {
        labels: [],
        datasets: [
          { label: "CPU %", data: [], borderColor: "#10B981", borderWidth: 2, pointRadius: 0, tension: 0.25 },
          { label: "RAM %", data: [], borderColor: "#38BDF8", borderWidth: 2, pointRadius: 0, tension: 0.25 },
          { label: "Disk %", data: [], borderColor: "#A855F7", borderWidth: 1.8, pointRadius: 0, tension: 0.25 },
        ],
      },
      options: { ...commonOpts, scales: { ...commonOpts.scales, y: { ...commonOpts.scales.y, min: 0, max: 100 } } },
    });

    state.networkChart = new Chart($("networkChart"), {
      type: "line",
      data: {
        labels: [],
        datasets: [
          { label: "Upload", data: [], borderColor: "#F59E0B", backgroundColor: "rgba(245,158,11,0.12)", fill: true, borderWidth: 2, pointRadius: 0, tension: 0.25 },
          { label: "Download", data: [], borderColor: "#38BDF8", backgroundColor: "rgba(56,189,248,0.12)", fill: true, borderWidth: 2, pointRadius: 0, tension: 0.25 },
        ],
      },
      options: { ...commonOpts, scales: { ...commonOpts.scales, y: { ...commonOpts.scales.y, min: 0 } } },
    });
  }

  function updateGauge(arcId, txtId, badgeId, label, pct) {
    const val = Math.max(0, Math.min(100, Number(pct || 0)));
    const circ = 339.292;
    $(arcId).style.strokeDashoffset = (circ * (1 - val / 100)).toFixed(2);
    $(txtId).textContent = `${val.toFixed(1)}%`;
    const badge = $(badgeId);
    if (val >= 95) { badge.className = "status-pill crit"; badge.textContent = `${label}: CRITICAL`; }
    else if (val >= 85) { badge.className = "status-pill warn"; badge.textContent = `${label}: WARNING`; }
    else { badge.className = "status-pill ok"; badge.textContent = `${label}: OK`; }
  }

  // ---------------- RENDERING ----------------
  function renderSummary() {
    const total = state.agents.length;
    const online = state.agents.filter((a) => a.isOnline).length;
    const offline = total - online;
    const activeAlerts = state.alerts.filter((a) => !a.isResolved);
    const critCount = activeAlerts.filter((a) => String(a.severity).toUpperCase() === "CRITICAL").length;

    $("kpiTotalNodes").textContent = total;
    $("kpiOnlineNodes").textContent = online;
    $("kpiOfflineNodes").textContent = offline;
    $("kpiActiveAlerts").textContent = activeAlerts.length;
    $("kpiCriticalAlerts").textContent = `${critCount} critical`;

    const sbBadge = $("sidebarAlertBadge");
    if (activeAlerts.length > 0) {
      sbBadge.textContent = activeAlerts.length;
      sbBadge.classList.remove("hidden");
    } else {
      sbBadge.classList.add("hidden");
    }

    const sel = $("agentSelector");
    const prev = state.selectedAgentId;
    sel.innerHTML = state.agents.map((a) => `<option value="${esc(a.agentId)}">${esc(a.agentId)}</option>`).join("");
    if (prev && state.agents.some((a) => a.agentId === prev)) sel.value = prev;
    else if (state.agents.length > 0) { state.selectedAgentId = state.agents[0].agentId; sel.value = state.selectedAgentId; }

    $("streamAgentChip").textContent = state.selectedAgentId || "—";
    $("cmdTargetChip").textContent = state.selectedAgentId || "—";

    const curAgent = state.agents.find((a) => a.agentId === state.selectedAgentId);
    if (curAgent) {
      const cpuVal = curAgent.lastCpuUsage ?? curAgent.cpuUsage ?? 0;
      const ramVal = curAgent.lastRamUsage ?? curAgent.ramUsage ?? 0;
      const ramTot = curAgent.lastRamTotalBytes ?? curAgent.ramTotalBytes;
      const ramAvail = curAgent.lastRamAvailableBytes ?? curAgent.ramAvailableBytes;
      updateGauge("cpuGaugeArc", "cpuGaugeText", "cpuStatusBadge", "CPU", cpuVal);
      updateGauge("ramGaugeArc", "ramGaugeText", "ramStatusBadge", "RAM", ramVal);
      const totGb = ramTot ? (ramTot / 1024 ** 3).toFixed(1) : "?";
      const usedGb = ramTot && ramAvail != null ? ((ramTot - ramAvail) / 1024 ** 3).toFixed(1) : "?";
      $("ramBytesText").textContent = `${usedGb} / ${totGb} GB`;
      state.agentDetail = curAgent;
      renderSubtab();
    } else {
      state.selectedAgentId = null;
      state.agentDetail = null;
      updateGauge("cpuGaugeArc", "cpuGaugeText", "cpuStatusBadge", "CPU", 0);
      updateGauge("ramGaugeArc", "ramGaugeText", "ramStatusBadge", "RAM", 0);
      $("ramBytesText").textContent = "0 / 0 GB";
      renderSubtab();
    }

    $("overviewNodesTbody").innerHTML = state.agents.map((a) => `
      <tr class="${a.agentId === state.selectedAgentId ? "selected" : ""}" data-select-agent="${esc(a.agentId)}" style="cursor:pointer;">
        <td><b>${esc(a.agentId)}</b></td>
        <td>${esc(a.ipAddress)}</td>
        <td>${Number(a.lastCpuUsage ?? a.cpuUsage ?? 0).toFixed(1)}%</td>
        <td>${Number(a.lastRamUsage ?? a.ramUsage ?? 0).toFixed(1)}%</td>
        <td class="${a.isOnline ? "text-green" : "text-red"}">● ${a.isOnline ? "ONLINE" : "OFFLINE"}</td>
      </tr>
    `).join("");

    $("fleetNodesTbody").innerHTML = state.agents.map((a) => `
      <tr class="${a.agentId === state.selectedAgentId ? "selected" : ""}" data-select-agent="${esc(a.agentId)}" style="cursor:pointer;">
        <td><b>${esc(a.agentId)}</b></td>
        <td>${esc(a.hostname)}</td>
        <td>${esc(a.ipAddress)}</td>
        <td>${esc(a.operatingSystem)}</td>
        <td>${esc(a.osVersion)}</td>
        <td>${Number(a.lastCpuUsage ?? a.cpuUsage ?? 0).toFixed(1)}%</td>
        <td>${Number(a.lastRamUsage ?? a.ramUsage ?? 0).toFixed(1)}%</td>
        <td>${fmtBytesRate(a.networkDownloadBytesPerSecond)}</td>
        <td>${fmtBytesRate(a.networkUploadBytesPerSecond)}</td>
        <td>${a.networkLatencyMs != null ? `${Number(a.networkLatencyMs).toFixed(1)} ms` : "N/A"}</td>
        <td>${Number(a.packetLossPercent || 0).toFixed(1)}%</td>
        <td>${fmtTime(a.lastSeen)}</td>
        <td class="${a.isOnline ? "text-green" : "text-red"}">● ${a.isOnline ? "ONLINE" : "OFFLINE"}</td>
      </tr>
    `).join("");

    const isAdmin = state.role.toLowerCase() === "admin";
    const hasAgent = Boolean(state.selectedAgentId);
    document.querySelectorAll(".admin-only").forEach((el) => {
      el.disabled = !isAdmin || !hasAgent;
    });
    if ($("exportCsvBtn")) $("exportCsvBtn").disabled = !hasAgent;
    $("diagLastUpd").textContent = state.lastUpdatedAt ? fmtDateTime(state.lastUpdatedAt) : "—";
  }

  function renderAlerts() {
    const isAdmin = state.role.toLowerCase() === "admin";
    const active = state.alerts.filter((a) => !a.isResolved).slice(0, 10);
    $("overviewAlertsTbody").innerHTML = active.map((a) => `
      <tr>
        <td class="${sevClass(a.severity)}">${esc(a.severity)}</td>
        <td>${esc(a.alertType)}</td>
        <td title="${esc(a.message)}">${esc(a.message).slice(0, 44)}</td>
        <td>${fmtTime(a.createdAt)}</td>
        <td>${isAdmin ? `<button class="btn btn-primary btn-sm" data-resolve-alert="${a.id}">Resolve</button>` : "—"}</td>
      </tr>
    `).join("");

    let filtered = state.alerts.filter((a) => state.showResolved || !a.isResolved);
    if (state.alertFilter === "CRITICAL") filtered = filtered.filter((a) => String(a.severity).toUpperCase() === "CRITICAL");
    else if (state.alertFilter === "WARNING") filtered = filtered.filter((a) => String(a.severity).toUpperCase() === "WARNING");
    else if (state.alertFilter === "NEW_AGENT") {
      filtered = filtered.filter((a) => {
        const at = String(a.alertType || "").toUpperCase();
        const sev = String(a.severity || "").toUpperCase();
        return at === "SYSTEM" || sev === "INFO";
      });
    }

    $("alertsCenterTbody").innerHTML = filtered.map((a) => `
      <tr>
        <td>${a.id}</td>
        <td>${esc(a.agentId)}</td>
        <td>${esc(a.alertType)}</td>
        <td class="${sevClass(a.severity)}">${esc(a.severity)}</td>
        <td>${esc(a.resourceKey || "-")}</td>
        <td>${esc(a.message)}</td>
        <td>${fmtDateTime(a.createdAt)}</td>
        <td>${!a.isResolved && isAdmin ? `<button class="btn btn-primary btn-sm" data-resolve-alert="${a.id}">Resolve</button>` : (a.isResolved ? '<span class="muted">Resolved</span>' : "—")}</td>
      </tr>
    `).join("");
  }

  function sevClass(s) {
    const u = String(s || "").toUpperCase();
    if (u === "CRITICAL") return "sev-crit";
    if (u === "WARNING") return "sev-warn";
    return "sev-info";
  }

  function renderSubtab() {
    const d = state.agentDetail;
    const box = $("subtabContent");
    if (!d) { box.innerHTML = `<p class="muted" style="padding:10px;">Select a node to view details.</p>`; return; }

    if (state.activeSubtab === "Disks") {
      const disks = d.disks || [];
      box.innerHTML = `<table><thead><tr><th>PATH</th><th>DEVICE</th><th>USED</th><th>FREE</th><th>TOTAL</th><th>USAGE</th></tr></thead><tbody>` +
        disks.map((x) => {
          const pct = Number(x.usagePercent ?? x.diskUsage ?? 0);
          return `<tr>
            <td>${esc(x.path ?? x.diskPath)}</td><td>${esc(x.device)}</td>
            <td>${fmtBytesTotal(x.usedBytes ?? x.diskUsedBytes)}</td><td>${fmtBytesTotal(x.freeBytes ?? x.diskFreeBytes)}</td>
            <td>${fmtBytesTotal(x.totalBytes ?? x.diskTotalBytes)}</td>
            <td>${pct.toFixed(1)}% <span class="prog-bg"><span class="prog-fg ${pct >= 90 ? "crit" : ""}" style="width:${Math.min(100, pct)}%"></span></span></td>
          </tr>`;
        }).join("") + `</tbody></table>`;
    } else if (state.activeSubtab === "Services") {
      const svcs = d.services || [];
      box.innerHTML = `<table><thead><tr><th>SERVICE</th><th>HOST</th><th>PORT</th><th>STATUS</th><th>LATENCY</th></tr></thead><tbody>` +
        svcs.map((s) => `<tr>
          <td>${esc(s.serviceName || s.name)}</td><td>${esc(s.host)}</td><td>${s.port}</td>
          <td class="${s.status === "UP" ? "text-green" : (s.status === "DEGRADED" ? "text-amber" : "text-red")}"><b>${esc(s.status)}</b></td>
          <td>${s.responseTimeMs != null && s.responseTimeMs >= 0 ? `${Number(s.responseTimeMs).toFixed(1)} ms` : "0.0 ms"}</td>
        </tr>`).join("") + `</tbody></table>`;
    } else if (state.activeSubtab === "Processes") {
      const procs = d.topProcesses || [];
      box.innerHTML = `<table><thead><tr><th>PID</th><th>PROCESS NAME</th><th>CPU %</th><th>RAM %</th><th>RAM (MB)</th></tr></thead><tbody>` +
        procs.map((p) => {
          const mb = p.memoryMb != null ? Number(p.memoryMb) : (Number(p.memoryBytes || 0) / (1024 * 1024));
          return `<tr>
          <td>${p.pid}</td><td><b>${esc(p.name)}</b></td>
          <td>${Number(p.cpuPercent || 0).toFixed(1)}%</td><td>${Number(p.memoryPercent || 0).toFixed(1)}%</td>
          <td>${mb.toFixed(1)} MB</td>
        </tr>`;
        }).join("") + `</tbody></table>`;
    } else if (state.activeSubtab === "NetIf") {
      const ifs = d.networkInterfaces || [];
      box.innerHTML = `<table><thead><tr><th>INTERFACE</th><th>STATE</th><th>UPLOAD (B/s)</th><th>DOWNLOAD (B/s)</th><th>TOTAL SENT</th><th>TOTAL RECV</th></tr></thead><tbody>` +
        ifs.map((n) => `<tr>
          <td><b>${esc(n.name)}</b></td>
          <td class="${n.isUp ? "text-green" : "text-red"}">${n.isUp ? "UP" : "DOWN"}</td>
          <td>${Number(n.uploadBytesPerSecond || 0).toFixed(0)}</td><td>${Number(n.downloadBytesPerSecond || 0).toFixed(0)}</td>
          <td>${Number(n.bytesSent ?? n.bytesSentTotal ?? 0).toLocaleString()}</td><td>${Number(n.bytesReceived ?? n.bytesRecvTotal ?? 0).toLocaleString()}</td>
        </tr>`).join("") + `</tbody></table>`;
    }
  }

  function renderAuditLogs() {
    $("auditLogTbody").innerHTML = state.auditLogs.map((l) => `
      <tr>
        <td>${fmtDateTime(l.createdAt)}</td>
        <td>${esc(l.actor)}</td>
        <td><b>${esc(l.action)}</b></td>
        <td>${esc(l.entityType)}</td>
        <td>${esc(l.entityId)}</td>
        <td>${esc(l.details)}</td>
      </tr>
    `).join("");
  }

  // ---------------- DATA LOADING ----------------
  async function loadHistoryCharts() {
    if (!state.telemetryChart || !state.networkChart) return;
    if (!state.selectedAgentId) {
      state.telemetryChart.data.labels = [];
      state.telemetryChart.data.datasets.forEach((d) => { d.data = []; });
      state.telemetryChart.update();
      state.networkChart.data.labels = [];
      state.networkChart.data.datasets.forEach((d) => { d.data = []; });
      state.networkChart.update();
      $("statCpuCur").textContent = "0.00%";
      $("statCpuMin").textContent = "0.00%";
      $("statCpuMax").textContent = "0.00%";
      $("statAvgCombo").textContent = "0.0% / 0.0%";
      return;
    }
    const to = new Date();
    const from = new Date(to.getTime() - state.hours * 3600 * 1000);
    const res = await apiFetch(`/api/metrics/${encodeURIComponent(state.selectedAgentId)}?fromUtc=${encodeURIComponent(from.toISOString())}&toUtc=${encodeURIComponent(to.toISOString())}&page=1&pageSize=120`);
    const items = (res.items || []).slice().sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));

    const labels = items.map((x) => fmtTime(x.timestamp));
    const cpus = items.map((x) => Number(x.cpuUsage || 0));
    const rams = items.map((x) => Number(x.ramUsage || 0));
    const disks = items.map((x) => Number(x.diskUsage || 0));

    state.telemetryChart.data.labels = labels;
    state.telemetryChart.data.datasets[0].data = cpus;
    state.telemetryChart.data.datasets[1].data = rams;
    state.telemetryChart.data.datasets[2].data = disks;
    state.telemetryChart.update();

    if (cpus.length > 0) {
      $("statCpuCur").textContent = `${cpus[cpus.length - 1].toFixed(2)}%`;
      $("statCpuMin").textContent = `${Math.min(...cpus).toFixed(2)}%`;
      $("statCpuMax").textContent = `${Math.max(...cpus).toFixed(2)}%`;
      const avgC = cpus.reduce((a, b) => a + b, 0) / cpus.length;
      const avgR = rams.reduce((a, b) => a + b, 0) / rams.length;
      $("statAvgCombo").textContent = `${avgC.toFixed(1)}% / ${avgR.toFixed(1)}%`;
    }

    const ups = items.map((x) => Number(x.networkUploadBytesPerSecond || 0));
    const downs = items.map((x) => Number(x.networkDownloadBytesPerSecond || 0));
    const peak = Math.max(1, ...ups, ...downs);
    let div = 1, unit = "B/s";
    if (peak >= 1024 * 1024) { div = 1024 * 1024; unit = "MiB/s"; }
    else if (peak >= 1024) { div = 1024; unit = "KiB/s"; }
    $("netUnitLabel").textContent = unit;
    state.networkChart.data.labels = labels;
    state.networkChart.data.datasets[0].data = ups.map((v) => +(v / div).toFixed(2));
    state.networkChart.data.datasets[1].data = downs.map((v) => +(v / div).toFixed(2));
    state.networkChart.update();
  }

  async function loadAgentDetail() {
    if (!state.selectedAgentId) { state.agentDetail = null; renderSubtab(); return; }
    state.agentDetail = await apiFetch(`/api/agents/${encodeURIComponent(state.selectedAgentId)}`);
    renderSubtab();
  }

  async function refreshAll() {
    const rBtn = $("refreshBtn");
    if (rBtn) rBtn.disabled = true;
    try {
      const alertsPath = state.showResolved
        ? "/api/alerts?page=1&pageSize=150"
        : "/api/alerts?isResolved=false&page=1&pageSize=150";
      const [agents, alerts, audit] = await Promise.all([
        apiFetch("/api/agents"),
        apiFetch(alertsPath),
        apiFetch("/api/audit?take=100"),
      ]);
      state.agents = agents || [];
      state.alerts = (alerts && alerts.items) ? alerts.items : (Array.isArray(alerts) ? alerts : []);
      state.auditLogs = Array.isArray(audit) ? audit : (audit?.items || []);
      state.lastUpdatedAt = new Date().toISOString();
      renderSummary();
      renderAlerts();
      renderAuditLogs();
      await Promise.all([loadAgentDetail(), loadHistoryCharts()]);
      setStatus("Synchronized with Monitoring.Server");
    } catch (err) {
      setStatus(`Refresh error: ${err.message}`, true);
    } finally {
      if (rBtn) rBtn.disabled = false;
    }
  }

  // ---------------- SIGNALR ----------------
  function setConnUi(statusText, connected) {
    const pill = $("connPill");
    pill.className = `conn-pill ${connected ? "connected" : "disconnected"}`;
    $("connPillText").textContent = statusText;
    $("diagStatus").textContent = statusText;
    $("diagLastConn").textContent = state.lastConnectedAt ? fmtDateTime(state.lastConnectedAt) : "—";
    $("diagTargetInfo").textContent = `${state.serverUrl} (${state.mode})`;
  }

  async function startSignalR() {
    if (state.hubConn) {
      try { await state.hubConn.stop(); } catch {}
    }
    const hubUrl = state.mode === "relay"
      ? `/relay/monitoringHub?targetServer=${encodeURIComponent(state.serverUrl)}`
      : `${state.serverUrl.replace(/\/+$/, "")}/monitoringHub`;

    const conn = new signalR.HubConnectionBuilder()
      .withUrl(hubUrl, { accessTokenFactory: () => state.token })
      .withAutomaticReconnect([0, 2000, 5000, 10000])
      .build();

    conn.onreconnecting(() => setConnUi("Reconnecting...", false));
    conn.onreconnected(() => { state.lastConnectedAt = new Date().toISOString(); setConnUi("Connected", true); });
    conn.onclose(() => setConnUi("Disconnected", false));

    conn.on("MetricUpdated", (m) => {
      const idx = state.agents.findIndex((a) => a.agentId === m.agentId);
      if (idx >= 0) {
        Object.assign(state.agents[idx], {
          lastCpuUsage: m.cpuUsage, lastRamUsage: m.ramUsage, lastRamTotalBytes: m.ramTotalBytes,
          lastRamAvailableBytes: m.ramAvailableBytes, lastDiskUsage: m.diskUsage,
          networkUploadBytesPerSecond: m.networkUploadBytesPerSecond,
          networkDownloadBytesPerSecond: m.networkDownloadBytesPerSecond,
          networkLatencyMs: m.networkLatencyMs, packetLossPercent: m.packetLossPercent,
          disks: m.disks && m.disks.length ? m.disks : state.agents[idx].disks,
          services: m.services && m.services.length ? m.services : state.agents[idx].services,
          topProcesses: m.topProcesses && m.topProcesses.length ? m.topProcesses : state.agents[idx].topProcesses,
          networkInterfaces: m.networkInterfaces && m.networkInterfaces.length ? m.networkInterfaces : state.agents[idx].networkInterfaces,
          isOnline: true, lastSeen: m.timestamp,
        });
      } else {
        refreshAll();
      }
      state.lastUpdatedAt = new Date().toISOString();
      renderSummary();
      if (m.agentId === state.selectedAgentId) {
        const lbl = fmtTime(m.timestamp);
        const tc = state.telemetryChart;
        if (tc) {
          tc.data.labels.push(lbl);
          tc.data.datasets[0].data.push(Number(m.cpuUsage || 0));
          tc.data.datasets[1].data.push(Number(m.ramUsage || 0));
          tc.data.datasets[2].data.push(Number(m.diskUsage || 0));
          if (tc.data.labels.length > 60) { tc.data.labels.shift(); tc.data.datasets.forEach((d) => d.data.shift()); }
          tc.update();
        }
      }
    });

    conn.on("AgentStatusChanged", (st) => {
      const idx = state.agents.findIndex((a) => a.agentId === st.agentId);
      if (idx >= 0) Object.assign(state.agents[idx], st);
      else refreshAll();
      renderSummary();
    });

    conn.on("AlertUpdated", () => { refreshAll(); });
    conn.on("AgentDeleted", (id) => {
      state.agents = state.agents.filter((a) => a.agentId !== id);
      if (state.selectedAgentId === id) state.selectedAgentId = state.agents[0]?.agentId || null;
      refreshAll();
    });
    conn.on("CommandAckReceived", (ack) => {
      const ts = ack.executedAtUtc ?? ack.acknowledgedAtUtc;
      $("lastCmdStatus").textContent = `[${fmtTime(ts)}] ACK from ${ack.agentId} | ${ack.commandType} => ${ack.status}: ${ack.message}`;
      refreshAll();
    });

    state.hubConn = conn;
    setConnUi("Connecting...", false);
    try {
      await conn.start();
      state.lastConnectedAt = new Date().toISOString();
      setConnUi("Connected", true);
    } catch (err) {
      setConnUi("Connection Failed", false);
      setStatus(`SignalR error: ${err.message}`, true);
    }
  }

  // ---------------- ACTIONS ----------------
  async function sendRemoteCommand(cmdType, parameters = {}) {
    if (!state.selectedAgentId) {
      $("lastCmdStatus").textContent = "Select an Agent before sending a command.";
      setStatus("Select an Agent before sending a command.", true);
      return;
    }
    $("lastCmdStatus").textContent = `Sending encrypted ${cmdType} to ${state.selectedAgentId}...`;
    try {
      const res = await apiFetch(`/api/agents/${encodeURIComponent(state.selectedAgentId)}/commands`, {
        method: "POST",
        body: JSON.stringify({ commandType: cmdType, parameters }),
      });
      $("lastCmdStatus").textContent = `[${new Date().toLocaleTimeString()}] ${state.selectedAgentId} | ${cmdType} => ${res.status || "SENT"}: ${res.message || ""}`;
      await refreshAll();
    } catch (err) {
      $("lastCmdStatus").textContent = `Command failed: ${err.message}`;
    }
  }

  async function exportCsv() {
    if (!state.selectedAgentId) {
      setStatus("Select an Agent before exporting CSV.", true);
      return;
    }
    setStatus(`Exporting CSV for ${state.selectedAgentId}...`);
    const to = new Date();
    const from = new Date(to.getTime() - state.hours * 3600 * 1000);
    const rows = [];
    let page = 1;
    const pageSize = 500;
    while (rows.length < 20000) {
      const res = await apiFetch(`/api/metrics/${encodeURIComponent(state.selectedAgentId)}?fromUtc=${encodeURIComponent(from.toISOString())}&toUtc=${encodeURIComponent(to.toISOString())}&page=${page}&pageSize=${pageSize}`);
      const items = res.items || [];
      rows.push(...items);
      if (items.length < pageSize || rows.length >= (res.totalCount || 0)) break;
      page++;
    }
    rows.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
    const lines = ["TimestampUtc,AgentId,CpuUsagePercent,RamUsagePercent,DiskUsagePercent,UploadBytesPerSecond,DownloadBytesPerSecond,NetworkLatencyMs,PacketLossPercent"];
    for (const r of rows) {
      lines.push([
        escapeCsvCell(new Date(r.timestamp).toISOString()),
        escapeCsvCell(r.agentId),
        Number(r.cpuUsage || 0).toFixed(2),
        Number(r.ramUsage || 0).toFixed(2),
        r.diskUsage != null ? Number(r.diskUsage).toFixed(2) : "",
        Number(r.networkUploadBytesPerSecond || 0).toFixed(2),
        Number(r.networkDownloadBytesPerSecond || 0).toFixed(2),
        r.networkLatencyMs != null ? Number(r.networkLatencyMs).toFixed(2) : "",
        Number(r.packetLossPercent || 0).toFixed(2),
      ].join(","));
    }
    const blob = new Blob(["\uFEFF" + lines.join("\r\n")], { type: "text/csv;charset=utf-8;" });
    const a = document.createElement("a");
    const objUrl = URL.createObjectURL(blob);
    a.href = objUrl;
    a.download = `${state.selectedAgentId}_${new Date().toISOString().replace(/[:.]/g, "-")}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(objUrl), 1000);
    setStatus(`Exported ${rows.length} metric rows to CSV.`);
  }

  // ---------------- EVENT WIRING ----------------
  function normalizeServerInput(raw) {
    const val = String(raw || "").trim();
    try {
      const u = new URL(val);
      return `${u.protocol}//${u.host}`;
    } catch {
      return val.replace(/\/+$/, "");
    }
  }

  function applyDirectHostHint() {
    const modeSel = $("transportModeSelect");
    const urlInput = $("serverUrlInput");
    if (!modeSel || !urlInput) return;
    const isRemoteBrowser = location.hostname && location.hostname !== "localhost" && location.hostname !== "127.0.0.1";
    if (modeSel.value === "direct" && isRemoteBrowser) {
      try {
        const u = new URL(urlInput.value);
        if (u.hostname === "localhost" || u.hostname === "127.0.0.1") {
          const proto = location.protocol === "https:" ? "https:" : "http:";
          const port = proto === "https:" ? (u.port === "5224" ? "7029" : (u.port || "7029")) : "5224";
          urlInput.value = `${proto}//${location.hostname}:${port}`;
        }
      } catch {}
    }
  }

  async function bootApp() {
    try {
      const cfg = await fetch("/web-config.json").then((r) => r.ok ? r.json() : null);
      if (cfg && cfg.defaultServerUrl) $("serverUrlInput").value = cfg.defaultServerUrl;
    } catch {}

    const modeSel = $("transportModeSelect");
    if (modeSel) modeSel.addEventListener("change", applyDirectHostHint);

    const saved = sessionStorage.getItem("np_web_auth");
    if (saved) {
      try {
        const s = JSON.parse(saved);
        Object.assign(state, s);
        enterDashboard();
      } catch { sessionStorage.removeItem("np_web_auth"); }
    }
  }

  async function enterDashboard() {
    $("loginOverlay").classList.add("hidden");
    $("appShell").classList.remove("hidden");
    $("userRoleLabel").textContent = `User: ${state.username} (${state.role})`;
    initCharts();
    await refreshAll();
    await startSignalR();
  }

  $("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("loginError").classList.add("hidden");
    const loginBtn = $("loginBtn");
    const username = $("usernameInput").value.trim();
    const password = $("passwordInput").value;
    if (!username || !password) {
      $("loginError").textContent = "Please enter Username and Password.";
      $("loginError").classList.remove("hidden");
      return;
    }
    state.serverUrl = normalizeServerInput($("serverUrlInput").value);
    $("serverUrlInput").value = state.serverUrl;
    state.mode = $("transportModeSelect").value;
    if (loginBtn) loginBtn.disabled = true;
    try {
      const res = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      state.token = res.token;
      state.role = res.role || "Viewer";
      state.username = res.username || username;
      sessionStorage.setItem("np_web_auth", JSON.stringify({
        serverUrl: state.serverUrl, mode: state.mode, token: state.token, role: state.role, username: state.username,
      }));
      await enterDashboard();
    } catch (err) {
      $("loginError").textContent = err.message;
      $("loginError").classList.remove("hidden");
    } finally {
      if (loginBtn) loginBtn.disabled = false;
    }
  });

  $("logoutBtn").addEventListener("click", async () => {
    sessionStorage.removeItem("np_web_auth");
    if (state.hubConn) try { await state.hubConn.stop(); } catch {}
    location.reload();
  });

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeSection = btn.dataset.section;
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b === btn));
      ["Overview", "Nodes", "Alerts", "Connection", "Audit"].forEach((s) => {
        $(`view${s}`).classList.toggle("hidden", s !== state.activeSection);
      });
      if (state.activeSection === "Overview") {
        if (state.telemetryChart) state.telemetryChart.resize();
        if (state.networkChart) state.networkChart.resize();
      }
    });
  });

  document.querySelectorAll(".subtab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeSubtab = btn.dataset.subtab;
      document.querySelectorAll(".subtab-btn").forEach((b) => b.classList.toggle("active", b === btn));
      renderSubtab();
    });
  });

  $("agentSelector").addEventListener("change", (e) => {
    state.selectedAgentId = e.target.value;
    renderSummary();
    loadAgentDetail();
    loadHistoryCharts();
  });

  $("timeRangeSelect").addEventListener("change", (e) => {
    state.hours = Number(e.target.value);
    loadHistoryCharts();
  });

  $("refreshBtn").addEventListener("click", refreshAll);
  $("exportCsvBtn").addEventListener("click", () => exportCsv().catch((e) => setStatus(e.message, true)));

  document.querySelectorAll("[data-cmd]").forEach((btn) => {
    btn.addEventListener("click", () => sendRemoteCommand(btn.dataset.cmd));
  });

  $("applyIntervalBtn").addEventListener("click", () => {
    sendRemoteCommand("SET_INTERVAL", { intervalSeconds: $("intervalSelect").value });
  });

  $("revokeDeleteAgentBtn").addEventListener("click", async () => {
    if (!state.selectedAgentId) {
      $("lastCmdStatus").textContent = "Select an Agent before revoking key & deleting.";
      setStatus("Select an Agent first.", true);
      return;
    }
    const targetId = state.selectedAgentId;
    if (!confirm(`Revoke RSA key, disconnect active TCP session, and permanently delete ${targetId}?`)) return;
    const btn = $("revokeDeleteAgentBtn");
    btn.disabled = true;
    try {
      await apiFetch(`/api/agents/${encodeURIComponent(targetId)}`, { method: "DELETE" });
      $("lastCmdStatus").textContent = `Revoked RSA key & deleted agent ${targetId}.`;
      setStatus(`Revoked key & deleted agent ${targetId}.`);
      await refreshAll();
    } catch (err) {
      $("lastCmdStatus").textContent = `Revoke & Delete failed: ${err.message}`;
      setStatus(`Revoke & Delete failed: ${err.message}`, true);
    } finally {
      btn.disabled = false;
    }
  });

  document.addEventListener("click", async (e) => {
    const row = e.target.closest("[data-select-agent]");
    if (row) {
      state.selectedAgentId = row.dataset.selectAgent;
      renderSummary();
      loadAgentDetail();
      loadHistoryCharts();
      return;
    }
    const rbtn = e.target.closest("[data-resolve-alert]");
    if (rbtn) {
      rbtn.disabled = true;
      try {
        await apiFetch(`/api/alerts/${rbtn.dataset.resolveAlert}/resolve`, { method: "PUT" });
        await refreshAll();
      } catch (err) {
        rbtn.disabled = false;
        setStatus(`Resolve failed: ${err.message}`, true);
      }
    }
  });

  $("showResolvedChk").addEventListener("change", async (e) => {
    state.showResolved = e.target.checked;
    await refreshAll();
  });
  document.querySelectorAll(".filter-btn").forEach((b) => {
    b.addEventListener("click", () => {
      state.alertFilter = b.dataset.sev;
      document.querySelectorAll(".filter-btn").forEach((x) => x.classList.toggle("active", x === b));
      renderAlerts();
    });
  });

  $("pingServerBtn").addEventListener("click", async () => {
    if (!state.hubConn || state.hubConn.state !== signalR.HubConnectionState.Connected) {
      $("diagPingRes").textContent = "Ping failed: SignalR is disconnected. Click Reconnect SignalR first.";
      return;
    }
    const t0 = performance.now();
    try {
      const serverUtc = await state.hubConn.invoke("Ping");
      const rtt = Math.round(performance.now() - t0);
      $("diagPingRes").textContent = `OK — RTT ${rtt} ms (Server UTC: ${new Date(serverUtc).toLocaleTimeString()})`;
    } catch (err) { $("diagPingRes").textContent = `Ping failed: ${err.message}`; }
  });
  $("reconnectBtn").addEventListener("click", async () => {
    const btn = $("reconnectBtn");
    btn.disabled = true;
    try { await startSignalR(); await refreshAll(); }
    finally { btn.disabled = false; }
  });
  $("disconnectBtn").addEventListener("click", async () => {
    if (state.hubConn) {
      try { await state.hubConn.stop(); }
      finally { setConnUi("Disconnected", false); }
    } else {
      setConnUi("Disconnected", false);
    }
  });

  bootApp();
})();
