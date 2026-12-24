/* ================================================================
   Wazuh Insight — client logic
   Backend contract: GET /api/alerts · POST /api/clear
   Alert fields: received_at, received_epoch, wazuh_timestamp, level,
   rule_id, description, agent, groups, ip, raw_log, raw_json
   ================================================================ */
"use strict";

/* ---------- helpers ---------- */
const $ = (id) => document.getElementById(id);

function esc(s) {
  return String(s === undefined || s === null ? "" : s).replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}

function wireCopy(btn, getText) {
  btn.addEventListener("click", () => {
    navigator.clipboard.writeText(getText()).then(() => {
      btn.textContent = "Copied";
      setTimeout(() => (btn.textContent = "Copy"), 1400);
    });
  });
}

/* ================================================================
   OVERVIEW PAGE (templates/index.html)
   This file is loaded by more than one page (the project keeps first-party
   JS in one file), so page-specific code is guarded by an element that
   only that page renders.
   ================================================================ */
if ($("alert-body")) {
  const ORIGINAL_TITLE = document.title;
  const POLL_MS = 2000;
  const RANGE_SECONDS = { "5m": 300, "1h": 3600, "24h": 86400 };
  const SEVERITY = { high: "Critical", mid: "Elevated", low: "Low", unknown: "Unknown" };
  const NO_IP = "IP not found";

  let allAlerts = [];
  let held = null;          // newest server list, not yet shown (see holding())
  let newestSeen = null;    // epoch of the newest alert ever fetched; null before the first fetch
  let unseenCount = 0;
  let unseenCritical = false;
  let currentRange = "all";
  let paintedKey = null;    // what the list currently shows, to skip identical repaints
  let openedKey = null;     // the alert shown in the detail view

  const epoch = (a) => a.received_epoch || 0;
  const keyOf = (a) => epoch(a) + "|" + a.rule_id + "|" + a.agent;
  const newest = (data) => data.reduce((m, a) => Math.max(m, epoch(a)), 0);

  function bucket(level) {
    const l = parseInt(level, 10);
    if (isNaN(l)) return "unknown";
    if (l >= 10) return "high";
    if (l >= 5) return "mid";
    return "low";
  }

  function levelBadge(level) {
    const b = bucket(level);
    return `<span class="lv ${b}" title="${SEVERITY[b]}">${b === "unknown" ? "?" : esc(level)}</span>`;
  }

  /* ---------- filtering ---------- */
  function applyRange(data) {
    if (currentRange === "all") return data;
    const cutoff = Date.now() / 1000 - RANGE_SECONDS[currentRange];
    return data.filter((a) => epoch(a) >= cutoff);
  }

  function getFiltered() {
    const q = $("f-search").value.trim().toLowerCase();
    const lvl = $("f-level").value;
    const agent = $("f-agent").value;

    let data = applyRange(allAlerts);
    if (lvl !== "all") data = data.filter((a) => bucket(a.level) === lvl);
    if (agent !== "all") data = data.filter((a) => a.agent === agent);
    if (q) {
      data = data.filter((a) =>
        [a.description, a.agent, a.rule_id, a.groups, a.ip]
          .some((v) => String(v || "").toLowerCase().includes(q))
      );
    }
    return data;
  }

  /* ---------- summary column ---------- */
  const rankRow = (n, label, title) =>
    `<li${title ? ` title="${esc(title)}"` : ""}><b>${n}</b><span>${esc(label)}</span></li>`;

  function renderSummary(data) {
    const n = { high: 0, mid: 0, low: 0, unknown: 0 };
    data.forEach((a) => n[bucket(a.level)]++);
    $("summary").innerHTML =
      rankRow(data.length, "Total") +
      rankRow(n.high, "Critical, level 10+") +
      rankRow(n.mid, "Elevated, level 5–9") +
      rankRow(n.low, "Low, level 0–4") +
      (n.unknown ? rankRow(n.unknown, "Unknown level") : "");
  }

  /* keyFn groups the alerts; labelFn names a group (default: its key). */
  function renderRank(containerId, data, keyFn, labelFn, limit = 10) {
    const counts = new Map();
    data.forEach((a) => {
      const k = keyFn(a);
      if (!k) return;
      const entry = counts.get(k) || { n: 0, label: labelFn ? labelFn(a) : k };
      entry.n++;
      counts.set(k, entry);
    });
    const top = [...counts.entries()].sort((x, y) => y[1].n - x[1].n).slice(0, limit);
    $(containerId).innerHTML = top.length
      ? top.map(([k, e]) => rankRow(e.n, e.label, labelFn ? "Rule " + k : "")).join("")
      : '<li class="none">No data in this range yet.</li>';
  }

  /* The last 24 minutes up to the newest listed alert, quiet minutes
     included. Each bar is stacked by severity, critical at the bottom so
     its height can be compared from one minute to the next. */
  function renderVolume(data) {
    const box = $("volume");
    const points = data.filter((a) => a.received_epoch);
    if (!points.length) {
      box.innerHTML = '<p class="empty-mini">No data in this range yet.</p>';
      return;
    }
    const WINDOW = 24, W = 12, H = 60;
    const last = Math.floor(newest(points) / 60);
    const bars = Array.from({ length: WINDOW }, () => [0, 0, 0]);
    points.forEach((a) => {
      const i = WINDOW - 1 - (last - Math.floor(a.received_epoch / 60));
      if (i >= 0) bars[i][{ high: 0, mid: 1, low: 2, unknown: 2 }[bucket(a.level)]]++;
    });
    const total = (b) => b[0] + b[1] + b[2];
    const max = Math.max(...bars.map(total));
    const scale = Math.max(4, max);
    const clock = (i) =>
      new Date((last - (WINDOW - 1 - i)) * 60000)
        .toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit", hour12: false });

    const svg = bars.map((b, i) => {
      let y = H;
      const parts = b.map((n, tone) => {
        const h = (n / scale) * H;
        y -= h;
        return n
          ? `<rect class="v${3 - tone}" x="${i * W}" y="${y}" width="${W - 2}" height="${Math.max(1, h - 1)}"/>`
          : "";
      }).join("");
      return `<g><title>${clock(i)}: ${total(b)} (${b[0]} critical)</title>` +
        `<rect x="${i * W}" y="0" width="${W}" height="${H}" fill="transparent"/>${parts}</g>`;
    }).join("");

    box.innerHTML =
      `<svg viewBox="0 0 ${WINDOW * W} ${H}" preserveAspectRatio="none" role="img" ` +
      `aria-label="Alerts per minute from ${clock(0)} to ${clock(WINDOW - 1)}, at most ${max} in one minute">${svg}</svg>` +
      `<div class="axis"><span>${clock(0)}</span><span>most ${max}</span><span>${clock(WINDOW - 1)}</span></div>`;
  }

  /* ---------- table ---------- */
  function renderTable(data, freshSince) {
    const body = $("alert-body");
    const empty = $("alert-empty");
    empty.hidden = data.length > 0;
    if (!data.length) {
      empty.innerHTML = allAlerts.length
        ? "<h2>No alerts match these filters</h2><p>Widen the time range or clear the search.</p>"
        : "<h2>Listening for alerts</h2><p>Rows appear the moment the Wazuh manager forwards an event.</p>";
    }

    const ips = {};
    data.forEach((a) => { if (a.ip !== NO_IP) ips[a.ip] = (ips[a.ip] || 0) + 1; });

    // The rows are rebuilt, so a focused row has to be found again.
    const focused = body.contains(document.activeElement) ? document.activeElement.dataset.key : null;

    body.innerHTML = "";
    data.forEach((a) => {
      const tr = document.createElement("tr");
      const b = bucket(a.level);
      tr.className = "row " + b + (freshSince !== null && epoch(a) > freshSince ? " flash" : "");
      tr.tabIndex = 0;
      tr.dataset.key = keyOf(a);
      const seen = ips[a.ip] || 0;
      const ip = seen
        ? esc(a.ip) + (seen > 1 ? ` <span class="t-again" title="In ${seen} of the listed alerts">×${seen}</span>` : "")
        : '<span class="t-none">none</span>';
      tr.innerHTML = `
        <td class="t-time">${esc(a.received_at)}</td>
        <td class="t-level">${levelBadge(a.level)}</td>
        <td class="t-desc" title="${esc(a.description)}">${esc(a.description)}</td>
        <td class="t-agent" title="${esc(a.agent)}">${esc(a.agent)}</td>
        <td class="t-ip">${ip}</td>
        <td class="t-rule">${a.rule_id === "Not specified" ? '<span class="t-none">none</span>' : esc(a.rule_id)}</td>
        <td class="t-groups" title="${esc(a.groups)}">${esc(a.groups)}</td>`;
      tr.addEventListener("click", () => openAlert(a));
      tr.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openAlert(a);
        }
      });
      body.appendChild(tr);
    });
    if (focused) focusRow(focused);
  }

  function focusRow(key) {
    const row = [...$("alert-body").children].find((tr) => tr.dataset.key === key);
    if (row) row.focus({ preventScroll: true });
  }

  function refreshAgents(data) {
    const sel = $("f-agent");
    const cur = sel.value;
    const agents = Array.from(new Set(data.map((a) => a.agent).filter(Boolean))).sort();
    const known = [...sel.options].slice(1).map((o) => o.value);
    // Rebuilding an unchanged <select> would close it under the operator.
    if (agents.join("\n") === known.join("\n")) return;
    sel.innerHTML =
      '<option value="all">All agents</option>' +
      agents.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
    if (agents.includes(cur)) sel.value = cur;
  }

  /* ---------- render pipeline ---------- */
  function renderAll(freshSince = null) {
    const data = getFiltered();
    const key = allAlerts.length + "#" + data.map(keyOf).join("\n");
    if (key === paintedKey) return;
    paintedKey = key;
    renderSummary(data);
    renderVolume(data);
    renderRank("list-rules", data,
      (a) => (a.rule_id === "Not specified" ? null : a.rule_id), (a) => a.description);
    renderRank("list-ips", data, (a) => (a.ip === NO_IP ? null : a.ip));
    renderTable(data, freshSince);
  }

  /* ---------- holding new rows back ----------
     A row must not slide away from under the operator as they reach for
     it. New alerts wait while the list is scrolled down, or while the
     pointer or keyboard was active on it in the last few seconds; a button
     shows how many. The time limit matters: a pointer parked on the list
     must not silently stop a live feed. */
  const ACTIVE_MS = 8000;
  let lastActivity = 0;

  function holding() {
    if ($("view-list").hidden) return false;
    return $("alert-scroll").scrollTop > 4 || Date.now() - lastActivity < ACTIVE_MS;
  }

  function show(data) {
    const since = allAlerts.length ? newest(allAlerts) : null;
    held = null;
    allAlerts = data;
    refreshAgents(data);
    renderAll(since);
    renderHeld();
  }

  function renderHeld() {
    const btn = $("held");
    const n = held ? held.filter((a) => epoch(a) > newest(allAlerts)).length : 0;
    btn.hidden = !n;
    btn.textContent = n + (n === 1 ? " new alert waiting" : " new alerts waiting");
  }

  function releaseIfIdle() {
    if (held && !holding()) show(held);
  }

  const scroller = $("alert-scroll");
  const active = (e) => { if (e.pointerType !== "touch") lastActivity = Date.now(); };
  $("alert-body").addEventListener("pointermove", active);
  $("alert-body").addEventListener("keydown", active);
  $("alert-body").addEventListener("pointerleave", () => {
    lastActivity = 0;
    setTimeout(releaseIfIdle, 400);
  });
  scroller.addEventListener("scroll", releaseIfIdle, { passive: true });
  $("held").addEventListener("click", () => {
    lastActivity = 0;
    show(held);
    scroller.scrollTop = 0;
  });

  /* ---------- one alert ----------
     Laid out along the same stations as the navigation line, so it reads
     as the route this event took. Opening it adds a history entry: Back
     returns to the list, as it would from a page. */
  function field(name, value) {
    return `<dt>${name}</dt><dd>${value}</dd>`;
  }

  function openAlert(a) {
    const raw = a.raw_json && typeof a.raw_json === "object" ? a.raw_json : {};
    const decoder = raw.decoder && raw.decoder.name;
    const payload = JSON.stringify(a.raw_json, null, 2);
    openedKey = keyOf(a);

    $("view-alert").innerHTML = `
      <div class="alert-head">
        <button type="button" class="btn" id="alert-back">All alerts</button>
        <h1 id="alert-title" tabindex="-1">${esc(a.description)}</h1>
      </div>
      <div class="trip">
        <section>
          <h2>Agents</h2>
          <dl class="kv">${field("Agent", esc(a.agent))}${field("Source IP", esc(a.ip))}</dl>
        </section>
        <section>
          <h2>Collect</h2>
          <dl class="kv">${field("Read from", esc(raw.location || "Not specified"))}<dt>Raw log</dt></dl>
          <pre class="codeblock">${esc(a.raw_log)}</pre>
        </section>
        <section>
          <h2>Parse</h2>
          <dl class="kv">${field("Decoder", esc(decoder || "Not specified"))}${field("Rule ID", esc(a.rule_id))}${field("Groups", esc(a.groups))}</dl>
        </section>
        <section>
          <h2>Overview</h2>
          <dl class="kv">${field("Severity", `${levelBadge(a.level)} ${SEVERITY[bucket(a.level)]}`)}${field("Received", esc(a.received_at))}${field("Wazuh timestamp", esc(a.wazuh_timestamp))}</dl>
        </section>
        <section>
          <div class="dsec-head"><h2>Full payload</h2><button type="button" class="copy-btn" id="copy-json">Copy</button></div>
          <pre class="codeblock">${esc(payload)}</pre>
        </section>
      </div>`;
    wireCopy($("copy-json"), () => payload);
    $("alert-back").addEventListener("click", () => history.back());

    $("view-list").hidden = true;
    $("view-alert").hidden = false;
    history.pushState({ alert: true }, "");
    $("main-content").scrollTop = 0;
    window.scrollTo(0, 0);
    $("alert-title").focus({ preventScroll: true });
  }

  let listScroll = 0;
  scroller.addEventListener("scroll", () => { listScroll = scroller.scrollTop; }, { passive: true });

  window.addEventListener("popstate", () => {
    if ($("view-list").hidden) {
      const at = listScroll;
      $("view-alert").hidden = true;
      $("view-list").hidden = false;
      scroller.scrollTop = at;
      focusRow(openedKey);
      openedKey = null;
    } else if (history.state && history.state.alert) {
      // Forward onto an entry whose alert is no longer rendered.
      history.back();
    }
  });
  if (history.state && history.state.alert) history.replaceState(null, "");

  /* ---------- CSV export ---------- */
  function exportCSV() {
    const data = getFiltered();
    if (!data.length) return;
    const headers = ["received_at", "wazuh_timestamp", "level", "rule_id", "description", "agent", "ip", "groups"];
    const rows = data.map((a) =>
      headers.map((h) => '"' + String(a[h] ?? "").replace(/"/g, '""') + '"').join(",")
    );
    const blob = new Blob([headers.join(",") + "\n" + rows.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "wazuh_alerts_" + new Date().toISOString().slice(0, 19).replace(/:/g, "-") + ".csv";
    link.click();
    URL.revokeObjectURL(url);
  }

  /* ---------- title counter and tab icon ---------- */
  function updateTitle() {
    $("tab-icon").href = `/static/icons/tab${unseenCritical ? "-alert" : ""}.svg`;
    document.title = unseenCount > 0 ? `(${unseenCount}) ${ORIGINAL_TITLE}` : ORIGINAL_TITLE;
  }
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      unseenCount = 0;
      unseenCritical = false;
      updateTitle();
    }
  });

  /* ---------- data ---------- */
  function setStatus(kind, text) {
    $("live-status").className = "st " + kind;
    $("live-status").textContent = text;
  }

  function announce(arrived) {
    const top = arrived[0];
    $("sr-announcer").textContent =
      (arrived.length === 1 ? "1 new alert" : arrived.length + " new alerts") +
      ". Latest: level " + top.level + ", " + top.description;
    if (document.hidden) {
      unseenCount += arrived.length;
      unseenCritical = unseenCritical || arrived.some((a) => bucket(a.level) === "high");
      updateTitle();
    }
    const token = $("line-token");
    token.classList.remove("go");
    token.getBoundingClientRect(); // restarts the animation
    token.classList.add("go");
  }

  async function fetchAlerts(force = false) {
    try {
      const res = await fetch("/api/alerts");
      if (res.status === 401) {
        window.location.href = "/login";
        return;
      }
      if (!res.ok) throw new Error("HTTP " + res.status);
      const data = await res.json();

      const firstFetch = newestSeen === null;
      const arrived = firstFetch ? [] : data.filter((a) => epoch(a) > newestSeen);
      newestSeen = Math.max(newestSeen || 0, newest(data));
      if (arrived.length) announce(arrived);

      const waiting = data.some((a) => epoch(a) > newest(allAlerts));
      if (waiting && !force && !firstFetch && holding()) {
        held = data;
        renderHeld();
      } else {
        show(data);
      }
      if ($("auto-refresh").checked) {
        setStatus("on", "Live, updated " + new Date().toLocaleTimeString("en-US", { hour12: false }));
      }
    } catch (e) {
      setStatus("bad", "Connection error");
    }
  }

  async function clearAlerts() {
    await fetch("/api/clear", { method: "POST" });
    unseenCount = 0;
    unseenCritical = false;
    updateTitle();
    fetchAlerts(true);
  }

  /* ---------- wiring ---------- */
  $("f-search").addEventListener("input", () => renderAll());
  $("f-level").addEventListener("change", () => renderAll());
  $("f-agent").addEventListener("change", () => renderAll());

  document.querySelectorAll(".seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".seg-btn").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      currentRange = b.dataset.range;
      renderAll();
    });
  });

  $("auto-refresh").addEventListener("change", () => {
    if ($("auto-refresh").checked) fetchAlerts();
    else setStatus("", "Paused");
  });
  $("btn-export").addEventListener("click", exportCSV);
  $("btn-clear").addEventListener("click", clearAlerts);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("view-alert").hidden) history.back();
  });

  fetchAlerts();
  setInterval(() => {
    if ($("auto-refresh").checked) fetchAlerts();
  }, POLL_MS);
}

/* ================================================================
   AGENTS PAGE (templates/agents.html)
   Backend contract: GET /api/agents · GET /api/agents/<id> ·
   POST /api/agents · POST /api/agents/<id>/key · POST /api/agents/<id>/delete

   The per-agent detail call is made ONLY when a row is clicked — never
   while rendering the list. `list` is one Wazuh API call for all agents;
   `get` is one call per agent, so fetching detail per row would turn
   every page load into O(n) API calls against a manager whose individual
   calls have been measured taking tens of seconds (see
   docs/architecture/execution-flow.md, Flow 4).
   ================================================================ */
if ($("agents-body")) {
  let agentList = [];

  /* ---------- transport ---------- */
  async function agentApi(url, fields) {
    const opts = fields
      ? {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams(fields).toString(),
        }
      : {};
    const res = await fetch(url, opts);
    if (res.status === 401) {
      window.location.href = "/login";
      throw new Error("unauthorized");
    }
    let payload = {};
    try {
      payload = await res.json();
    } catch (e) {
      // Not JSON — almost always an unhandled server-side exception, which
      // uvicorn returns as plain text. Surface the status so it is
      // debuggable from the browser instead of just "something broke".
      throw new Error("Console returned a non-JSON response (HTTP " + res.status + ").");
    }
    if (!res.ok) throw new Error(payload.error || "Request failed.");
    return payload;
  }

  /* ---------- page-level message ---------- */
  function pageMsg(text, kind) {
    const box = $("agents-msg");
    if (!text) {
      box.style.display = "none";
      return;
    }
    box.className = "msg " + (kind === "ok" ? "msg-ok" : "msg-err");
    box.textContent = text;
    box.style.display = "block";
  }

  /* ---------- formatting ---------- */
  function statusMark(status) {
    const s = String(status || "").toLowerCase();
    const kind = { active: "on", disconnected: "bad", pending: "pending" }[s] || "";
    return `<span class="st ${kind}">${esc(status || "unknown")}</span>`;
  }

  function fmtKeepAlive(value) {
    if (!value) return "—";
    const s = String(value).trim();
    // A never-seen agent comes back as a year-9999 sentinel or "Unknown".
    if (!s || s.startsWith("9999") || s === "Unknown") return "—";
    // agent_control reports lastKeepAlive as a Unix epoch *string*
    // (e.g. "1785149045"), not a formatted date — Date() cannot parse that
    // on its own, it has to be multiplied into milliseconds first.
    if (/^\d{9,13}$/.test(s)) {
      const n = Number(s);
      const d = new Date(s.length > 10 ? n : n * 1000);
      return isNaN(d.getTime()) ? s : d.toLocaleString("en-US", { hour12: false });
    }
    const d = new Date(s.includes("T") ? s : s.replace(" ", "T"));
    if (isNaN(d.getTime())) return s;
    return d.toLocaleString("en-US", { hour12: false });
  }

  function osText(os) {
    if (!os) return "—";
    if (typeof os === "string") return os;
    const parts = [os.name, os.version, os.arch].filter(Boolean);
    return parts.length ? parts.join(", ") : JSON.stringify(os);
  }

  /* ---------- list ---------- */
  function agentsEmptyRow(title, sub) {
    return `
      <tr><td colspan="4">
        <div class="tbl-empty"><h2>${esc(title)}</h2><p>${esc(sub)}</p></div>
      </td></tr>`;
  }

  function renderAgents() {
    const body = $("agents-body");
    $("agents-count").textContent = agentList.length;

    if (!agentList.length) {
      body.innerHTML = agentsEmptyRow(
        "No agents registered",
        "Use the form on this page to register the first agent on the manager."
      );
      return;
    }

    body.innerHTML = "";
    agentList.forEach((a) => {
      const tr = document.createElement("tr");
      tr.className = "row";
      tr.tabIndex = 0;
      tr.dataset.agentId = String(a.id);
      tr.setAttribute("aria-selected", String(String(a.id) === openAgentId));
      tr.innerHTML = `
        <td>${esc(a.id)}</td>
        <td><b>${esc(a.name)}</b></td>
        <td>${esc(a.ip)}</td>
        <td>${statusMark(a.status)}</td>`;
      tr.addEventListener("click", () => openAgent(a));
      tr.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openAgent(a);
        }
      });
      body.appendChild(tr);
    });
  }

  async function fetchAgents() {
    $("agents-status").textContent = "loading…";
    try {
      const data = await agentApi("/api/agents");
      agentList = data.agents || [];
      renderAgents();
      $("agents-status").textContent =
        "updated " + new Date().toLocaleTimeString("en-US", { hour12: false });
    } catch (e) {
      $("agents-body").innerHTML = agentsEmptyRow("Could not reach the manager", e.message);
      $("agents-status").textContent = "error";
    }
  }

  /* ---------- detail panel ----------
     Opens beside the list, in place of the groups and the add form, so
     the list stays readable while going from one agent to the next. */
  let openAgentId = null;

  function markOpenRow() {
    document.querySelectorAll("#agents-body tr.row").forEach((tr) =>
      tr.setAttribute("aria-selected", String(tr.dataset.agentId === openAgentId))
    );
  }

  function closeAgent() {
    if (openAgentId === null) return;
    const row = document.querySelector(`#agents-body tr[data-agent-id="${CSS.escape(openAgentId)}"]`);
    openAgentId = null;
    $("agent-panel").hidden = true;
    $("agents-side").hidden = false;
    markOpenRow();
    if (row) row.focus();
  }

  // Agent id "000" is the Wazuh manager's own entry, not an enrolled agent:
  // it has no key to extract and must not be removed. Both sections are
  // replaced with an explanatory note for it.
  const isManagerEntry = (a) => String(a.id) === "000";

  function managerNoteSection() {
    return `
      <div class="dsec">
        <p>This is the Wazuh manager's own entry, not an enrolled agent. It has
        no key to extract and cannot be removed from here.</p>
      </div>`;
  }

  function keyAndDangerSections(a) {
    return `
      <div class="dsec">
        <h2>Agent key</h2>
        <p class="hint">
          The key is what the monitored host authenticates with. It is shown here on
          request and never stored by this console.
        </p>
        <button type="button" class="btn btn-sm" id="agent-key-btn">
          Show key
        </button>
        <div id="agent-key-out"></div>
      </div>

      <div class="dsec">
        <h2>Danger zone</h2>
        <p class="hint">
          Removing an agent from the manager cannot be undone. The host has to be
          re-registered and re-keyed afterwards. After deleting, the host will usually
          re-register automatically once its <code>client.keys</code> file is removed
          and the Wazuh service is restarted — no manual key transfer needed if
          auto-enrollment (authd) is active on this manager.
        </p>
        <button type="button" class="btn btn-danger btn-sm" id="agent-del-btn">
          Delete agent
        </button>
        <div class="confirm-box" id="agent-del-confirm" hidden>
          <div class="f">
            <label for="agent-del-input">Type <code>${esc(a.name)}</code> to confirm</label>
            <input type="text" id="agent-del-input" class="mono" autocomplete="off" placeholder="${esc(a.name)}">
          </div>
          <div class="item-form-actions">
            <button type="button" class="btn btn-sm" id="agent-del-cancel">Cancel</button>
            <button type="button" class="btn btn-danger btn-sm" id="agent-del-go" disabled>Delete permanently</button>
          </div>
        </div>
      </div>`;
  }

  function openAgent(a) {
    openAgentId = String(a.id);
    $("agent-panel").innerHTML = `
      <div class="page-head">
        <h2 class="col-title" style="margin:0;">${esc(a.name)}</h2>
        <button type="button" class="btn btn-sm" id="agent-close">Close</button>
      </div>
      <div class="dgrid">
        <div class="dfield"><div class="dk">Agent ID</div><div class="dv">${esc(a.id)}</div></div>
        <div class="dfield"><div class="dk">Status</div><div class="dv">${statusMark(a.status)}</div></div>
        <div class="dfield"><div class="dk">IP</div><div class="dv">${esc(a.ip)}</div></div>
        <div class="dfield"><div class="dk">Operating system</div><div class="dv" id="agent-d-os">loading…</div></div>
        <div class="dfield"><div class="dk">Version</div><div class="dv" id="agent-d-version">loading…</div></div>
        <div class="dfield"><div class="dk">Last keep-alive</div><div class="dv" id="agent-d-keepalive">loading…</div></div>
      </div>
      ${isManagerEntry(a) ? "" : `
      <div class="dsec">
        <h2>Groups</h2>
        <p class="hint">
          Which shared configurations this agent receives. Changes reach the machine on
          its next sync, not immediately.
        </p>
        <div id="agent-d-groups">loading…</div>
      </div>`}
      ${isManagerEntry(a) ? managerNoteSection() : keyAndDangerSections(a)}`;

    if (!isManagerEntry(a)) {
      wireKeyReveal(a);
      wireDelete(a);
    }

    $("agent-close").addEventListener("click", closeAgent);
    $("agents-side").hidden = true;
    $("agent-panel").hidden = false;
    markOpenRow();
    $("agent-panel").focus({ preventScroll: true });
    // Beside the list on a wide window, below it on a narrow one.
    if (matchMedia("(max-width: 1100px)").matches) {
      $("agent-panel").scrollIntoView({ block: "start" });
    }

    // Detail is fetched here — on open — and nowhere else.
    loadAgentDetail(a.id);
  }

  // A detail response that arrives after the operator moved on is
  // discarded, not painted into another agent's panel.
  function detailStillShown(agentId) {
    return openAgentId === String(agentId);
  }

  // This manager answers most calls in well under a second but some in
  // tens of seconds, with nothing in between (see docs). An unqualified
  // "loading…" through a 40-second wait is indistinguishable from a hung
  // panel, so after a few seconds it says so instead of pretending the
  // delay is normal.
  const SLOW_CALL_MS = 4000;

  function markSlowAfterDelay(agentId) {
    return setTimeout(() => {
      if (!detailStillShown(agentId)) return;
      ["agent-d-os", "agent-d-version", "agent-d-keepalive"].forEach((id) => {
        if ($(id) && $(id).textContent === "loading…") {
          $(id).textContent = "still waiting for the manager…";
        }
      });
      const groups = $("agent-d-groups");
      if (groups && groups.textContent.trim() === "loading…") {
        groups.innerHTML =
          '<span class="soft">Still waiting for the manager — this call is ' +
          "occasionally slow on this deployment.</span>";
      }
    }, SLOW_CALL_MS);
  }

  async function loadAgentDetail(agentId) {
    const slowTimer = markSlowAfterDelay(agentId);
    try {
      const data = await agentApi("/api/agents/" + encodeURIComponent(agentId));
      const d = data.agent || {};
      if (!detailStillShown(agentId)) return;
      $("agent-d-os").textContent = osText(d.os);
      $("agent-d-version").textContent = d.version || "—";
      $("agent-d-keepalive").textContent = fmtKeepAlive(d.lastKeepAlive);
      // Membership comes from this same response - the detail call already
      // carries `group` and `group_config_status`, so showing it costs no
      // extra request.
      renderMembership(agentId, d.group, d.group_config_status);
    } catch (e) {
      if (!detailStillShown(agentId)) return;
      ["agent-d-version", "agent-d-keepalive"].forEach((id) => {
        $(id).textContent = "—";
      });
      $("agent-d-os").textContent = "Detail unavailable: " + e.message;
      if ($("agent-d-groups")) $("agent-d-groups").textContent = "—";
    } finally {
      clearTimeout(slowTimer);
    }
  }

  function wireKeyReveal(a) {
    const btn = $("agent-key-btn");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "fetching…";
      try {
        const data = await agentApi("/api/agents/" + encodeURIComponent(a.id) + "/key", {});
        const key = data.key || "";
        $("agent-key-out").innerHTML = `
          <div class="dsec-head">
            <b>Key for ${esc(a.name)}</b>
            <button type="button" class="copy-btn" id="agent-key-copy">Copy</button>
          </div>
          <pre class="codeblock">${esc(key)}</pre>`;
        wireCopy($("agent-key-copy"), () => key);
        btn.remove();
      } catch (e) {
        btn.disabled = false;
        btn.textContent = "Show key";
        $("agent-key-out").innerHTML =
          '<div class="msg msg-err">' + esc(e.message) + "</div>";
      }
    });
  }

  function wireDelete(a) {
    // Two-step by design: the Wazuh API's agent delete asks for no
    // confirmation of its own, so the "are you sure" has to live here.
    const openBtn = $("agent-del-btn");
    const box = $("agent-del-confirm");
    const input = $("agent-del-input");
    const go = $("agent-del-go");

    openBtn.addEventListener("click", () => {
      box.hidden = false;
      openBtn.hidden = true;
      input.focus();
    });
    $("agent-del-cancel").addEventListener("click", () => {
      box.hidden = true;
      openBtn.hidden = false;
      input.value = "";
      go.disabled = true;
    });
    input.addEventListener("input", () => {
      go.disabled = input.value.trim() !== a.name;
    });

    go.addEventListener("click", async () => {
      go.disabled = true;
      go.textContent = "deleting…";
      try {
        // confirm_name is re-checked against the manager's current record —
        // a stale id from an older list is rejected there, not here.
        const data = await agentApi("/api/agents/" + encodeURIComponent(a.id) + "/delete", {
          confirm_name: input.value.trim(),
        });
        closeAgent();
        pageMsg(data.message || "Agent removed.", "ok");
        fetchAgents();
      } catch (e) {
        go.disabled = false;
        go.textContent = "Delete permanently";
        box.insertAdjacentHTML(
          "beforeend",
          '<div class="msg msg-err">' + esc(e.message) + "</div>"
        );
      }
    });
  }

  /* ---------- add agent ---------- */
  $("agent-add-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const ip = $("agent-add-ip").value.trim();
    const name = $("agent-add-name").value.trim();
    pageMsg("");

    try {
      const data = await agentApi("/api/agents", { ip: ip, name: name });
      const agent = data.agent || {};
      const key = agent.key || "";
      const box = $("agent-add-result");
      box.hidden = false;
      box.innerHTML = `
        <div class="msg msg-ok">
          Agent <strong>${esc(agent.name)}</strong> registered with ID
          <strong>${esc(agent.id)}</strong>.
        </div>
        <div class="key-warn">
          <span>Copy this key now — it is shown here only once. Carry it to
          ${esc(agent.ip)} and import it there with
          <code>manage_agents -i &lt;key&gt;</code>. You can re-issue it later from
          the agent's detail panel if it is lost.</span>
        </div>
        <div class="dsec-head">
          <b>Agent key</b>
          <button type="button" class="copy-btn" id="agent-add-copy">Copy</button>
        </div>
        <pre class="codeblock">${esc(key)}</pre>`;
      wireCopy($("agent-add-copy"), () => key);

      $("agent-add-ip").value = "";
      $("agent-add-name").value = "";
      fetchAgents();
    } catch (e) {
      pageMsg(e.message, "err");
    }
  });

  /* ================================================================
     GROUPS
     Backend contract: GET /api/groups · POST /api/groups ·
     POST /api/groups/<name>/delete · POST /api/agents/<id>/group

     Membership lives in the agent panel rather than here, because it is a
     property of one agent; this section owns only which groups exist.
     The group list is also what that panel offers to join, so it is
     kept in `groupList` and refreshed whenever it changes.
     ================================================================ */
  let groupList = [];

  function renderGroups() {
    const body = $("groups-body");
    if (!body) return;

    if (!groupList.length) {
      body.innerHTML =
        '<div class="glist-empty empty-mini">No groups yet.</div>';
      return;
    }

    body.innerHTML = "";
    groupList.forEach((g) => {
      const isDefault = g.name === "default";
      const row = document.createElement("div");
      row.className = "glist-row";
      row.dataset.itemCard = "";
      row.innerHTML = `
        <div class="item-view">
          <div class="item-summary">
            <h3 class="scard-title">${esc(g.name)}</h3>
            <p class="scard-desc">${g.count} agent${g.count === 1 ? "" : "s"}</p>
          </div>
          <div class="item-actions">
            ${
              isDefault
                ? `<span class="soft" title="Every agent belongs to default; the manager recreates it.">built-in</span>`
                : `<button type="button" class="btn btn-danger btn-sm" data-group-del="${esc(g.name)}">Delete</button>`
            }
          </div>
        </div>
        <div class="scard-body item-edit" hidden data-group-confirm="${esc(g.name)}">
          <div class="notice">
            <span>Deleting <strong>${esc(g.name)}</strong> removes its shared
            configuration from the ${g.count} agent${g.count === 1 ? "" : "s"} in it.
            They keep running — they simply stop receiving what this group was
            distributing.</span>
          </div>
          <div class="f">
            <label for="group-confirm-${esc(g.name)}">Type <code>${esc(g.name)}</code> to confirm</label>
            <input type="text" id="group-confirm-${esc(g.name)}" class="mono" autocomplete="off"
                   data-group-confirm-input placeholder="${esc(g.name)}">
          </div>
          <div class="item-form-actions">
            <button type="button" class="btn btn-sm" data-group-del-cancel>Cancel</button>
            <button type="button" class="btn btn-danger btn-sm" data-group-del-go disabled>
              Delete group
            </button>
          </div>
        </div>`;
      body.appendChild(row);
      wireGroupDelete(row, g);
    });
  }

  function wireGroupDelete(row, group) {
    const openBtn = row.querySelector("[data-group-del]");
    if (!openBtn) return; // the built-in group has no delete control

    const panel = row.querySelector("[data-group-confirm]");
    const input = row.querySelector("[data-group-confirm-input]");
    const go = row.querySelector("[data-group-del-go]");
    const cancel = row.querySelector("[data-group-del-cancel]");

    openBtn.addEventListener("click", () => {
      panel.hidden = !panel.hidden;
      if (!panel.hidden) input.focus();
    });
    cancel.addEventListener("click", () => {
      panel.hidden = true;
      input.value = "";
      go.disabled = true;
    });
    // The typed name must match before the button becomes usable - the
    // server checks this too, but making it unclickable is what stops the
    // accident rather than reporting it afterwards.
    input.addEventListener("input", () => {
      go.disabled = input.value.trim() !== group.name;
    });
    go.addEventListener("click", async () => {
      go.disabled = true;
      pageMsg("");
      try {
        const data = await agentApi(
          "/api/groups/" + encodeURIComponent(group.name) + "/delete",
          { confirm_name: input.value.trim() }
        );
        pageMsg(data.message || "Group deleted.", "ok");
        await fetchGroups();
      } catch (e) {
        pageMsg(e.message, "err");
        go.disabled = false;
      }
    });
  }

  async function fetchGroups() {
    if (!$("groups-body")) return;
    try {
      const data = await agentApi("/api/groups");
      groupList = data.groups || [];
      renderGroups();
    } catch (e) {
      $("groups-body").innerHTML =
        '<div class="glist-empty"><div class="empty-mini">' +
        esc("Could not read the groups: " + e.message) +
        "</div></div>";
    }
  }

  /* ---------- create group ---------- */
  if ($("group-add-toggle")) {
    const panel = $("group-add-panel");
    $("group-add-toggle").addEventListener("click", () => {
      panel.hidden = !panel.hidden;
      if (!panel.hidden) $("group-add-name").focus();
    });
    $("group-add-cancel").addEventListener("click", () => {
      panel.hidden = true;
      $("group-add-name").value = "";
    });
    $("group-add-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const name = $("group-add-name").value.trim();
      pageMsg("");
      try {
        const data = await agentApi("/api/groups", { name: name });
        pageMsg(data.message || "Group created.", "ok");
        $("group-add-name").value = "";
        panel.hidden = true;
        await fetchGroups();
      } catch (e) {
        pageMsg(e.message, "err");
      }
    });
  }

  /* ---------- membership, inside the agent panel ---------- */
  function renderMembership(agentId, current, configStatus) {
    const box = $("agent-d-groups");
    if (!box) return;

    const joined = Array.isArray(current) ? current : [];
    const available = groupList
      .map((g) => g.name)
      .filter((name) => joined.indexOf(name) === -1);

    // "synced" means the agent has actually picked up what its groups
    // distribute. Without it, an operator who just assigned a group has
    // no way to tell whether anything reached the machine yet.
    const syncMark =
      `<span class="st ${configStatus === "synced" ? "on" : "pending"}">` +
      `${esc(configStatus || "not synced")}</span>`;

    box.innerHTML = `
      <div class="chips" style="margin-bottom: var(--s3);">
        ${
          joined.length
            ? joined
                .map(
                  (name) => `
                  <span class="chip">${esc(name)}${
                    name === "default"
                      ? ""
                      : ` <button type="button" class="copy-btn" data-leave="${esc(
                          name
                        )}" aria-label="Remove from ${esc(name)}">Remove</button>`
                  }</span>`
                )
                .join("")
            : '<span class="soft">No groups.</span>'
        }
      </div>
      <div class="dfield" style="margin-bottom: var(--s3);">
        <div class="dk">Configuration</div><div class="dv">${syncMark}</div>
      </div>
      ${
        available.length
          ? `<div class="f2" style="align-items:end;">
               <div class="f">
                 <label for="agent-group-pick">Add to a group</label>
                 <select id="agent-group-pick" class="mono">
                   ${available.map((n) => `<option value="${esc(n)}">${esc(n)}</option>`).join("")}
                 </select>
               </div>
               <div class="item-form-actions" style="margin:0;">
                 <button type="button" class="btn btn-sm" id="agent-group-join">
                   Add
                 </button>
               </div>
             </div>`
          : '<p class="hint">This agent is already in every group.</p>'
      }`;

    box.querySelectorAll("[data-leave]").forEach((btn) => {
      btn.addEventListener("click", () =>
        changeMembership(agentId, btn.dataset.leave, "unassign")
      );
    });
    const join = $("agent-group-join");
    if (join) {
      join.addEventListener("click", () =>
        changeMembership(agentId, $("agent-group-pick").value, "assign")
      );
    }
  }

  async function changeMembership(agentId, group, action) {
    pageMsg("");
    try {
      await agentApi("/api/agents/" + encodeURIComponent(agentId) + "/group", {
        group: group,
        action: action,
      });
      // Re-read rather than patching the local copy: the manager decides
      // the resulting membership (removing an agent's last group puts it
      // back in default), so guessing here would drift from the truth.
      await Promise.all([fetchGroups(), loadAgentDetail(agentId)]);
      pageMsg(
        action === "assign"
          ? `Added to ${group}. The agent applies it on its next sync.`
          : `Removed from ${group}.`,
        "ok"
      );
    } catch (e) {
      pageMsg(e.message, "err");
    }
  }

  /* ---------- wiring ---------- */
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeAgent();
  });
  $("agents-refresh").addEventListener("click", () => {
    pageMsg("");
    fetchAgents();
    fetchGroups();
  });

  fetchAgents();
  fetchGroups();
}
