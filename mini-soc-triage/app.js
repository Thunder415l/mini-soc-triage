/* Mini SOC Triage Dashboard - detection rules + UI. Runs fully in the browser. */
(function () {
  "use strict";

  const SEV = { low: 0, medium: 1, high: 2, critical: 3 };
  const SEV_LABEL = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };

  // ---------- Helpers ----------
  const byTime = (a, b) => Date.parse(a.ts) - Date.parse(b.ts);
  const timeOf = (ts) => ts.slice(11, 19) + "Z";

  function groupBy(list, keyFn) {
    const map = {};
    for (const item of list) {
      const key = keyFn(item);
      (map[key] = map[key] || []).push(item);
    }
    return map;
  }

  function unique(list) {
    return Array.from(new Set(list));
  }

  // Decode a PowerShell -EncodedCommand argument (base64 of UTF-16LE text).
  function decodePowershell(cmd) {
    if (!cmd) return null;
    const m = cmd.match(/-(?:e|en|enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})/i);
    if (!m) return null;
    try {
      const bin = atob(m[1]);
      let text = "";
      for (let i = 0; i + 1 < bin.length; i += 2) {
        const code = bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8);
        if (code >= 32 && code < 127) text += String.fromCharCode(code);
        else if (code === 9 || code === 10 || code === 13) text += " ";
        else return null;
      }
      text = text.trim();
      return text.length >= 4 ? text : null;
    } catch (e) {
      return null;
    }
  }

  // ---------- Detection rules ----------
  // Each rule returns zero or more alert objects.

  function ruleSshBruteForce(events) {
    const WINDOW = 10 * 60 * 1000;
    const THRESHOLD = 5;
    const LATER = 30 * 60 * 1000;
    const fails = events.filter((e) => e.action === "login_failed" && e.source === "ssh").sort(byTime);
    const out = [];

    for (const ip of Object.keys(groupBy(fails, (e) => e.src_ip))) {
      const list = fails.filter((e) => e.src_ip === ip);
      let start = 0;
      let best = { count: 0, from: 0, to: 0 };
      for (let i = 0; i < list.length; i++) {
        while (Date.parse(list[i].ts) - Date.parse(list[start].ts) > WINDOW) start++;
        const count = i - start + 1;
        if (count > best.count) best = { count, from: start, to: i };
      }
      if (best.count < THRESHOLD) continue;

      const cluster = list.slice(best.from, best.to + 1);
      const clusterStart = Date.parse(cluster[0].ts);
      const clusterEnd = Date.parse(cluster[cluster.length - 1].ts);
      const minutes = Math.max(1, Math.round((clusterEnd - clusterStart) / 60000));
      const triedUsers = unique(cluster.map((e) => e.user));
      const triedHosts = unique(cluster.map((e) => e.host));

      const successes = events
        .filter((e) => e.action === "login_success" && e.src_ip === ip && Date.parse(e.ts) >= clusterStart && Date.parse(e.ts) <= clusterEnd + LATER)
        .sort(byTime);

      const evidence = cluster.concat(successes);
      const base = {
        id: "ssh-bruteforce:" + ip,
        rule: "SSH brute force",
        mitre: { id: "T1110.001", name: "Brute Force: Password Guessing" },
        srcIp: ip,
        evidence: evidence,
      };

      if (successes.length > 0) {
        const okUsers = unique(successes.map((e) => e.user));
        const okHosts = unique(successes.map((e) => e.host));
        out.push(Object.assign({}, base, {
          severity: "critical",
          title: "SSH brute force, then successful login from " + ip,
          summary: best.count + " failed SSH logins from " + ip + " in about " + minutes + " minutes, then " + successes.length + " successful login" + (successes.length === 1 ? "" : "s") + " (" + okUsers.join(", ") + ") on " + okHosts.join(", ") + ".",
          why: "Someone guessed passwords on the SSH service, and one guess worked. This looks like a break-in, not just noise. That is why the rule raises the severity from High to Critical.",
          response: [
            "Treat " + okHosts.join(", ") + " as compromised. Isolate it from the network first.",
            "Reset the password and SSH keys of " + okUsers.join(", ") + ".",
            "Check what the account did after the login. Look for new users, changed files, and new outbound connections.",
            "Block " + ip + " at the firewall.",
          ],
          escalation: "Severity raised from High to Critical: a login succeeded after the failed attempts.",
        }));
      } else {
        out.push(Object.assign({}, base, {
          severity: "high",
          title: "SSH brute force from " + ip,
          summary: best.count + " failed SSH logins from " + ip + " in about " + minutes + " minutes against " + triedHosts.join(", ") + ". Tried users: " + triedUsers.join(", ") + ".",
          why: "An SSH login is a remote command-line login. Many failed logins from one address in a short time usually mean someone is guessing passwords.",
          response: [
            "Block " + ip + " at the firewall, at least for now.",
            "Check the tried accounts. Make sure they use strong passwords or keys.",
            "Turn on key-only SSH login and a login rate limit.",
            "Watch " + ip + " for more attempts.",
          ],
        }));
      }
    }
    return out;
  }

  function ruleWebSqli(events) {
    const SQLI = /union(\s+all)?\s+select|'\s*or\s+'?\w*'?\s*=\s*'?\w*|sleep\s*\(|benchmark\s*\(|information_schema|;\s*drop\s+table|xp_cmdshell/i;
    const hits = events.filter((e) => e.source === "web" && e.path && SQLI.test(e.path + "?" + (e.query || "")));
    const out = [];
    for (const ip of unique(hits.map((e) => e.src_ip))) {
      const list = hits.filter((e) => e.src_ip === ip);
      const pages = unique(list.map((e) => e.path));
      out.push({
        id: "web-sqli:" + ip,
        rule: "SQL injection",
        severity: "high",
        mitre: { id: "T1190", name: "Exploit Public-Facing Application" },
        srcIp: ip,
        title: "SQL injection attempts from " + ip,
        summary: list.length + " web request" + (list.length === 1 ? "" : "s") + " from " + ip + " contain SQL injection patterns on " + pages.join(", ") + ".",
        why: "SQL is the language a website uses to talk to its database. An attacker puts SQL code in a request to try to read or change data they should not see. The patterns here (OR 1=1, UNION SELECT, SLEEP) are common tests for a weak page.",
        response: [
          "Check if the requests got a 200 response. A 200 on an injection attempt may mean it worked.",
          "Ask the web team to use parameterized queries (prepared statements) on " + pages.join(", ") + ".",
          "Block " + ip + " at the web firewall (WAF).",
          "Look for other requests from " + ip + " and review the database logs.",
        ],
        evidence: list,
      });
    }
    return out;
  }

  function ruleWebTraversal(events) {
    const TRAVERSAL = /\.\.[\/\\]|%2e%2e|\/etc\/passwd|wp-config\.php|\/proc\/self|\.\.%2f/i;
    const hits = events.filter((e) => e.source === "web" && e.path && TRAVERSAL.test(decodeSafe(e.path) + "?" + decodeSafe(e.query || "")));
    const out = [];
    for (const ip of unique(hits.map((e) => e.src_ip))) {
      const list = hits.filter((e) => e.src_ip === ip);
      out.push({
        id: "web-traversal:" + ip,
        rule: "Path traversal",
        severity: "medium",
        mitre: { id: "T1190", name: "Exploit Public-Facing Application" },
        srcIp: ip,
        title: "Path traversal attempts from " + ip,
        summary: list.length + " request" + (list.length === 1 ? "" : "s") + " from " + ip + " try to read files outside the web folder, such as /etc/passwd and wp-config.php.",
        why: "The .. part of a path means \"go up one folder\". An attacker sends it to try to read files the website should not share, like password files or server config files.",
        response: [
          "Check the response codes. If any request returned 200, a file may have leaked.",
          "Ask the web team to validate file names against a fixed list, or block .. in paths.",
          "Block " + ip + " at the web firewall.",
        ],
        evidence: list,
      });
    }
    return out;
  }

  function decodeSafe(s) {
    try { return decodeURIComponent(s); } catch (e) { return s; }
  }

  function ruleWebScan(events) {
    const WINDOW = 5 * 60 * 1000;
    const THRESHOLD = 10;
    const notFound = events.filter((e) => e.source === "web" && e.status === 404).sort(byTime);
    const out = [];
    for (const ip of unique(notFound.map((e) => e.src_ip))) {
      const list = notFound.filter((e) => e.src_ip === ip);
      let start = 0;
      let best = { count: 0, from: 0, to: 0 };
      for (let i = 0; i < list.length; i++) {
        while (Date.parse(list[i].ts) - Date.parse(list[start].ts) > WINDOW) start++;
        const count = i - start + 1;
        if (count > best.count) best = { count, from: start, to: i };
      }
      if (best.count < THRESHOLD) continue;
      const cluster = list.slice(best.from, best.to + 1);
      const minutes = Math.max(1, Math.round((Date.parse(cluster[cluster.length - 1].ts) - Date.parse(cluster[0].ts)) / 60000));
      const paths = unique(cluster.map((e) => e.path));
      out.push({
        id: "web-scan:" + ip,
        rule: "Directory scanning",
        severity: "medium",
        mitre: { id: "T1595.002", name: "Active Scanning: Vulnerability Scanning" },
        srcIp: ip,
        title: "Directory scanning from " + ip,
        summary: best.count + " requests that returned 404 from " + ip + " in about " + minutes + " minute" + (minutes === 1 ? "" : "s") + ". Paths tried: " + paths.slice(0, 6).join(", ") + (paths.length > 6 ? ", and others" : "") + ".",
        why: "A 404 means the page does not exist. Many 404s from one address in a short time usually mean a bot is guessing file and folder names to find something to attack. It shows the target was picked and probed.",
        response: [
          "Check if " + ip + " also sent requests that returned 200, or attack patterns like SQL injection.",
          "Block " + ip + " at the web firewall, or rate-limit the address.",
          "Add alerts for high 404 rates and keep the web server software patched.",
        ],
        evidence: cluster,
      });
    }
    return out;
  }

  function rulePortScan(events) {
    const WINDOW = 5 * 60 * 1000;
    const THRESHOLD = 8;
    const conns = events.filter((e) => e.source === "firewall" && e.action === "connection").sort(byTime);
    const out = [];
    for (const ip of unique(conns.map((e) => e.src_ip))) {
      const list = conns.filter((e) => e.src_ip === ip);
      let start = 0;
      let best = { ports: 0, from: 0, to: 0 };
      for (let i = 0; i < list.length; i++) {
        while (Date.parse(list[i].ts) - Date.parse(list[start].ts) > WINDOW) start++;
        const ports = unique(list.slice(start, i + 1).map((e) => e.dst_port)).length;
        if (ports > best.ports) best = { ports, from: start, to: i };
      }
      if (best.ports < THRESHOLD) continue;
      const cluster = list.slice(best.from, best.to + 1);
      const ports = unique(cluster.map((e) => e.dst_port)).sort((a, b) => a - b);
      const targets = unique(cluster.map((e) => e.dst_ip));
      out.push({
        id: "port-scan:" + ip,
        rule: "Port scan",
        severity: "medium",
        mitre: { id: "T1046", name: "Network Service Discovery" },
        srcIp: ip,
        title: "Port scan from " + ip,
        summary: best.ports + " different ports contacted from " + ip + " within 5 minutes, aimed at " + targets.join(", ") + ". Ports: " + ports.join(", ") + ".",
        why: "A port is a door into a server, and each service (web, database, remote login) has its own door. One address that knocks on many doors in a short time is looking for an open way in.",
        response: [
          "Check if the same address also attacked any service, such as SSH or the website.",
          "Block " + ip + " at the firewall if the address is not approved for scanning.",
          "Make sure only needed ports are open to the internet.",
        ],
        evidence: cluster,
      });
    }
    return out;
  }

  function rulePowershell(events) {
    const SUSPICIOUS = /-(?:e|en|enc|encodedcommand)\b|downloadstring|invoke-expression|\biex\b|frombase64string|-w(?:indowstyle)?\s+hidden|\s-w\s+hidden|bypass/i;
    const hits = events.filter((e) => e.action === "process_start" && /powershell(\.exe)?$/i.test(e.process || "") && SUSPICIOUS.test(e.command_line || ""));
    const out = [];
    for (const host of unique(hits.map((e) => e.host))) {
      const list = hits.filter((e) => e.host === host);
      const decoded = list.map((e) => decodePowershell(e.command_line)).filter(Boolean);
      out.push({
        id: "ps-encoded:" + host,
        rule: "Suspicious PowerShell",
        severity: "high",
        mitre: { id: "T1059.001", name: "Command and Scripting Interpreter: PowerShell" },
        srcIp: list[0].src_ip || null,
        title: "Suspicious PowerShell on " + host,
        summary: list.length + " PowerShell command" + (list.length === 1 ? "" : "s") + " on " + host + " use" + (list.length === 1 ? "s" : "") + " hidden windows, encoded commands, or download-and-run code. User: " + unique(list.map((e) => e.user || "unknown")).join(", ") + ".",
        why: "PowerShell is a normal admin tool on Windows, but attackers use it too. An encoded command hides the real script with base64, a text encoding. A hidden window plus a download-and-run command is a common way to start malware without the user seeing it. The decoded text below shows what the command really does.",
        response: [
          "Do not reboot before you collect evidence. Memory holds the malware.",
          "Isolate " + host + " from the network, then run a full antivirus scan.",
          "Check the decoded command's URL or IP in a threat tool. Block it at the firewall and proxy.",
          "Ask user " + unique(list.map((e) => e.user || "unknown")).join(", ") + " how the file or link arrived. Check email and browser history.",
        ],
        evidence: list,
        decoded: decoded,
      });
    }
    return out;
  }

  function rulePrivAccount(events) {
    const PRIV = /^(sudo|administrators|admin|wheel|root|docker)$/i;
    const hits = events.filter((e) => e.action === "user_added" && e.new_user && PRIV.test(e.group || ""));
    const out = [];
    for (const key of unique(hits.map((e) => e.host + "|" + e.new_user))) {
      const list = hits.filter((e) => e.host + "|" + e.new_user === key);
      const e = list[0];
      out.push({
        id: "priv-account:" + key,
        rule: "New privileged account",
        severity: "medium",
        mitre: { id: "T1136.001", name: "Create Account: Local Account" },
        srcIp: e.src_ip || null,
        title: "New privileged account \"" + e.new_user + "\" on " + e.host,
        summary: "Account \"" + e.new_user + "\" was added to the " + e.group + " group on " + e.host + " by user " + (e.user || "unknown") + ".",
        why: "Attackers often add their own account with admin rights so they can come back later. A new admin account is not always bad, but it must match a change ticket or a known admin task.",
        response: [
          "Confirm with the system owner that this account was planned.",
          "If it was not planned, disable the account and reset the password of " + (e.user || "the user who made it") + ".",
          "Check what the new account did since it was created.",
        ],
        evidence: list,
      });
    }
    return out;
  }

  function ruleLogCleared(events) {
    const hits = events.filter((e) => e.action === "log_cleared");
    return hits.map((e) => ({
      id: "log-cleared:" + e.host + ":" + e.ts,
      rule: "Log cleared",
      severity: "high",
      mitre: { id: "T1070.001", name: "Indicator Removal: Clear Windows Event Logs" },
      srcIp: e.src_ip || null,
      title: "Log cleared on " + e.host,
      summary: "The security log on " + e.host + " was cleared by user " + (e.user || "unknown") + (e.src_ip ? " from " + e.src_ip : "") + ".",
      why: "Logs record who did what. An attacker who clears logs wants to hide their steps. Normal admins do this only during planned maintenance, so check if a ticket exists first.",
      response: [
        "Save a copy of any remaining logs and check the server's backup log collector.",
        "Confirm if the user " + (e.user || "unknown") + " had a planned maintenance task.",
        "If not, treat the host as compromised and start incident response.",
      ],
      evidence: [e],
    }));
  }

  // ---------- Engine ----------
  const RULES = [
    ruleSshBruteForce,
    ruleWebSqli,
    ruleWebTraversal,
    ruleWebScan,
    rulePortScan,
    rulePowershell,
    rulePrivAccount,
    ruleLogCleared,
  ];

  function analyze(events) {
    const list = [];
    for (const rule of RULES) {
      for (const alert of rule(events)) list.push(alert);
    }
    list.sort((a, b) => SEV[b.severity] - SEV[a.severity] || byTime(a.evidence[0], b.evidence[0]));
    return list;
  }

  // ---------- UI ----------
  const STORE_KEY = "mini-soc-triage-statuses";
  const FILTER_LABELS = { all: "All", "new": "Not reviewed", confirmed: "Confirmed", benign: "Benign" };

  function loadSavedStatuses() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      const data = raw ? JSON.parse(raw) : {};
      return data && typeof data === "object" ? data : {};
    } catch (e) {
      return {};
    }
  }

  function saveStatuses() {
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify(state.statuses));
    } catch (e) {
      // Private mode or file access may block storage. The app still works, but marks are not kept.
    }
  }

  const state = {
    key: "ssh",
    alerts: [],
    selectedId: null,
    filter: "all",
    statuses: loadSavedStatuses(), // scenario key -> { alertId: "confirmed" | "benign" }
  };

  const el = {
    samples: document.getElementById("samples"),
    ruleCount: document.getElementById("rule-count"),
    stats: document.getElementById("stats"),
    alerts: document.getElementById("alerts"),
    alertCount: document.getElementById("alert-count"),
    filters: document.getElementById("filters"),
    detailEmpty: document.getElementById("detail-empty"),
    detailBody: document.getElementById("detail-body"),
    exportBtn: document.getElementById("export-btn"),
    resetBtn: document.getElementById("reset-btn"),
    customToggle: document.getElementById("custom-toggle"),
    customPanel: document.getElementById("custom-panel"),
    customInput: document.getElementById("custom-input"),
    customRun: document.getElementById("custom-run"),
    customFile: document.getElementById("custom-file"),
    customError: document.getElementById("custom-error"),
  };

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function describeEvent(e) {
    const bits = [];
    if (e.user) bits.push("user=" + e.user);
    if (e.src_ip) bits.push("src=" + e.src_ip);
    if (e.method) bits.push(e.method);
    if (e.path) bits.push("path=" + e.path + (e.query ? "?" + e.query : ""));
    if (e.status) bits.push("status=" + e.status);
    if (e.process) bits.push("process=" + e.process);
    if (e.command_line) bits.push("cmd=" + e.command_line);
    if (e.new_user) bits.push("new_user=" + e.new_user + " group=" + e.group);
    if (e.dst_ip) bits.push("dst=" + e.dst_ip + ":" + e.dst_port);
    if (e.message) bits.push("note=" + e.message);
    return bits.join(" ");
  }

  function mitreUrl(id) {
    return "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/";
  }

  function renderSamples() {
    el.samples.innerHTML = "";
    for (const key of Object.keys(window.SOC_SAMPLES)) {
      const s = window.SOC_SAMPLES[key];
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "sample-btn" + (key === state.key ? " active" : "");
      btn.setAttribute("data-key", key);
      btn.setAttribute("aria-pressed", key === state.key ? "true" : "false");
      btn.innerHTML = "<span class=\"sample-name\">" + esc(s.label) + "</span><span class=\"sample-tag\">" + esc(s.tag) + "</span>";
      btn.addEventListener("click", () => loadScenario(key));
      el.samples.appendChild(btn);
    }
  }

  function statsFor(events, alerts, statuses) {
    const confirmed = alerts.filter((a) => statuses[a.id] === "confirmed").length;
    const critical = alerts.filter((a) => a.severity === "critical").length;
    const high = alerts.filter((a) => a.severity === "high").length;
    return [
      { label: "Events scanned", value: events.length, cls: "" },
      { label: "Alerts raised", value: alerts.length, cls: "" },
      { label: "Critical / High", value: critical + " / " + high, cls: alerts.length ? "accent-bad" : "" },
      { label: "Marked confirmed", value: confirmed, cls: confirmed ? "accent-ok" : "" },
    ];
  }

  function renderStats(events) {
    const statuses = state.statuses[state.key] || {};
    el.stats.innerHTML = "";
    for (const s of statsFor(events, state.alerts, statuses)) {
      const div = document.createElement("div");
      div.className = "stat " + s.cls;
      div.innerHTML = "<span class=\"stat-value\">" + esc(s.value) + "</span><span class=\"stat-label\">" + esc(s.label) + "</span>";
      el.stats.appendChild(div);
    }
  }

  function renderAlerts(events) {
    const statuses = state.statuses[state.key] || {};
    renderFilters();
    el.resetBtn.disabled = !Object.keys(statuses).length;
    const visible = state.alerts.filter(matchesFilter);
    const filtered = state.filter !== "all";
    el.alertCount.textContent = state.alerts.length + (state.alerts.length === 1 ? " alert" : " alerts") + (filtered ? " · showing " + visible.length : "");
    el.alerts.innerHTML = "";

    if (state.alerts.length === 0) {
      const li = document.createElement("li");
      li.className = "empty-state";
      li.innerHTML = "<strong>No alerts.</strong><span>All " + events.length + " events passed the detection rules. Quiet days happen. The thresholds stop small counts, like 3 failed logins, from raising noise.</span>";
      el.alerts.appendChild(li);
      return;
    }

    if (visible.length === 0) {
      const li = document.createElement("li");
      li.className = "empty-state";
      li.innerHTML = "<strong>No alerts in this view.</strong><span>No alert matches the \"" + esc(FILTER_LABELS[state.filter]) + "\" filter. Pick another filter to see the rest.</span>";
      el.alerts.appendChild(li);
      return;
    }

    for (const a of visible) {
      const li = document.createElement("li");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "alert-item sev-" + a.severity + (a.id === state.selectedId ? " selected" : "") + (statuses[a.id] === "benign" ? " is-benign" : "");
      btn.setAttribute("aria-pressed", a.id === state.selectedId ? "true" : "false");
      const first = a.evidence[0];
      const last = a.evidence[a.evidence.length - 1];
      const timeText = timeOf(first.ts) + (first.ts !== last.ts ? " to " + timeOf(last.ts) : "");
      const statusBadge = statuses[a.id] === "confirmed" ? "<span class=\"triage confirmed\">Confirmed</span>"
        : statuses[a.id] === "benign" ? "<span class=\"triage benign\">Benign</span>" : "";
      btn.innerHTML =
        "<span class=\"alert-top\"><span class=\"sev-badge sev-" + a.severity + "\">" + SEV_LABEL[a.severity] + "</span>" +
        "<span class=\"alert-rule\">" + esc(a.rule) + "</span>" + statusBadge + "</span>" +
        "<span class=\"alert-title\">" + esc(a.title) + "</span>" +
        "<span class=\"alert-meta\">" + esc(timeText) + " &middot; " + a.evidence.length + " event" + (a.evidence.length === 1 ? "" : "s") + " &middot; " + esc(a.mitre.id) + "</span>";
      btn.addEventListener("click", () => selectAlert(a.id));
      li.appendChild(btn);
      el.alerts.appendChild(li);
    }
  }

  function statusOf(id) {
    const statuses = state.statuses[state.key] || {};
    return statuses[id] || "new";
  }

  function matchesFilter(a) {
    return state.filter === "all" || statusOf(a.id) === state.filter;
  }

  function renderFilters() {
    const statuses = state.statuses[state.key] || {};
    const counts = { all: state.alerts.length, "new": 0, confirmed: 0, benign: 0 };
    for (const a of state.alerts) {
      const s = statuses[a.id] || "new";
      counts[s] = (counts[s] || 0) + 1;
    }
    el.filters.innerHTML = "";
    for (const f of Object.keys(FILTER_LABELS)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "filter-btn" + (state.filter === f ? " active" : "");
      btn.setAttribute("data-filter", f);
      btn.setAttribute("aria-pressed", state.filter === f ? "true" : "false");
      btn.textContent = FILTER_LABELS[f] + " (" + (counts[f] || 0) + ")";
      btn.addEventListener("click", function () {
        state.filter = f;
        renderAlerts(window.SOC_SAMPLES[state.key].events);
      });
      el.filters.appendChild(btn);
    }
  }

  function selectAlert(id) {
    state.selectedId = id;
    renderAlerts(window.SOC_SAMPLES[state.key].events);
    renderDetail();
    if (window.innerWidth < 900) {
      document.getElementById("detail").scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function renderDetail() {
    const a = state.alerts.find((x) => x.id === state.selectedId);
    if (!a) {
      el.detailEmpty.hidden = false;
      el.detailBody.hidden = true;
      el.detailBody.innerHTML = "";
      return;
    }
    const statuses = state.statuses[state.key] || {};
    const status = statuses[a.id] || "new";
    el.detailEmpty.hidden = true;
    el.detailBody.hidden = false;

    let html = "";
    html += "<div class=\"detail-top\"><span class=\"sev-badge sev-" + a.severity + "\">" + SEV_LABEL[a.severity] + "</span>" +
      "<span class=\"alert-rule\">" + esc(a.rule) + "</span></div>";
    html += "<h3 class=\"detail-title\">" + esc(a.title) + "</h3>";
    html += "<p class=\"detail-summary\">" + esc(a.summary) + "</p>";
    if (a.escalation) {
      html += "<p class=\"escalation\">" + esc(a.escalation) + "</p>";
    }

    html += "<dl class=\"facts\">";
    html += "<div><dt>MITRE ATT&amp;CK</dt><dd><a href=\"" + mitreUrl(a.mitre.id) + "\" target=\"_blank\" rel=\"noopener noreferrer\">" + esc(a.mitre.id) + " &ndash; " + esc(a.mitre.name) + "</a></dd></div>";
    html += "<div><dt>Time (UTC)</dt><dd>" + esc(timeOf(a.evidence[0].ts)) + (a.evidence.length > 1 ? " to " + esc(timeOf(a.evidence[a.evidence.length - 1].ts)) : "") + "</dd></div>";
    if (a.srcIp) html += "<div><dt>Source IP</dt><dd>" + esc(a.srcIp) + "</dd></div>";
    html += "</dl>";

    html += "<h4>Why this matters</h4><p>" + esc(a.why) + "</p>";

    html += "<h4>Evidence (" + a.evidence.length + " event" + (a.evidence.length === 1 ? "" : "s") + ")</h4>";
    html += "<ol class=\"evidence\">";
    for (const e of a.evidence) {
      html += "<li><code class=\"ev-time\">" + esc(timeOf(e.ts)) + "</code><span class=\"ev-source\">" + esc(e.source) + "</span><span class=\"ev-text\">" + esc(e.host + " " + e.action + " " + describeEvent(e)) + "</span>";
      const decoded = e.command_line ? decodePowershell(e.command_line) : null;
      if (decoded) {
        html += "<span class=\"ev-decoded\"><strong>Decoded command:</strong> <code>" + esc(decoded) + "</code></span>";
      }
      html += "</li>";
    }
    html += "</ol>";

    html += "<h4>What to do next</h4><ol class=\"steps\">";
    for (const step of a.response) html += "<li>" + esc(step) + "</li>";
    html += "</ol>";

    html += "<div class=\"triage-box\"><p class=\"triage-status\">Triage status: <strong>" + (status === "new" ? "Not reviewed" : status === "confirmed" ? "Confirmed incident" : "Marked benign") + "</strong></p>" +
      "<div class=\"row\"><button type=\"button\" class=\"btn confirm" + (status === "confirmed" ? " active" : "") + "\" data-status=\"confirmed\">Confirm incident</button>" +
      "<button type=\"button\" class=\"btn benign" + (status === "benign" ? " active" : "") + "\" data-status=\"benign\">Mark benign</button></div></div>";

    el.detailBody.innerHTML = html;

    el.detailBody.querySelectorAll("[data-status]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const s = state.statuses[state.key] || (state.statuses[state.key] = {});
        const wanted = btn.getAttribute("data-status");
        if (s[a.id] === wanted) delete s[a.id];
        else s[a.id] = wanted;
        saveStatuses();
        renderStats(window.SOC_SAMPLES[state.key].events);
        renderAlerts(window.SOC_SAMPLES[state.key].events);
        renderDetail();
      });
    });
  }

  function loadScenario(key) {
    const sample = window.SOC_SAMPLES[key];
    state.key = key;
    state.filter = "all";
    state.alerts = analyze(sample.events);
    state.selectedId = state.alerts.length ? state.alerts[0].id : null;
    if (!state.statuses[key]) state.statuses[key] = {};
    renderSamples();
    renderStats(sample.events);
    renderAlerts(sample.events);
    renderDetail();
  }

  // ---------- Load your own logs ----------
  const NUMERIC_FIELDS = { status: 1, dst_port: 1, port: 1 };
  const FIELD_ALIASES = {
    timestamp: "ts", time: "ts", "@timestamp": "ts",
    source_ip: "src_ip", srcip: "src_ip", ip: "src_ip",
    dstip: "dst_ip", dest_ip: "dst_ip", dstport: "dst_port", dest_port: "dst_port",
    username: "user", user_name: "user", newuser: "new_user",
    command: "command_line", cmd: "command_line", process_name: "process",
  };

  function parseCsvLine(line) {
    const out = [];
    let cur = "";
    let inQuote = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inQuote) {
        if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
        else if (ch === '"') inQuote = false;
        else cur += ch;
      } else if (ch === '"') {
        inQuote = true;
      } else if (ch === ",") {
        out.push(cur);
        cur = "";
      } else {
        cur += ch;
      }
    }
    out.push(cur);
    return out.map(function (v) { return v.trim(); });
  }

  function normalizeEvent(obj, index) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      throw new Error("Event " + (index + 1) + " is not a JSON object.");
    }
    const e = {};
    for (const k of Object.keys(obj)) {
      const key = FIELD_ALIASES[k] || k;
      let v = obj[k];
      if (v === "" || v === null || v === undefined) continue;
      if (NUMERIC_FIELDS[key] && typeof v === "string" && /^\d+$/.test(v.trim())) v = Number(v.trim());
      e[key] = typeof v === "string" ? v.trim() : v;
    }
    if (!e.ts || isNaN(Date.parse(e.ts))) {
      throw new Error("Event " + (index + 1) + " needs a valid time in \"ts\", for example \"2026-12-20T02:10:00Z\".");
    }
    if (!e.source) {
      throw new Error("Event " + (index + 1) + " needs a \"source\" field, such as ssh, web, firewall, linux, or windows.");
    }
    return e;
  }

  function parseLogText(text) {
    const trimmed = String(text || "").trim();
    if (!trimmed) throw new Error("Paste some log events first, or choose a file.");
    let raw;
    if (trimmed[0] === "[" || trimmed[0] === "{") {
      try {
        raw = JSON.parse(trimmed);
      } catch (e) {
        const lines = trimmed.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);
        if (trimmed[0] === "{" && lines.length > 1) {
          raw = lines.map(function (line, i) {
            try { return JSON.parse(line); } catch (err) {
              throw new Error("Line " + (i + 1) + " is not valid JSON (" + err.message + ").");
            }
          });
        } else {
          throw new Error("The JSON is not valid: " + e.message);
        }
      }
    } else {
      const lines = trimmed.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);
      if (lines.length < 2) throw new Error("CSV needs a header row and at least one event row.");
      const headers = parseCsvLine(lines[0]);
      raw = lines.slice(1).map(function (line) {
        const cells = parseCsvLine(line);
        const obj = {};
        headers.forEach(function (h, i) { if (h) obj[h] = cells[i] !== undefined ? cells[i] : ""; });
        return obj;
      });
    }
    const list = Array.isArray(raw) ? raw : [raw];
    if (!list.length) throw new Error("No events found in that input.");
    return list.map(normalizeEvent);
  }

  function resetCustomPanel() {
    el.customPanel.hidden = true;
    el.customToggle.setAttribute("aria-expanded", "false");
    el.customToggle.textContent = "Load your own logs";
  }

  function loadCustomLogs(text) {
    const events = parseLogText(text);
    window.SOC_SAMPLES.custom = {
      label: "Your logs",
      tag: events.length + (events.length === 1 ? " event" : " events"),
      events: events,
    };
    loadScenario("custom");
  }

  // ---------- Report ----------
  function triageText(status) {
    return status === "confirmed" ? "Confirmed incident" : status === "benign" ? "Marked benign" : "Not reviewed";
  }

  function buildReport() {
    const sample = window.SOC_SAMPLES[state.key];
    const statuses = state.statuses[state.key] || {};
    const lines = [];
    lines.push("# Mini SOC Triage Report");
    lines.push("");
    lines.push("- Log set: " + sample.label + " (" + sample.tag + ")");
    lines.push("- Events scanned: " + sample.events.length);
    lines.push("- Alerts raised: " + state.alerts.length);
    lines.push("- Confirmed: " + state.alerts.filter(function (a) { return statuses[a.id] === "confirmed"; }).length);
    lines.push("- Benign: " + state.alerts.filter(function (a) { return statuses[a.id] === "benign"; }).length);
    lines.push("- Generated (UTC): " + new Date().toISOString().slice(0, 19) + "Z");
    lines.push("");

    if (state.alerts.length === 0) {
      lines.push("No alerts were raised for this log set.");
      lines.push("");
    }

    for (const a of state.alerts) {
      lines.push("## [" + SEV_LABEL[a.severity] + "] " + a.title);
      lines.push("");
      lines.push("- Rule: " + a.rule);
      lines.push("- MITRE ATT&CK: " + a.mitre.id + " - " + a.mitre.name);
      lines.push("- Triage status: " + triageText(statuses[a.id] || "new"));
      if (a.srcIp) lines.push("- Source IP: " + a.srcIp);
      lines.push("");
      lines.push(a.summary);
      lines.push("");
      lines.push("Evidence (" + a.evidence.length + "):");
      for (const e of a.evidence) {
        lines.push("- " + timeOf(e.ts) + " " + e.source + " " + e.host + " " + e.action + " " + describeEvent(e));
        const decoded = e.command_line ? decodePowershell(e.command_line) : null;
        if (decoded) lines.push("  - Decoded command: " + decoded);
      }
      lines.push("");
      lines.push("What to do next:");
      for (const step of a.response) lines.push("- " + step);
      lines.push("");
    }
    return lines.join("\n");
  }

  // ---------- Events ----------
  el.customToggle.addEventListener("click", function () {
    const open = el.customPanel.hidden;
    el.customPanel.hidden = !open;
    el.customToggle.setAttribute("aria-expanded", open ? "true" : "false");
    el.customToggle.textContent = open ? "Hide own logs" : "Load your own logs";
    if (open) el.customInput.focus();
  });

  el.customRun.addEventListener("click", function () {
    el.customError.hidden = true;
    try {
      loadCustomLogs(el.customInput.value);
      resetCustomPanel();
      document.getElementById("alerts-title").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      el.customError.textContent = err && err.message ? err.message : String(err);
      el.customError.hidden = false;
    }
  });

  el.customFile.addEventListener("change", function () {
    const file = el.customFile.files && el.customFile.files[0];
    if (!file) return;
    file.text().then(function (text) {
      el.customInput.value = text;
      el.customFile.value = "";
      el.customRun.click();
    }).catch(function () {
      el.customFile.value = "";
      el.customError.textContent = "Could not read that file.";
      el.customError.hidden = false;
    });
  });

  el.exportBtn.addEventListener("click", function () {
    const blob = new Blob([buildReport()], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "triage-report-" + state.key + ".md";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  });

  let resetArmed = false;
  let resetTimer = null;

  function disarmReset() {
    resetArmed = false;
    el.resetBtn.textContent = "Reset triage marks";
    el.resetBtn.classList.remove("danger");
  }

  el.resetBtn.addEventListener("click", function () {
    const statuses = state.statuses[state.key] || {};
    if (!Object.keys(statuses).length) return;
    if (!resetArmed) {
      resetArmed = true;
      el.resetBtn.textContent = "Click again to clear";
      el.resetBtn.classList.add("danger");
      resetTimer = setTimeout(disarmReset, 3000);
      return;
    }
    clearTimeout(resetTimer);
    disarmReset();
    delete state.statuses[state.key];
    saveStatuses();
    const events = window.SOC_SAMPLES[state.key].events;
    renderStats(events);
    renderAlerts(events);
    renderDetail();
  });

  el.ruleCount.textContent = RULES.length + " detection rules";
  loadScenario(state.key);
})();
