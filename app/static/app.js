(() => {
  const state = {
    repos: [],
    jobs: [],
    nodes: [],
    discovery: { containers: [], stacks: [] },
    editingJobId: null,
    editingRepoId: null,
    lastReport: null,
  };

  // Theme setup
  const root = document.documentElement;
  const savedTheme = localStorage.getItem("lanterna-theme") || "light";
  root.setAttribute("data-theme", savedTheme);
  document.getElementById("theme-btn")?.addEventListener("click", () => {
    const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    localStorage.setItem("lanterna-theme", next);
  });

  function showToast(msg) {
    const t = document.getElementById("toast");
    if (!t) return;
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(t._timer);
    t._timer = setTimeout(() => {
      t.hidden = true;
    }, 3800);
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    if (res.status === 401 && path !== "/api/auth/login") {
      showLogin();
      throw new Error("Non autenticato");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail =
        typeof data.detail === "string"
          ? data.detail
          : Array.isArray(data.detail)
          ? data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ")
          : "";
      throw new Error(detail || `Errore richiesta API (HTTP ${res.status})`);
    }
    return data;
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return Number.isNaN(d.getTime())
      ? iso
      : d.toLocaleString("it-IT", { dateStyle: "short", timeStyle: "short" });
  }

  function esc(str) {
    const div = document.createElement("div");
    div.textContent = str == null ? "" : String(str);
    return div.innerHTML;
  }

  // ---- Auth Flow ----
  const loginScreen = document.getElementById("login-screen");
  const appShell = document.getElementById("app-shell");

  function showLogin() {
    appShell.hidden = true;
    loginScreen.hidden = false;
  }

  async function bootstrap() {
    try {
      const me = await api("/api/auth/me");
      if (!me.authenticated) {
        showLogin();
        return;
      }
      loginScreen.hidden = true;
      appShell.hidden = false;
      document.getElementById("current-username").textContent = me.username || "admin";
      document.getElementById("default-pass-warning").hidden = !me.default_password_active;
      document.getElementById("logout-btn").hidden = me.auth_mode !== "builtin";
      await Promise.all([loadDashboard(), loadNodes(), loadDiscovery(), loadRepositories(), loadJobs()]);
    } catch {
      showLogin();
    }
  }

  document.getElementById("login-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-error");
    errEl.hidden = true;
    try {
      await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: document.getElementById("login-user").value,
          password: document.getElementById("login-pass").value,
        }),
      });
      await bootstrap();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.hidden = false;
    }
  });

  document.getElementById("logout-btn")?.addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" });
    showLogin();
  });

  // ---- Navigation ----
  function switchView(viewName) {
    document.querySelectorAll(".view").forEach((v) => {
      v.hidden = v.id !== `view-${viewName}`;
    });
    let activeCrumb = "";
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const isActive = btn.dataset.view === viewName;
      btn.classList.toggle("active", isActive);
      if (isActive && btn.dataset.crumb) activeCrumb = btn.dataset.crumb;
    });
    const crumbEl = document.getElementById("topbar-crumb");
    if (crumbEl && activeCrumb) {
      const parts = activeCrumb.split("/");
      crumbEl.innerHTML = parts.length === 2
        ? `<span>${esc(parts[0].trim())} /</span> ${esc(parts[1].trim())}`
        : esc(activeCrumb);
    }
    if (viewName === "dashboard") loadDashboard();
    if (viewName === "jobs") loadJobs();
    if (viewName === "repositories") loadRepositories();
    if (viewName === "containers") loadDiscovery();
    if (viewName === "nodes") loadNodes();
    if (viewName === "runs") loadRuns();
    if (viewName === "reports") loadReports();
    if (viewName === "snapshots") populateSnapshotRepoSelect();
    if (viewName === "notifications") loadNotifications();
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll("[data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.goto));
  });

  // ---- Dashboard ----
  async function loadDashboard() {
    const d = await api("/api/dashboard");
    document.getElementById("app-version").textContent = `v${d.version}`;
    const dockerPill = document.getElementById("docker-pill");
    if (d.docker.connected) {
      dockerPill.textContent = `Docker v${d.docker.server_version} attivo`;
      dockerPill.className = "status-pill ok";
    } else {
      dockerPill.textContent = "Socket Docker non connesso";
      dockerPill.className = "status-pill err";
    }
    document.getElementById("restic-pill").textContent = d.restic_version.split("\n")[0];
    document.getElementById("kpi-containers").textContent = `${d.docker.containers_running} / ${d.docker.containers_total}`;
    document.getElementById("kpi-host").textContent = d.docker.host_name || "nodo locale";
    document.getElementById("kpi-repos").textContent = String(d.counts.repositories);
    document.getElementById("kpi-jobs").textContent = `${d.counts.jobs_enabled} attivi`;
    document.getElementById("kpi-tz").textContent = d.timezone;
    document.getElementById("kpi-runs").textContent = `${d.counts.recent_success} OK`;
    document.getElementById("kpi-failed").textContent = `${d.counts.recent_failed} errori recenti`;

    // Timeline blocks
    const tlEl = document.getElementById("dash-timeline");
    if (tlEl) {
      if (d.recent_runs.length === 0) {
        tlEl.innerHTML = '<span class="muted">Nessuna esecuzione recente.</span>';
      } else {
        tlEl.innerHTML = [...d.recent_runs]
          .reverse()
          .map((r) => {
            const cls = r.status === "success" ? "ok" : r.status === "failed" ? "err" : "running";
            return `<button type="button" class="tl-block ${cls}" data-log-id="${r.id}" title="#${r.id} ${esc(
              r.job_name
            )} (${esc(r.status)}) — ${fmtDate(r.started_at)}"></button>`;
          })
          .join("");
      }
    }

    // Upcoming jobs
    const upEl = document.getElementById("dash-upcoming");
    const enabledJobs = d.jobs.filter((j) => j.enabled);
    if (enabledJobs.length === 0) {
      upEl.innerHTML = '<div class="empty-state">Nessun job schedulato attivo.</div>';
    } else {
      upEl.innerHTML = `<table><thead><tr><th>Job</th><th>Cron</th><th>Prossima esecuzione</th></tr></thead><tbody>${enabledJobs
        .map(
          (j) =>
            `<tr><td><strong>${esc(j.name)}</strong></td><td class="mono">${esc(j.cron_expr)}</td><td>${fmtDate(
              j.next_run_at
            )}</td></tr>`
        )
        .join("")}</tbody></table>`;
    }

    // Recent runs
    const rrEl = document.getElementById("dash-recent-runs");
    if (d.recent_runs.length === 0) {
      rrEl.innerHTML = '<div class="empty-state">Nessun backup ancora eseguito.</div>';
    } else {
      rrEl.innerHTML = `<table><thead><tr><th>Job</th><th>Stato</th><th>Data</th><th></th></tr></thead><tbody>${d.recent_runs
        .slice(0, 6)
        .map(
          (r) =>
            `<tr><td><strong>${esc(r.job_name)}</strong></td><td><span class="status-pill ${
              r.status === "success" ? "ok" : r.status === "failed" ? "err" : ""
            }">${esc(r.status)}</span></td><td>${fmtDate(
              r.started_at
            )}</td><td><button class="btn btn-sm btn-outline" data-log-id="${r.id}">Log</button></td></tr>`
        )
        .join("")}</tbody></table>`;
    }
  }

  // ---- Docker Discovery ----
  async function loadDiscovery(explicitNodeId = undefined) {
    const sel = document.getElementById("docker-node-select");
    const nodeId = explicitNodeId !== undefined ? explicitNodeId : sel?.value || "";
    const qs = nodeId ? `?node_id=${encodeURIComponent(nodeId)}` : "";
    const data = await api(`/api/docker/discovery${qs}`);
    state.discovery = data;
    const box = document.getElementById("containers-table");
    if (!data.connected) {
      box.innerHTML = `<div class="empty-state">Socket Docker non raggiungibile: ${esc(data.error || "")}</div>`;
      return;
    }
    if (data.containers.length === 0) {
      box.innerHTML = '<div class="empty-state">Nessun container rilevato sul nodo.</div>';
      return;
    }
    box.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Container</th><th>Stack Compose</th><th>Immagine</th><th>Stato</th><th>Volumi / Mount persistenti</th></tr></thead><tbody>${data.containers
      .map(
        (c) => `<tr>
          <td><strong>${esc(c.name)}</strong> ${c.skipped ? '<span class="mono muted">(escluso)</span>' : ""}</td>
          <td class="mono">${esc(c.stack || "—")}</td>
          <td class="mono">${esc(c.image)}</td>
          <td><span class="status-pill ${c.status === "running" ? "ok" : ""}">${esc(c.status)}</span></td>
          <td class="mono">${
            c.mounts.length
              ? c.mounts.map((m) => `${esc(m.destination)} (${esc(m.type)})`).join("<br/>")
              : '<span class="muted">Nessun volume dati</span>'
          }</td>
        </tr>`
      )
      .join("")}</tbody></table></div>`;
  }

  document.getElementById("refresh-docker-btn")?.addEventListener("click", () => loadDiscovery());
  document.getElementById("docker-node-select")?.addEventListener("change", () => loadDiscovery());

  // ---- Remote Agent Nodes ----
  function populateNodeSelects() {
    const opts = `<option value="">Nodo Locale (questo server)</option>${state.nodes
      .map((n) => `<option value="${n.id}">${esc(n.name)} (${esc(n.host_name || n.status)})</option>`)
      .join("")}`;
    const dockerSel = document.getElementById("docker-node-select");
    if (dockerSel) {
      const prev = dockerSel.value;
      dockerSel.innerHTML = opts;
      if (prev) dockerSel.value = prev;
    }
    const jobSel = document.getElementById("job-node");
    if (jobSel) {
      const prev = jobSel.value;
      jobSel.innerHTML = opts;
      if (prev) jobSel.value = prev;
    }
  }

  async function loadNodes() {
    state.nodes = await api("/api/nodes");
    populateNodeSelects();
    const box = document.getElementById("nodes-list");
    if (!box) return;
    if (state.nodes.length === 0) {
      box.innerHTML =
        '<div class="empty-state">Nessun nodo remoto configurato. Clicca "+ Aggiungi Nodo" o "Compose Agent" per collegare gli altri server Docker.</div>';
      return;
    }
    box.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Nodo</th><th>URL Agent</th><th>Hostname</th><th>Container</th><th>Stato</th><th>Ultimo Check</th><th>Azioni</th></tr></thead><tbody>${state.nodes
      .map(
        (n) => `<tr>
        <td><strong>${esc(n.name)}</strong></td>
        <td class="mono">${esc(n.url)}</td>
        <td class="mono">${esc(n.host_name || "—")}</td>
        <td class="mono">${n.containers_count || 0}</td>
        <td><span class="status-pill ${n.status === "online" ? "ok" : n.status === "offline" || n.status === "error" ? "err" : ""}">${esc(
          n.status
        )}</span></td>
        <td>${fmtDate(n.last_seen_at)}</td>
        <td><div class="row-actions">
          <button class="btn btn-sm btn-outline" data-node-test="${n.id}">Test</button>
          <button class="btn btn-sm btn-outline" data-node-inv="${n.id}">Inventario</button>
          <button class="btn btn-sm btn-danger" data-node-del="${n.id}">Elimina</button>
        </div></td>
      </tr>`
      )
      .join("")}</tbody></table></div>`;
  }

  function generateAgentToken() {
    const bytes = new Uint8Array(24);
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function updateAgentComposeSnippet(token) {
    const pre = document.getElementById("agent-compose-pre");
    if (!pre) return;
    const safeToken = token || "cambia_questo_token_segreto";
    pre.textContent = `services:
  lanterna-agent:
    image: ghcr.io/stevaz014/lanterna-agent:latest
    container_name: lanterna-agent
    restart: unless-stopped
    ports:
      - "8091:8091"
    environment:
      TZ: Europe/Rome
      LANTERNA_AGENT_TOKEN: ${safeToken}
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host/rootfs:ro
    labels:
      - "lanterna.skip=true"`;
  }

  async function copyText(text, okMessage) {
    if (!text) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      showToast(okMessage);
    } catch {
      showToast("Copia manuale richiesta (permessi browser).");
    }
  }

  document.getElementById("new-node-btn")?.addEventListener("click", () => {
    document.getElementById("node-form").reset();
    const tokenInput = document.getElementById("node-token");
    if (tokenInput) tokenInput.type = "password";
    document.getElementById("node-modal").hidden = false;
  });

  document.getElementById("gen-node-token-btn")?.addEventListener("click", async () => {
    const token = generateAgentToken();
    const tokenInput = document.getElementById("node-token");
    if (tokenInput) {
      tokenInput.value = token;
      tokenInput.type = "text";
    }
    updateAgentComposeSnippet(token);
    await copyText(token, "Token generato e copiato! Usalo in LANTERNA_AGENT_TOKEN sull'agent.");
  });

  document.getElementById("copy-node-token-btn")?.addEventListener("click", async () => {
    const token = document.getElementById("node-token")?.value.trim();
    if (!token) {
      showToast("Inserisci o genera prima un token.");
      return;
    }
    await copyText(token, "Token copiato negli appunti.");
  });

  document.getElementById("show-agent-compose-btn")?.addEventListener("click", () => {
    const current = document.getElementById("node-token")?.value.trim();
    if (current) updateAgentComposeSnippet(current);
    document.getElementById("agent-compose-modal").hidden = false;
  });

  document.getElementById("gen-compose-token-btn")?.addEventListener("click", async () => {
    const token = generateAgentToken();
    updateAgentComposeSnippet(token);
    const tokenInput = document.getElementById("node-token");
    if (tokenInput) {
      tokenInput.value = token;
      tokenInput.type = "text";
    }
    await copyText(token, "Nuovo token generato e inserito nel Compose!");
  });

  document.getElementById("copy-compose-btn")?.addEventListener("click", async () => {
    const text = document.getElementById("agent-compose-pre")?.textContent || "";
    await copyText(text, "Docker Compose copiato negli appunti.");
  });

  document.getElementById("node-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/nodes", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("node-name").value.trim(),
          url: document.getElementById("node-url").value.trim(),
          token: document.getElementById("node-token").value,
        }),
      });
      document.getElementById("node-modal").hidden = true;
      showToast("Nodo registrato.");
      await loadNodes();
    } catch (err) {
      alert(err.message);
    }
  });

  document.getElementById("nodes-list")?.addEventListener("click", async (e) => {
    const testId = e.target.dataset.nodeTest;
    const invId = e.target.dataset.nodeInv;
    const delId = e.target.dataset.nodeDel;
    if (testId) {
      showToast("Verifica connessione agent...");
      await api(`/api/nodes/${testId}/test`, { method: "POST" });
      await loadNodes();
    } else if (invId) {
      switchView("containers");
      document.getElementById("docker-node-select").value = invId;
      await loadDiscovery(invId);
    } else if (delId && confirm("Rimuovere questo nodo remoto da Lanterna?")) {
      await api(`/api/nodes/${delId}`, { method: "DELETE" });
      showToast("Nodo rimosso.");
      await loadNodes();
    }
  });

  // ---- Repositories ----
  async function loadRepositories() {
    state.repos = await api("/api/repositories");
    const box = document.getElementById("repos-list");
    if (state.repos.length === 0) {
      box.innerHTML =
        '<div class="empty-state">Nessun repository configurato. Crea un repository Locale o S3 per iniziare.</div>';
      return;
    }
    box.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Repository</th><th>Tipo</th><th>Destinazione / URI</th><th>Job</th><th>Stato</th><th>Ultima Verifica</th><th>Azioni</th></tr></thead><tbody>${state.repos
      .map(
        (r) => `<tr>
        <td><strong>${esc(r.name)}</strong></td>
        <td class="mono">${r.repo_type === "s3" ? "S3" : "LOCAL"}</td>
        <td class="mono" style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(
          r.uri
        )}">${esc(r.uri)}</td>
        <td class="mono">${r.jobs_count || 0}</td>
        <td><span class="status-pill ${r.status === "ready" ? "ok" : r.status === "error" ? "err" : ""}">${esc(
          r.status
        )}</span></td>
        <td>${fmtDate(r.last_checked_at)}</td>
        <td><div class="row-actions">
          <button class="btn btn-sm btn-outline" data-repo-init="${r.id}">Init / Test</button>
          <button class="btn btn-sm btn-outline" data-repo-check="${r.id}">Check</button>
          <button class="btn btn-sm btn-outline" data-repo-unlock="${r.id}">Unlock</button>
          <button class="btn btn-sm btn-outline" data-repo-edit="${r.id}">Modifica</button>
          <button class="btn btn-sm btn-outline" data-repo-snaps="${r.id}">Snapshot</button>
          <button class="btn btn-sm btn-danger" data-repo-del="${r.id}">Elimina</button>
        </div></td>
      </tr>`
      )
      .join("")}</tbody></table></div>`;
  }

  function syncRepoTypeUI(repoType) {
    const isS3 = repoType === "s3";
    document.getElementById("s3-fields").hidden = !isS3;
    document.getElementById("repo-uri-label").textContent = isS3 ? "Endpoint / Bucket URI S3 *" : "Percorso nel container *";
    document.getElementById("repo-uri").placeholder = isS3
      ? "s3:https://s3.eu-west-1.amazonaws.com/bucket/lanterna"
      : "/backups/homelab";
  }

  function openRepoModal(repo = null) {
    state.editingRepoId = repo ? repo.id : null;
    document.getElementById("repo-form").reset();
    document.getElementById("repo-modal-title").textContent = repo
      ? `Modifica Repository: ${repo.name}`
      : "Nuovo Storage Repository";

    const passEl = document.getElementById("repo-pass");
    const passHint = document.getElementById("repo-pass-hint");
    const passReq = document.getElementById("repo-pass-req");
    const secHint = document.getElementById("repo-s3-secret-hint");
    const secReq = document.getElementById("repo-s3-secret-req");

    if (repo) {
      document.getElementById("repo-name").value = repo.name || "";
      document.getElementById("repo-type").value = repo.repo_type || "local";
      document.getElementById("repo-uri").value = repo.uri || "";
      document.getElementById("repo-s3-access").value = repo.s3_access_key || "";
      document.getElementById("repo-s3-region").value = repo.s3_region || "";
      document.getElementById("repo-auto-init").checked = false;
      passEl.required = false;
      passEl.placeholder = "Lascia vuoto per mantenere la password salvata";
      passReq.textContent = "(opz.)";
      passHint.textContent = "Lascia vuoto per mantenere la password Restic cifrata.";
      secReq.textContent = "(opz.)";
      secHint.textContent = "Lascia vuoto per mantenere la Secret Key salvata.";
    } else {
      document.getElementById("repo-auto-init").checked = true;
      passEl.required = true;
      passEl.placeholder = "";
      passReq.textContent = "*";
      passHint.textContent = "";
      secReq.textContent = "*";
      secHint.textContent = "";
    }

    syncRepoTypeUI(document.getElementById("repo-type").value);
    document.getElementById("repo-modal").hidden = false;
  }

  document.getElementById("new-repo-btn")?.addEventListener("click", () => {
    openRepoModal(null);
  });

  document.getElementById("repo-type")?.addEventListener("change", (e) => {
    syncRepoTypeUI(e.target.value);
  });

  document.getElementById("repo-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      name: document.getElementById("repo-name").value,
      repo_type: document.getElementById("repo-type").value,
      uri: document.getElementById("repo-uri").value,
      s3_access_key: document.getElementById("repo-s3-access").value,
      s3_secret_key: document.getElementById("repo-s3-secret").value,
      s3_region: document.getElementById("repo-s3-region").value,
      restic_password: document.getElementById("repo-pass").value,
      auto_init: document.getElementById("repo-auto-init").checked,
    };
    try {
      const saved = state.editingRepoId
        ? await api(`/api/repositories/${state.editingRepoId}`, { method: "PUT", body: JSON.stringify(payload) })
        : await api("/api/repositories", { method: "POST", body: JSON.stringify(payload) });
      document.getElementById("repo-modal").hidden = true;
      showToast(saved.message || (state.editingRepoId ? "Repository aggiornato." : "Repository creato."));
      await loadRepositories();
    } catch (err) {
      alert(err.message);
    }
  });

  document.getElementById("repos-list")?.addEventListener("click", async (e) => {
    const initId = e.target.dataset.repoInit;
    const checkId = e.target.dataset.repoCheck;
    const unlockId = e.target.dataset.repoUnlock;
    const editId = e.target.dataset.repoEdit;
    const snapsId = e.target.dataset.repoSnaps;
    const delId = e.target.dataset.repoDel;

    try {
      if (initId) {
        showToast("Connessione e inizializzazione in corso...");
        const r = await api(`/api/repositories/${initId}/init`, { method: "POST" });
        showToast(r.message);
        await loadRepositories();
      } else if (checkId) {
        showToast("Verifica integrità Restic in corso...");
        const r = await api(`/api/repositories/${checkId}/check`, { method: "POST" });
        showToast(r.message);
      } else if (unlockId) {
        showToast("Rimozione lock obsoleti in corso...");
        const r = await api(`/api/repositories/${unlockId}/unlock`, { method: "POST" });
        showToast(r.message);
      } else if (editId) {
        const repo = state.repos.find((x) => String(x.id) === String(editId));
        if (repo) openRepoModal(repo);
      } else if (snapsId) {
        switchView("snapshots");
        document.getElementById("snap-repo-select").value = snapsId;
        await loadSnapshotsForSelectedRepo();
      } else if (delId && confirm("Eliminare la configurazione di questo repository da Lanterna?")) {
        await api(`/api/repositories/${delId}`, { method: "DELETE" });
        showToast("Repository rimosso.");
        await loadRepositories();
      }
    } catch (err) {
      alert(err.message);
    }
  });

  // ---- Jobs & Cron Scheduler ----
  async function loadJobs() {
    state.jobs = await api("/api/jobs");
    const box = document.getElementById("jobs-list");
    if (state.jobs.length === 0) {
      box.innerHTML =
        '<div class="empty-state">Nessun job di backup configurato. Clicca "+ Nuovo Job" per schedulare la prima policy.</div>';
      return;
    }
    box.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Job</th><th>Nodo</th><th>Repository</th><th>Target</th><th>Modalità</th><th>Cron</th><th>Prossima Esecuzione</th><th>Ultimo Esito</th><th>Stato</th><th>Azioni</th></tr></thead><tbody>${state.jobs
      .map((j) => {
        const targetLabel =
          j.selection_mode === "all" ? "Tutti i container" : `${j.selection_mode}: ${j.targets.join(", ")}`;
        const lastPill =
          j.last_status === "success" ? "ok" : j.last_status === "failed" ? "err" : "";
        return `<tr>
          <td><strong>${esc(j.name)}</strong></td>
          <td class="mono">${esc(j.node_name || "Locale")}</td>
          <td>${esc(j.repository_name || "—")}${j.secondary_repository_name ? `<br/><span class="muted mono">+ ${esc(j.secondary_repository_name)}</span>` : ""}</td>
          <td class="mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(
            targetLabel
          )}">${esc(targetLabel)}</td>
          <td class="mono">${j.consistency_mode === "stop" ? "STOP" : "HOT"}</td>
          <td class="mono">${esc(j.cron_expr)}</td>
          <td>${fmtDate(j.next_run_at)}</td>
          <td><span class="status-pill ${lastPill}">${esc(j.last_status || "mai eseguito")}</span></td>
          <td><span class="status-pill ${j.enabled ? "ok" : ""}">${j.enabled ? "Attivo" : "In pausa"}</span></td>
          <td><div class="row-actions">
            <button class="btn btn-sm btn-primary" data-job-run="${j.id}">Esegui</button>
            <button class="btn btn-sm btn-outline" data-job-toggle="${j.id}">${j.enabled ? "Pausa" : "Attiva"}</button>
            <button class="btn btn-sm btn-outline" data-job-edit="${j.id}">Modifica</button>
            <button class="btn btn-sm btn-danger" data-job-del="${j.id}">Elimina</button>
          </div></td>
        </tr>`;
      })
      .join("")}</tbody></table></div>`;
  }

  function renderJobTargetsChecklist(mode, selected = []) {
    const box = document.getElementById("job-targets-box");
    const list = document.getElementById("job-targets-list");
    if (mode === "all") {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    const selSet = new Set(selected);
    const items =
      mode === "stacks"
        ? state.discovery.stacks.map((s) => ({ val: s.name, label: `${s.name} (${s.containers_count} container)` }))
        : state.discovery.containers
            .filter((c) => !c.skipped)
            .map((c) => ({ val: c.name, label: `${c.name} (${c.mounts_count} vol)` }));

    if (items.length === 0) {
      list.innerHTML = '<span class="muted">Nessun elemento rilevato su Docker.</span>';
      return;
    }
    list.innerHTML = items
      .map(
        (it) => `<label class="checkbox-row" style="margin:0;">
        <input type="checkbox" name="job-target-item" value="${esc(it.val)}" ${selSet.has(it.val) ? "checked" : ""} />
        <span>${esc(it.label)}</span>
      </label>`
      )
      .join("");
  }

  async function openJobModal(job = null) {
    if (state.repos.length === 0) {
      alert("Configura prima almeno un Repository (Locale o S3) prima di creare un Job.");
      switchView("repositories");
      return;
    }
    state.editingJobId = job ? job.id : null;
    document.getElementById("job-modal-title").textContent = job ? `Modifica Job: ${job.name}` : "Nuovo Job di Backup";
    document.getElementById("job-repo").innerHTML = state.repos
      .map((r) => `<option value="${r.id}">${esc(r.name)} (${r.repo_type.toUpperCase()})</option>`)
      .join("");
    document.getElementById("job-secondary-repo").innerHTML = `<option value="">Nessuna copia secondaria</option>${state.repos
      .map((r) => `<option value="${r.id}">${esc(r.name)} (${r.repo_type.toUpperCase()})</option>`)
      .join("")}`;
    populateNodeSelects();

    document.getElementById("job-name").value = job ? job.name : "";
    document.getElementById("job-repo").value = job ? String(job.repository_id) : String(state.repos[0].id);
    document.getElementById("job-secondary-repo").value =
      job && job.secondary_repository_id ? String(job.secondary_repository_id) : "";
    document.getElementById("job-node").value = job && job.node_id ? String(job.node_id) : "";
    document.getElementById("job-sel-mode").value = job ? job.selection_mode : "stacks";
    document.getElementById("job-consistency").value = job ? job.consistency_mode : "hot";
    document.getElementById("job-cron").value = job ? job.cron_expr : "0 2 * * *";
    document.getElementById("job-retention-preset").value = "custom";
    document.getElementById("job-keep-last").value = job ? job.keep_last : 7;
    document.getElementById("job-keep-daily").value = job ? job.keep_daily : 7;
    document.getElementById("job-keep-weekly").value = job ? job.keep_weekly : 4;
    document.getElementById("job-keep-monthly").value = job ? job.keep_monthly : 6;
    document.getElementById("job-prune").checked = job ? job.prune_after : true;

    await loadDiscovery(document.getElementById("job-node").value);
    renderJobTargetsChecklist(document.getElementById("job-sel-mode").value, job ? job.targets : []);
    document.getElementById("job-modal").hidden = false;
  }

  document.getElementById("new-job-btn")?.addEventListener("click", async () => {
    await Promise.all([loadRepositories(), loadNodes()]);
    await openJobModal(null);
  });

  document.getElementById("job-node")?.addEventListener("change", async (e) => {
    await loadDiscovery(e.target.value);
    renderJobTargetsChecklist(document.getElementById("job-sel-mode").value, []);
  });

  document.getElementById("job-sel-mode")?.addEventListener("change", (e) => {
    renderJobTargetsChecklist(e.target.value, []);
  });

  document.getElementById("job-cron-preset")?.addEventListener("change", (e) => {
    if (e.target.value !== "custom") {
      document.getElementById("job-cron").value = e.target.value;
    }
  });

  document.getElementById("job-retention-preset")?.addEventListener("change", (e) => {
    const presets = {
      minimal: [3, 0, 0, 0],
      standard: [7, 7, 4, 6],
      long: [14, 14, 8, 12],
    };
    const vals = presets[e.target.value];
    if (!vals) return;
    document.getElementById("job-keep-last").value = vals[0];
    document.getElementById("job-keep-daily").value = vals[1];
    document.getElementById("job-keep-weekly").value = vals[2];
    document.getElementById("job-keep-monthly").value = vals[3];
  });

  document.getElementById("job-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const mode = document.getElementById("job-sel-mode").value;
    const targets =
      mode === "all"
        ? []
        : Array.from(document.querySelectorAll('input[name="job-target-item"]:checked')).map((el) => el.value);

    const rawNodeId = document.getElementById("job-node").value;
    const rawSecRepoId = document.getElementById("job-secondary-repo").value;
    const payload = {
      name: document.getElementById("job-name").value,
      repository_id: Number(document.getElementById("job-repo").value),
      secondary_repository_id: rawSecRepoId ? Number(rawSecRepoId) : null,
      node_id: rawNodeId ? Number(rawNodeId) : null,
      selection_mode: mode,
      targets,
      consistency_mode: document.getElementById("job-consistency").value,
      cron_expr: document.getElementById("job-cron").value,
      enabled: true,
      keep_last: Number(document.getElementById("job-keep-last").value),
      keep_daily: Number(document.getElementById("job-keep-daily").value),
      keep_weekly: Number(document.getElementById("job-keep-weekly").value),
      keep_monthly: Number(document.getElementById("job-keep-monthly").value),
      prune_after: document.getElementById("job-prune").checked,
    };

    try {
      if (state.editingJobId) {
        await api(`/api/jobs/${state.editingJobId}`, { method: "PUT", body: JSON.stringify(payload) });
        showToast("Job aggiornato.");
      } else {
        await api("/api/jobs", { method: "POST", body: JSON.stringify(payload) });
        showToast("Job creato e schedulato.");
      }
      document.getElementById("job-modal").hidden = true;
      await loadJobs();
    } catch (err) {
      alert(err.message);
    }
  });

  document.getElementById("jobs-list")?.addEventListener("click", async (e) => {
    const runId = e.target.dataset.jobRun;
    const togId = e.target.dataset.jobToggle;
    const editId = e.target.dataset.jobEdit;
    const delId = e.target.dataset.jobDel;

    try {
      if (runId) {
        const res = await api(`/api/jobs/${runId}/run`, { method: "POST" });
        showToast(res.message);
        setTimeout(loadJobs, 1500);
      } else if (togId) {
        await api(`/api/jobs/${togId}/toggle`, { method: "POST" });
        await loadJobs();
      } else if (editId) {
        await loadNodes();
        const job = state.jobs.find((j) => String(j.id) === String(editId));
        if (job) await openJobModal(job);
      } else if (delId && confirm("Eliminare questo job schedulato?")) {
        await api(`/api/jobs/${delId}`, { method: "DELETE" });
        showToast("Job eliminato.");
        await loadJobs();
      }
    } catch (err) {
      alert(err.message);
    }
  });

  // ---- Snapshots & Restore ----
  async function populateSnapshotRepoSelect() {
    await loadRepositories();
    const sel = document.getElementById("snap-repo-select");
    if (state.repos.length === 0) {
      sel.innerHTML = '<option value="">Nessun repository</option>';
      document.getElementById("snapshots-table").innerHTML =
        '<div class="empty-state">Aggiungi prima un repository per visualizzare gli snapshot.</div>';
      return;
    }
    const prev = sel.value;
    sel.innerHTML = state.repos.map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join("");
    if (prev && state.repos.some((r) => String(r.id) === String(prev))) {
      sel.value = prev;
    }
    await loadSnapshotsForSelectedRepo();
  }

  async function loadSnapshotsForSelectedRepo() {
    const repoId = document.getElementById("snap-repo-select").value;
    const box = document.getElementById("snapshots-table");
    if (!repoId) return;
    box.innerHTML = '<div class="empty-state">Lettura snapshot cifrati da Restic...</div>';
    try {
      const snaps = await api(`/api/repositories/${repoId}/snapshots`);
      if (snaps.length === 0) {
        box.innerHTML = '<div class="empty-state">Nessuno snapshot presente in questo repository.</div>';
        return;
      }
      box.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Snapshot ID</th><th>Data</th><th>Tag / Container</th><th>Azioni</th></tr></thead><tbody>${snaps
        .map(
          (s) => `<tr>
          <td class="mono"><strong>${esc((s.short_id || s.id || "").slice(0, 8))}</strong></td>
          <td>${fmtDate(s.time)}</td>
          <td class="mono">${esc((s.tags || []).join(", "))}</td>
          <td>
            <a class="btn btn-sm btn-outline" href="/api/repositories/${repoId}/snapshots/${encodeURIComponent(
            s.short_id || s.id
          )}/download">Scarica .tar</a>
            <button class="btn btn-sm btn-primary" data-restore-snap="${esc(
              s.short_id || s.id
            )}" data-restore-repo="${repoId}">Ripristina</button>
          </td>
        </tr>`
        )
        .join("")}</tbody></table></div>`;
    } catch (err) {
      box.innerHTML = `<div class="empty-state">${esc(err.message)}</div>`;
    }
  }

  document.getElementById("snap-repo-select")?.addEventListener("change", loadSnapshotsForSelectedRepo);
  document.getElementById("refresh-snaps-btn")?.addEventListener("click", loadSnapshotsForSelectedRepo);

  document.getElementById("snapshots-table")?.addEventListener("click", async (e) => {
    const snapId = e.target.dataset.restoreSnap;
    const repoId = e.target.dataset.restoreRepo;
    if (!snapId || !repoId) return;
    const targetPath = prompt("Percorso nel container in cui estrarre lo snapshot:", "/restore");
    if (!targetPath) return;
    try {
      showToast("Ripristino snapshot in corso...");
      const res = await api(`/api/repositories/${repoId}/snapshots/${snapId}/restore`, {
        method: "POST",
        body: JSON.stringify({ target_path: targetPath }),
      });
      showToast(res.message);
    } catch (err) {
      alert(err.message);
    }
  });

  // ---- Runs & Log Viewer ----
  async function loadRuns() {
    const runs = await api("/api/runs");
    const box = document.getElementById("runs-table");
    if (runs.length === 0) {
      box.innerHTML = '<div class="empty-state">Nessuna esecuzione registrata.</div>';
      return;
    }
    box.innerHTML = `<div class="table-wrap"><table><thead><tr><th>#</th><th>Job</th><th>Repository</th><th>Trigger</th><th>Stato</th><th>Inizio</th><th>Durata</th><th>Snapshot</th><th></th></tr></thead><tbody>${runs
      .map(
        (r) => `<tr>
        <td class="mono">#${r.id}</td>
        <td><strong>${esc(r.job_name)}</strong></td>
        <td>${esc(r.repository_name || "—")}</td>
        <td class="mono">${esc(r.trigger_type)}</td>
        <td><span class="status-pill ${r.status === "success" ? "ok" : r.status === "failed" ? "err" : ""}">${esc(
          r.status
        )}</span></td>
        <td>${fmtDate(r.started_at)}</td>
        <td class="mono">${r.duration_sec != null ? `${r.duration_sec}s` : "..."}</td>
        <td class="mono">${esc((r.snapshot_id || "—").slice(0, 8))}</td>
        <td><button class="btn btn-sm btn-outline" data-log-id="${r.id}">Vedi Log</button></td>
      </tr>`
      )
      .join("")}</tbody></table></div>`;
  }

  document.getElementById("refresh-runs-btn")?.addEventListener("click", loadRuns);

  // ---- Reports & Compliance ----
  async function loadReports() {
    const days = Number(document.getElementById("report-days-select")?.value || 30);
    const rep = await api(`/api/reports/summary?days=${days}`);
    state.lastReport = rep;

    document.getElementById("report-total").textContent = String(rep.total_runs);
    document.getElementById("report-period-lbl").textContent = `Ultimi ${rep.period_days} giorni`;
    document.getElementById("report-rate").textContent = `${rep.success_rate}%`;
    document.getElementById("report-ok-lbl").textContent = `${rep.success_runs} completati`;
    document.getElementById("report-fail").textContent = String(rep.failed_runs);
    document.getElementById("report-avg-dur").textContent = `${rep.avg_duration_sec}s`;

    const compBox = document.getElementById("reports-compliance-table");
    if (rep.jobs_compliance.length === 0) {
      compBox.innerHTML = '<div class="empty-state">Nessun job configurato.</div>';
    } else {
      compBox.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Job</th><th>Nodo</th><th>Primario</th><th>Secondario (3-2-1)</th><th>Run (OK / Err)</th><th>Ultimo Esito</th><th>Ultimo Snapshot</th><th>Ultima Esecuzione</th></tr></thead><tbody>${rep.jobs_compliance
        .map((j) => {
          const pill = j.last_status === "success" ? "ok" : j.last_status === "failed" ? "err" : "";
          return `<tr>
            <td><strong>${esc(j.job_name)}</strong> ${j.enabled ? "" : '<span class="muted">(pausa)</span>'}</td>
            <td class="mono">${esc(j.node_name)}</td>
            <td>${esc(j.repository_name)}</td>
            <td>${esc(j.secondary_repository_name)}</td>
            <td class="mono">${j.total_runs} (${j.success_runs} OK / ${j.failed_runs} Err)</td>
            <td><span class="status-pill ${pill}">${esc(j.last_status)}</span></td>
            <td class="mono">${esc((j.last_snapshot_id || "—").slice(0, 8))}</td>
            <td>${fmtDate(j.last_run_at)}</td>
          </tr>`;
        })
        .join("")}</tbody></table></div>`;
    }

    const repoBox = document.getElementById("reports-repos-table");
    if (rep.repositories_summary.length === 0) {
      repoBox.innerHTML = '<div class="empty-state">Nessun repository configurato.</div>';
    } else {
      repoBox.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Repository</th><th>Tipo</th><th>URI</th><th>Job Collegati</th><th>Stato</th><th>Ultima Verifica</th></tr></thead><tbody>${rep.repositories_summary
        .map(
          (r) => `<tr>
          <td><strong>${esc(r.name)}</strong></td>
          <td class="mono">${esc(r.repo_type.toUpperCase())}</td>
          <td class="mono">${esc(r.uri)}</td>
          <td class="mono">${r.jobs_count}</td>
          <td><span class="status-pill ${r.status === "ready" ? "ok" : r.status === "error" ? "err" : ""}">${esc(r.status)}</span></td>
          <td>${fmtDate(r.last_checked_at)}</td>
        </tr>`
        )
        .join("")}</tbody></table></div>`;
    }
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
  }

  document.getElementById("report-days-select")?.addEventListener("change", loadReports);
  document.getElementById("report-json-btn")?.addEventListener("click", async () => {
    if (!state.lastReport) await loadReports();
    downloadBlob(
      `lanterna-report-${state.lastReport.period_days}d.json`,
      JSON.stringify(state.lastReport, null, 2),
      "application/json"
    );
  });
  document.getElementById("report-csv-btn")?.addEventListener("click", async () => {
    if (!state.lastReport) await loadReports();
    const rows = [
      ["Job", "Nodo", "Primario", "Secondario", "Totale Run", "OK", "Errori", "Ultimo Esito", "Snapshot", "Ultima Esecuzione"],
      ...state.lastReport.jobs_compliance.map((j) => [
        j.job_name,
        j.node_name,
        j.repository_name,
        j.secondary_repository_name,
        j.total_runs,
        j.success_runs,
        j.failed_runs,
        j.last_status,
        j.last_snapshot_id || "",
        j.last_run_at || "",
      ]),
    ];
    const csv = rows.map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n");
    downloadBlob(`lanterna-report-${state.lastReport.period_days}d.csv`, csv, "text/csv;charset=utf-8");
  });
  document.getElementById("report-print-btn")?.addEventListener("click", () => window.print());

  // ---- Notifications (SMTP & Traps) ----
  function syncNotificationBadges(cfg) {
    const map = [
      ["badge-smtp", Boolean(cfg.smtp_enabled)],
      ["badge-snmp", Boolean(cfg.snmp_enabled)],
      ["badge-zabbix", Boolean(cfg.zabbix_enabled)],
      ["badge-discord", Boolean(cfg.discord_enabled)],
      ["badge-telegram", Boolean(cfg.telegram_enabled)],
    ];
    map.forEach(([id, on]) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = on ? "Attivo" : "Disattivo";
      el.className = `status-pill ${on ? "ok" : ""}`;
    });
  }

  async function loadNotifications() {
    const cfg = await api("/api/notifications");
    syncNotificationBadges(cfg);
    document.getElementById("notif-smtp-enabled").checked = Boolean(cfg.smtp_enabled);
    document.getElementById("notif-smtp-host").value = cfg.smtp_host || "";
    document.getElementById("notif-smtp-port").value = cfg.smtp_port || 587;
    document.getElementById("notif-smtp-security").value = cfg.smtp_security || "starttls";
    document.getElementById("notif-smtp-user").value = cfg.smtp_user || "";
    document.getElementById("notif-smtp-pass").value = "";
    document.getElementById("notif-smtp-pass-hint").textContent = cfg.has_smtp_password
      ? "Password salvata cifrata (lascia vuoto per mantenerla)."
      : "Nessuna password SMTP salvata.";
    document.getElementById("notif-smtp-from").value = cfg.smtp_from || "";
    document.getElementById("notif-smtp-to").value = cfg.smtp_to || "";
    document.getElementById("notif-smtp-on").value = cfg.smtp_notify_on || "always";

    document.getElementById("notif-snmp-enabled").checked = Boolean(cfg.snmp_enabled);
    document.getElementById("notif-snmp-host").value = cfg.snmp_host || "";
    document.getElementById("notif-snmp-port").value = cfg.snmp_port || 162;
    document.getElementById("notif-snmp-community").value = cfg.snmp_community || "public";
    document.getElementById("notif-snmp-oid").value = cfg.snmp_enterprise_oid || "1.3.6.1.4.1.99999.1";
    document.getElementById("notif-snmp-on").value = cfg.snmp_notify_on || "always";

    document.getElementById("notif-zabbix-enabled").checked = Boolean(cfg.zabbix_enabled);
    document.getElementById("notif-zabbix-host").value = cfg.zabbix_host || "";
    document.getElementById("notif-zabbix-port").value = cfg.zabbix_port || 10051;
    document.getElementById("notif-zabbix-target").value = cfg.zabbix_target_host || "lanterna";
    document.getElementById("notif-zabbix-key").value = cfg.zabbix_item_key || "lanterna.backup.status";
    document.getElementById("notif-zabbix-on").value = cfg.zabbix_notify_on || "always";

    document.getElementById("notif-discord-enabled").checked = Boolean(cfg.discord_enabled);
    document.getElementById("notif-discord-webhook").value = "";
    document.getElementById("notif-discord-hint").textContent = cfg.has_discord_webhook
      ? "Webhook salvato cifrato (lascia vuoto per mantenerlo)."
      : "Nessun webhook Discord salvato.";
    document.getElementById("notif-discord-on").value = cfg.discord_notify_on || "always";

    document.getElementById("notif-telegram-enabled").checked = Boolean(cfg.telegram_enabled);
    document.getElementById("notif-telegram-token").value = "";
    document.getElementById("notif-telegram-hint").textContent = cfg.has_telegram_bot_token
      ? "Bot Token salvato cifrato (lascia vuoto per mantenerlo)."
      : "Nessun Bot Token salvato.";
    document.getElementById("notif-telegram-chat-id").value = cfg.telegram_chat_id || "";
    document.getElementById("notif-telegram-on").value = cfg.telegram_notify_on || "always";
  }

  function collectNotificationPayload() {
    return {
      smtp_enabled: document.getElementById("notif-smtp-enabled").checked,
      smtp_host: document.getElementById("notif-smtp-host").value.trim(),
      smtp_port: Number(document.getElementById("notif-smtp-port").value || 587),
      smtp_security: document.getElementById("notif-smtp-security").value,
      smtp_user: document.getElementById("notif-smtp-user").value.trim(),
      smtp_password: document.getElementById("notif-smtp-pass").value,
      smtp_from: document.getElementById("notif-smtp-from").value.trim(),
      smtp_to: document.getElementById("notif-smtp-to").value.trim(),
      smtp_notify_on: document.getElementById("notif-smtp-on").value,
      snmp_enabled: document.getElementById("notif-snmp-enabled").checked,
      snmp_host: document.getElementById("notif-snmp-host").value.trim(),
      snmp_port: Number(document.getElementById("notif-snmp-port").value || 162),
      snmp_community: document.getElementById("notif-snmp-community").value.trim() || "public",
      snmp_enterprise_oid: document.getElementById("notif-snmp-oid").value.trim() || "1.3.6.1.4.1.99999.1",
      snmp_notify_on: document.getElementById("notif-snmp-on").value,
      zabbix_enabled: document.getElementById("notif-zabbix-enabled").checked,
      zabbix_host: document.getElementById("notif-zabbix-host").value.trim(),
      zabbix_port: Number(document.getElementById("notif-zabbix-port").value || 10051),
      zabbix_target_host: document.getElementById("notif-zabbix-target").value.trim() || "lanterna",
      zabbix_item_key: document.getElementById("notif-zabbix-key").value.trim() || "lanterna.backup.status",
      zabbix_notify_on: document.getElementById("notif-zabbix-on").value,
      discord_enabled: document.getElementById("notif-discord-enabled").checked,
      discord_webhook: document.getElementById("notif-discord-webhook").value.trim(),
      discord_notify_on: document.getElementById("notif-discord-on").value,
      telegram_enabled: document.getElementById("notif-telegram-enabled").checked,
      telegram_bot_token: document.getElementById("notif-telegram-token").value.trim(),
      telegram_chat_id: document.getElementById("notif-telegram-chat-id").value.trim(),
      telegram_notify_on: document.getElementById("notif-telegram-on").value,
    };
  }

  document.getElementById("notifications-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/notifications", {
        method: "PUT",
        body: JSON.stringify(collectNotificationPayload()),
      });
      showToast("Configurazione notifiche salvata.");
      await loadNotifications();
    } catch (err) {
      alert(err.message);
    }
  });

  document.querySelectorAll("[data-test-channel]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const channel = btn.dataset.testChannel;
      try {
        await api("/api/notifications", {
          method: "PUT",
          body: JSON.stringify(collectNotificationPayload()),
        });
        const res = await api(`/api/notifications/test/${encodeURIComponent(channel)}`, {
          method: "POST",
        });
        showToast(res.message || "Test inviato!");
      } catch (err) {
        alert(err.message);
      }
    });
  });

  document.body.addEventListener("click", async (e) => {
    const closeId = e.target.dataset.close;
    if (closeId) {
      document.getElementById(closeId).hidden = true;
      return;
    }
    const logId = e.target.dataset.logId;
    if (logId) {
      const run = await api(`/api/runs/${logId}`);
      document.getElementById("log-modal-title").textContent = `Log #${run.id} — ${run.job_name} (${run.status})`;
      document.getElementById("log-modal-pre").textContent = run.log_output || "Nessun output disponibile.";
      document.getElementById("log-modal").hidden = false;
    }
  });

  bootstrap();
})();
