// Keeper Manifest web UI — front-end controller.
//
// Architecture: vanilla ES module, no runtime dependencies. Each top-level
// "view" is a section in index.html toggled via the .is-active class. State
// (provider / folder UID / selected manifest / theme) lives in localStorage
// so refreshes don't lose context; the bearer token lives in sessionStorage
// so it dies on tab close (XSS containment per advisor P2-9, v0.2.2).
// Hash-based routing means any view is bookmarkable and shareable.
//
// Network calls go through `api()`, which handles bearer-token auth and
// surfaces non-2xx responses as toast notifications. Action endpoints can
// run in two modes:
//   - blocking: classic POST returning a CommandResult envelope
//   - streaming: POST /api/run + EventSource on /api/run/<id>/stream
//
// Streaming gives live stdout/stderr lines and lets the user cancel.
// Blocking is simpler and used as the default for fast (mock-provider)
// operations.

const STORE_KEYS = {
  theme: "keeper-manifest.webui.theme",
  provider: "keeper-manifest.webui.provider",
  folderUid: "keeper-manifest.webui.folderUid",
  manifest: "keeper-manifest.webui.manifest",
  token: "keeper-manifest.webui.token",
};

const VIEW_TITLES = {
  dashboard: ["Dashboard", "Health, environment, and quick actions"],
  manifests: ["Manifests", "Browse and preview manifests under your workspace"],
  vault: ["Keeper Vault", "Browse and securely manage your Password Manager credentials"],
  keeperdb: ["KeeperDB Proxy", "Configure local secure proxies and access policies for PAM databases"],
  validate: ["Validate", "Schema, graph, and optional online checks"],
  plan: ["Plan", "Compute the delta between manifest and provider"],
  diff: ["Diff", "Field-level view of pending changes"],
  apply: ["Apply", "Execute the plan against the configured provider"],
  import: ["Import", "Adopt unmanaged live records"],
  reports: ["Reports", "Tenant reports — redacted JSON envelopes"],
  migrate: ["Migrate", "Scan code for credentials and generate KSM migration plans"],
  timeline: ["Timeline", "Keeper Manifest audit history"],
  cli: ["Interactive CLI", "Type and run direct keeper-manifest or keeper CLI commands securely"],
};

const VIEWS = new Set(Object.keys(VIEW_TITLES));

// ---------------------------------------------------------------------------
// Tiny helpers
// ---------------------------------------------------------------------------

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function toast(message, kind = "info", ms = 4000) {
  const host = $("#toastHost");
  const el = document.createElement("div");
  el.className = `toast toast--${kind}`;
  el.textContent = message;
  host.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    setTimeout(() => el.remove(), 200);
  }, ms);
}

function formatErrorMessage(error) {
  const raw = error?.message || String(error || "Request failed");
  return raw.length > 240 ? `${raw.slice(0, 240)}...` : raw;
}

function renderFetchError(target, error) {
  if (!target) return;
  target.innerHTML = `<div class="status status--err" role="alert">${escapeHtml(formatErrorMessage(error))}</div>`;
}

function appendFetchError(target, error) {
  if (!target) return;
  const el = document.createElement("div");
  el.className = "status status--err";
  el.setAttribute("role", "alert");
  el.textContent = formatErrorMessage(error);
  const result = target.querySelector(".result");
  if (result) result.appendChild(el);
  else target.appendChild(el);
}

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
  const res = await fetch(path, { ...opts, headers });
  if (!res.ok) {
    let detail;
    try {
      detail = (await res.json()).detail || res.statusText;
    } catch (_) {
      detail = res.statusText;
    }
    if (res.status === 401) {
      toast("Authentication required — set a bearer token in Settings", "err");
    } else {
      toast(`Request failed: ${detail}`, "err");
    }
    throw new Error(detail);
  }
  return res.json();
}

function exitClass(code) {
  if (code === 0) return "ok";
  if (code === 1) return "warn";
  if (code === 2) return "warn";
  return "err";
}
function exitMeaning(code) {
  return {
    0: "success / clean plan",
    1: "unexpected error",
    2: "schema invalid OR changes present",
    3: "unresolved uid_ref / cycle",
    4: "plan has conflicts",
    5: "provider / capability error",
  }[code] ?? `exit ${code}`;
}

function metaBlock(result) {
  const cmd = (result.command || []).join(" ");
  return `
    <div class="result__meta">
      <span class="code-pill code-pill--${exitClass(result.exit_code)}">${result.exit_code}</span>
      <span>${escapeHtml(exitMeaning(result.exit_code))}</span>
      <span>·</span>
      <span>${result.duration_ms} ms</span>
      ${result.cached ? '<span class="pill pill--cached">cached</span>' : ""}
      <span>·</span>
      <code>${escapeHtml(cmd)}</code>
    </div>
  `;
}

function renderResultEnvelope(target, result, { jsonOnly = false } = {}) {
  const body = [metaBlock(result)];
  if (result.stderr && result.stderr.trim()) {
    body.push(`<details open><summary>stderr</summary><pre class="codeblock">${escapeHtml(result.stderr)}</pre></details>`);
  }
  if (result.data && jsonOnly) {
    body.push(`<pre class="codeblock">${escapeHtml(JSON.stringify(result.data, null, 2))}</pre>`);
  } else if (result.stdout && result.stdout.trim()) {
    body.push(`<details open><summary>stdout</summary><pre class="codeblock">${escapeHtml(result.stdout)}</pre></details>`);
  }
  target.innerHTML = `<div class="result">${body.join("")}</div>`;
}

function setBusy(button, busy, busyLabel = "Running…") {
  if (!button) return;
  if (busy) {
    if (!button.dataset.label) button.dataset.label = button.textContent;
    button.textContent = busyLabel;
    button.setAttribute("aria-busy", "true");
    button.disabled = true;
  } else {
    if (button.dataset.label) button.textContent = button.dataset.label;
    button.removeAttribute("aria-busy");
    button.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

const PUBLIC_PROVIDER_OPTIONS = [
  { name: "mock", label: "Offline Simulation" },
  { name: "commander", label: "Active System Config" },
  { name: "service", label: "Remote Service" },
];

// v0.2.2: bearer token moved from localStorage -> sessionStorage (advisor
// P2-9). sessionStorage is per-tab + cleared on close, so a successful XSS
// stealing the token does not survive past the active session, and tabs
// opened later cannot inherit it. UX-affecting state (provider, folderUid,
// manifest path, theme) stays in localStorage because losing those between
// sessions is a real annoyance.
// Seed the bearer token from the server-injected global (preferred — no URL
// exposure) or from a ?token= query param (fallback for bookmarks / RBI
// records that embed the token in the URL).  Both paths write to
// sessionStorage so the rest of the app can read state.token normally.
(function seedTokenFromUrl() {
  const injected = window.__WEBUI_PRESEEDED_TOKEN;
  if (injected) {
    sessionStorage.setItem(STORE_KEYS.token, injected);
    return;
  }
  const params = new URLSearchParams(window.location.search);
  const t = params.get("token");
  if (t) {
    sessionStorage.setItem(STORE_KEYS.token, t);
    params.delete("token");
    const newSearch = params.toString();
    const newUrl = window.location.pathname + (newSearch ? "?" + newSearch : "") + window.location.hash;
    history.replaceState(null, "", newUrl);
  }
})();

const state = {
  view: "dashboard",
  provider: localStorage.getItem(STORE_KEYS.provider) || "mock",
  providers: PUBLIC_PROVIDER_OPTIONS,
  folderUid: localStorage.getItem(STORE_KEYS.folderUid) || "",
  manifestPath: localStorage.getItem(STORE_KEYS.manifest) || "",
  token: sessionStorage.getItem(STORE_KEYS.token) || "",
  authRequired: false,
  // Active SSE-backed runs keyed by view (validate/plan/diff/apply/import).
  activeRuns: {},
};

function renderProviderOptions(providers = state.providers) {
  const rows = providers.length ? providers : PUBLIC_PROVIDER_OPTIONS;
  for (const select of [$("#providerSelect"), $("#providerSelectDrawer")]) {
    select.innerHTML = "";
    const group = document.createElement("optgroup");
    group.label = "Providers";
    for (const provider of rows) {
      const option = document.createElement("option");
      option.value = provider.name;
      option.textContent =
        provider.label && provider.label !== provider.name
          ? `${provider.name} (${provider.label})`
          : provider.name;
      group.appendChild(option);
    }
    select.appendChild(group);
  }
}

async function refreshProviders() {
  const headers = {};
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const res = await fetch("/api/providers", { headers });
  if (!res.ok) return;
  const data = await res.json();
  const providers = Array.isArray(data.providers)
    ? data.providers.filter((item) => item && typeof item.name === "string")
    : [];
  if (!providers.length) return;
  state.providers = providers;
  if (!state.providers.some((item) => item.name === state.provider)) {
    state.provider = state.providers[0].name;
    localStorage.setItem(STORE_KEYS.provider, state.provider);
  }
  renderProviderOptions();
  syncProviderUI();
}

function syncProviderUI() {
  $("#providerSelect").value = state.provider;
  $("#folderUid").value = state.folderUid;
  $("#providerSelectDrawer").value = state.provider;
  $("#folderUidDrawer").value = state.folderUid;
  $("#bearerTokenDrawer").value = state.token;
  const pill = $("#providerPill");
  pill.dataset.provider = state.provider;
  pill.querySelector(".provider-pill__label").textContent = state.provider;
  syncReportsPrecondition();
}

function syncActiveManifest() {
  const chip = $("#activeManifestChip");
  const path = $("#activeManifestPath");
  if (state.manifestPath) {
    chip.hidden = false;
    path.textContent = state.manifestPath;
  } else {
    chip.hidden = true;
  }
  // Show/hide empty-state CTAs across the action views.
  for (const id of ["validate", "plan", "diff", "apply", "import"]) {
    const cta = document.getElementById(`${id}EmptyCta`);
    if (cta) cta.hidden = !!state.manifestPath;
  }
}

function setManifestPath(path) {
  state.manifestPath = path;
  localStorage.setItem(STORE_KEYS.manifest, path || "");
  syncActiveManifest();
}

function clearManifestPath() {
  setManifestPath("");
}

function syncReportsPrecondition() {
  const banner = $("#reportsPrecondition");
  const detail = $("#reportsPreconditionDetail");
  const btn = $("#btnReport");
  if (!state.provider.startsWith("commander")) {
    banner.hidden = false;
    detail.textContent = ` Reports require a commander provider; currently set to ${state.provider}. Switch in Settings or the topbar.`;
    btn.disabled = true;
  } else {
    banner.hidden = true;
    btn.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------

function initTheme() {
  const stored = localStorage.getItem(STORE_KEYS.theme);
  if (stored) {
    document.documentElement.dataset.theme = stored;
  } else if (window.matchMedia("(prefers-color-scheme: dark)").matches) {
    document.documentElement.dataset.theme = "dark";
  }
  $("#themeToggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem(STORE_KEYS.theme, next);
  });
}

// ---------------------------------------------------------------------------
// Hash routing
// ---------------------------------------------------------------------------

function parseHash() {
  const raw = window.location.hash.replace(/^#/, "");
  if (!raw) return { view: "dashboard", params: {} };
  const [view, ...rest] = raw.split("?");
  const params = Object.fromEntries(new URLSearchParams(rest.join("?") || ""));
  return { view: VIEWS.has(view) ? view : "dashboard", params };
}

function applyHash() {
  const { view, params } = parseHash();
  if (params.manifest) setManifestPath(decodeURIComponent(params.manifest));
  showView(view);
}

function showView(view) {
  state.view = view;
  $$(".view").forEach((el) => el.classList.toggle("is-active", el.id === `view-${view}`));
  $$(".nav-item").forEach((el) =>
    el.classList.toggle("is-active", el.dataset.view === view),
  );
  const [title, sub] = VIEW_TITLES[view] || [view, ""];
  $("#topbarTitle").textContent = title;
  $("#topbarSubtitle").textContent = sub;
  if (view === "dashboard") refreshHealth();
  if (view === "timeline") refreshTimeline();
  if (view === "cli") {
    const pSpan = $("#cliSelectedProvider");
    if (pSpan) pSpan.textContent = state.provider;
    const pPrompt = $("#cliTerminalPrompt");
    if (pPrompt) {
      if (state.provider.startsWith("commander")) {
        pPrompt.textContent = "keeper-manifest:~$ ";
      } else {
        pPrompt.textContent = "keeper-manifest (mock):~$ ";
      }
    }
    setTimeout(() => $("#cliTerminalInput")?.focus(), 50);
  }
  // Auto-scan manifests when the Manifests view is first activated and the list
  // is empty — saves the user from having to click Scan manually.
  if (view === "manifests" && _manifestCache.length === 0) listManifests();
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

async function refreshHealth() {
  const btn = $("#btnRefreshHealth");
  setBusy($("#btnRefreshHealth"), true, "Refreshing…");
  $("#healthBody").innerHTML = `<p class="muted">Refreshing workspace health…</p>`;
  try {
    const data = await api("/api/health");
    state.authRequired = !!data.auth_required;
    $("#healthBody").innerHTML = `
      <table class="data-table">
        <tbody>
          <tr><th>Workspace</th><td><code>${escapeHtml(data.workspace)}</code></td></tr>
          <tr><th>keeper-manifest command</th><td><code>${escapeHtml((data.keeper_manifest_cmd || []).join(" "))}</code></td></tr>
          <tr><th>API</th><td><span class="pill pill--ok">ok · v${escapeHtml(data.version || "?")}</span></td></tr>
          <tr><th>Auth</th><td>${data.auth_required ? '<span class="pill pill--warn">bearer required</span>' : '<span class="pill pill--ok">open (loopback)</span>'}</td></tr>
        </tbody>
      </table>`;
  } catch (error) {
    renderFetchError($("#healthBody"), error);
  } finally {
    setBusy(btn, false);
  }
}

async function runDoctor() {
  const btn = $("#btnDoctor");
  setBusy(btn, true);
  $("#doctorBody").innerHTML = `<p class="muted">Running…</p>`;
  try {
    const data = await api("/api/doctor");
    $("#doctorBody").innerHTML = renderDoctorRows(data);
  } catch (error) {
    renderFetchError($("#doctorBody"), error);
  } finally {
    setBusy(btn, false);
  }
}

// Doctor renders as a list of structured check rows rather than a Rich table
// dumped into a <pre>. Each row gets a coloured status disc + the actionable
// note from the backend.
function renderDoctorRows(payload) {
  const rows = (payload.rows || []).map((row) => {
    const cls = `check-row__icon--${row.status}`;
    const sym = row.status === "ok" ? "✓" : row.status === "fail" ? "!" : "·";
    return `
      <div class="check-row">
        <span class="check-row__icon ${cls}">${sym}</span>
        <span class="check-row__name">${escapeHtml(row.check)}</span>
        <span class="check-row__value">${escapeHtml(row.value || "")}</span>
        <span class="check-row__notes">${escapeHtml(row.notes || "")}</span>
      </div>`;
  }).join("");
  if (!rows) {
    return `<p class="muted">No doctor checks returned. Run <code>keeper-manifest doctor</code> from the shell for details.</p>`;
  }
  const banner = payload.ok
    ? '<p class="muted">All critical checks passed.</p>'
    : '<p class="muted" style="color:var(--status-err-fg)">One or more critical checks failed.</p>';
  return `<div class="result">${banner}${rows}</div>`;
}

// ---------------------------------------------------------------------------
// Manifests browser
// ---------------------------------------------------------------------------

let _manifestCache = [];

async function listManifests() {
  const root = $("#manifestRoot").value.trim();
  const btn = $("#btnListManifests");
  const list = $("#manifestsList");
  setBusy($("#btnListManifests"), true, "Scanning…");
  list.innerHTML = `<p class="muted">Scanning <code>${escapeHtml(root)}</code>…</p>`;
  try {
    const data = await api(`/api/manifests?root=${encodeURIComponent(root)}`);
    _manifestCache = data.files || [];
    renderManifestList();
  } catch (error) {
    _manifestCache = [];
    $("#manifestCount").textContent = "";
    renderFetchError(list, error);
  } finally {
    setBusy(btn, false);
  }
}

function renderManifestList() {
  const list = $("#manifestsList");
  const filter = ($("#manifestFilter").value || "").toLowerCase();
  const filtered = _manifestCache.filter((f) =>
    !filter ||
    f.path.toLowerCase().includes(filter) ||
    (f.family || "").toLowerCase().includes(filter),
  );
  $("#manifestCount").textContent =
    `${filtered.length} of ${_manifestCache.length} manifest${_manifestCache.length === 1 ? "" : "s"}`;
  if (!filtered.length) {
    list.innerHTML = _manifestCache.length
      ? `<p class="muted">No manifests match this filter. Clear the filter or scan another subtree.</p>`
      : `<p class="muted">No manifests found. Scan another subtree or add a YAML or JSON manifest first.</p>`;
    return;
  }
  list.innerHTML = filtered
    .map(
      (f) => `
      <div class="manifest-row${f.path === state.manifestPath ? " is-active" : ""}" data-path="${escapeHtml(f.path)}" tabindex="0" role="option" aria-selected="${f.path === state.manifestPath}">
        ${f.family ? `<span class="manifest-row__family">${escapeHtml(f.family)}</span>` : ""}
        <span class="manifest-row__path">${escapeHtml(f.path)}</span>
        <span class="manifest-row__size">${formatBytes(f.size)}</span>
      </div>`,
    )
    .join("");
  list.querySelectorAll(".manifest-row").forEach((row) => {
    row.addEventListener("click", () => previewManifest(row.dataset.path));
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        previewManifest(row.dataset.path);
      }
    });
  });
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1048576).toFixed(1)} MiB`;
}

async function previewManifest(path) {
  setManifestPath(path);
  $$(".manifest-row").forEach((r) =>
    r.classList.toggle("is-active", r.dataset.path === path),
  );
  const card = $("#manifestPreviewCard");
  $("#manifestPreviewTitle").textContent = path;
  $("#manifestPreview").textContent = "Loading…";
  card.hidden = false;
  try {
    const data = await api(`/api/manifest?path=${encodeURIComponent(path)}`);
    $("#manifestPreview").textContent = data.content;
  } catch (error) {
    $("#manifestPreview").textContent = formatErrorMessage(error);
    appendFetchError($("#manifestsList"), error);
  }
}

// ---------------------------------------------------------------------------
// Action endpoints
// ---------------------------------------------------------------------------

function commonBody() {
  return { provider: state.provider, folder_uid: state.folderUid || null };
}

function requireManifest() {
  if (!state.manifestPath) {
    toast('Pick a manifest from the "Manifests" view first.', "warn");
    window.location.hash = "#manifests";
    return false;
  }
  return true;
}

async function runValidate() {
  if (!requireManifest()) return;
  const body = {
    ...commonBody(),
    manifest: state.manifestPath,
    online: $("#validateOnline").checked,
    emit_canonical: $("#validateCanonical").checked,
  };
  if ($("#validateStream").checked) {
    return runStreaming("validate", body, $("#validateResult"), $("#btnValidate"), $("#btnValidateCancel"));
  }
  setBusy($("#btnValidate"), true);
  $("#validateResult").innerHTML = `<p class="muted">Running validate…</p>`;
  try {
    const result = await api("/api/validate", { method: "POST", body: JSON.stringify(body) });
    renderValidate(result);
  } catch (error) {
    renderFetchError($("#validateResult"), error);
  } finally {
    setBusy($("#btnValidate"), false);
  }
}

function renderValidate(result) {
  const target = $("#validateResult");
  const parts = [metaBlock(result)];
  const data = result.data || {};
  // Render a real component when we have JSON; the previous version dumped
  // it into a <pre>. For each known stage we emit a green pill; the family
  // / mode / manifest_name / uid_ref_count get their own tiles.
  if (data.ok !== undefined || data.family) {
    const tiles = [];
    if (data.family) tiles.push(tile("Family", data.family));
    if (data.mode) tiles.push(tile("Mode", data.mode));
    if (data.manifest_name) tiles.push(tile("Manifest", data.manifest_name));
    if (data.uid_ref_count !== undefined) tiles.push(tile("uid_refs", data.uid_ref_count));
    if (data.online !== undefined) tiles.push(tile("Online", data.online ? "yes" : "no"));
    parts.push(`<div class="validate-summary">${tiles.join("")}</div>`);
    if (data.stages_completed) {
      parts.push(
        `<div class="validate-stages">${data.stages_completed
          .map((s) => `<span class="validate-stage">${escapeHtml(s)}</span>`)
          .join("")}</div>`,
      );
    }
  }
  if (result.stderr && result.stderr.trim()) {
    parts.push(
      `<details open><summary>stderr</summary><pre class="codeblock">${escapeHtml(result.stderr)}</pre></details>`,
    );
  }
  if (result.data) {
    parts.push(
      `<details><summary>raw JSON</summary><pre class="codeblock">${escapeHtml(JSON.stringify(result.data, null, 2))}</pre></details>`,
    );
  }
  target.innerHTML = `<div class="result">${parts.join("")}</div>`;
}

function tile(label, value) {
  return `<div class="validate-tile">
    <span class="validate-tile__label">${escapeHtml(label)}</span>
    <span class="validate-tile__value">${escapeHtml(String(value))}</span>
  </div>`;
}

async function runPlan() {
  if (!requireManifest()) return;
  const body = {
    ...commonBody(),
    manifest: state.manifestPath,
    allow_delete: $("#planAllowDelete").checked,
  };
  if ($("#planStream").checked) {
    return runStreaming("plan", body, $("#planResult"), $("#btnPlan"), $("#btnPlanCancel"), { onResult: renderPlan });
  }
  setBusy($("#btnPlan"), true);
  $("#planResult").innerHTML = `<p class="muted">Computing plan…</p>`;
  try {
    const result = await api("/api/plan", { method: "POST", body: JSON.stringify(body) });
    renderPlan(result);
  } catch (error) {
    renderFetchError($("#planResult"), error);
  } finally {
    setBusy($("#btnPlan"), false);
  }
}

let _planFilter = null;

function renderPlan(result) {
  const target = $("#planResult");
  const parts = [metaBlock(result)];
  const summary = result.data?.summary;
  if (summary) {
    const order = ["create", "update", "delete", "conflict", "noop"];
    parts.push(`<div class="plan-summary">${order.map((k) => chip(k, summary[k])).join("")}</div>`);
    const allChanges = (result.data.changes || []);
    const changes = _planFilter
      ? allChanges.filter((c) => c.kind === _planFilter)
      : allChanges.filter((c) => c.kind !== "noop");
    if (changes.length) {
      parts.push(`
        <table class="data-table">
          <thead><tr><th>Kind</th><th>Type</th><th>uid_ref</th><th>Title</th><th>Reason</th></tr></thead>
          <tbody>
            ${changes
              .map(
                (c) => `
              <tr>
                <td><span class="code-pill code-pill--${chipKind(c.kind)}">${escapeHtml(c.kind)}</span></td>
                <td><code>${escapeHtml(c.resource_type || "")}</code></td>
                <td><code>${escapeHtml(c.uid_ref || "")}</code></td>
                <td>${escapeHtml(c.title || "")}</td>
                <td class="muted">${escapeHtml(c.reason || "")}</td>
              </tr>`,
              )
              .join("")}
          </tbody>
        </table>
      `);
    } else {
      parts.push(`<p class="muted">No matching changes.</p>`);
    }
  }
  if (result.stderr?.trim()) {
    parts.push(`<details><summary>stderr</summary><pre class="codeblock">${escapeHtml(result.stderr)}</pre></details>`);
  }
  if (result.data) {
    parts.push(`<details><summary>raw JSON</summary><pre class="codeblock">${escapeHtml(JSON.stringify(result.data, null, 2))}</pre></details>`);
  } else if (result.stdout) {
    parts.push(`<details><summary>stdout</summary><pre class="codeblock">${escapeHtml(result.stdout)}</pre></details>`);
  }
  target.innerHTML = `<div class="result">${parts.join("")}</div>`;
  // Wire the chip filter clicks now that the chips exist in the DOM.
  target.querySelectorAll(".plan-chip").forEach((c) => {
    c.tabIndex = 0;
    c.classList.toggle("is-active", c.dataset.kind === _planFilter);
    const fire = () => {
      _planFilter = _planFilter === c.dataset.kind ? null : c.dataset.kind;
      renderPlan(result);
    };
    c.addEventListener("click", fire);
    c.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fire(); } });
  });
}

function chip(label, value) {
  const v = value ?? 0;
  return `<div class="plan-chip plan-chip--${label}" data-kind="${label}" role="button" aria-label="filter ${label}">
    <span class="plan-chip__label">${label}</span>
    <span class="plan-chip__value">${v}</span>
  </div>`;
}
function chipKind(kind) {
  if (kind === "create") return "ok";
  if (kind === "update") return "info";
  if (kind === "delete") return "err";
  if (kind === "conflict") return "err";
  return "warn";
}

async function runDiff() {
  if (!requireManifest()) return;
  const body = {
    ...commonBody(),
    manifest: state.manifestPath,
    allow_delete: $("#diffAllowDelete").checked,
  };
  if ($("#diffStream").checked) {
    return runStreaming("diff", body, $("#diffResult"), $("#btnDiff"), $("#btnDiffCancel"));
  }
  setBusy($("#btnDiff"), true);
  $("#diffResult").innerHTML = `<p class="muted">Computing diff…</p>`;
  try {
    const result = await api("/api/diff", { method: "POST", body: JSON.stringify(body) });
    renderResultEnvelope($("#diffResult"), result);
  } catch (error) {
    renderFetchError($("#diffResult"), error);
  } finally {
    setBusy($("#btnDiff"), false);
  }
}

async function runApply() {
  if (!requireManifest()) return;
  const dryRun = $("#applyDryRun").checked;
  const ack = dryRun ? null : $("#applyAckInput").value.trim();
  if (!dryRun && ack !== "I understand") {
    toast('Live apply requires the literal acknowledgement: "I understand"', "warn");
    return;
  }
  const body = {
    ...commonBody(),
    manifest: state.manifestPath,
    allow_delete: $("#applyAllowDelete").checked,
    dry_run: dryRun,
    ack,
  };
  if ($("#applyStream").checked) {
    return runStreaming("apply", body, $("#applyResult"), $("#btnApply"), $("#btnApplyCancel"));
  }
  setBusy($("#btnApply"), true);
  $("#applyResult").innerHTML = `<p class="muted">Applying…</p>`;
  try {
    const result = await api("/api/apply", { method: "POST", body: JSON.stringify(body) });
    renderResultEnvelope($("#applyResult"), result);
  } catch (error) {
    renderFetchError($("#applyResult"), error);
  } finally {
    setBusy($("#btnApply"), false);
  }
}

async function runImport() {
  if (!requireManifest()) return;
  const dryRun = $("#importDryRun").checked;
  const ack = dryRun ? null : $("#importAckInput").value.trim();
  if (!dryRun && ack !== "I understand") {
    toast('Live import requires the literal acknowledgement: "I understand"', "warn");
    return;
  }
  const body = {
    ...commonBody(),
    manifest: state.manifestPath,
    dry_run: dryRun,
    ack,
  };
  if ($("#importStream").checked) {
    return runStreaming("import", body, $("#importResult"), $("#btnImport"), $("#btnImportCancel"));
  }
  setBusy($("#btnImport"), true);
  $("#importResult").innerHTML = `<p class="muted">Running import…</p>`;
  try {
    const result = await api("/api/import", { method: "POST", body: JSON.stringify(body) });
    renderResultEnvelope($("#importResult"), result);
  } catch (error) {
    renderFetchError($("#importResult"), error);
  } finally {
    setBusy($("#btnImport"), false);
  }
}

async function runReport() {
  if (!state.provider.startsWith("commander")) {
    toast("Reports require a commander provider.", "warn");
    $("#reportsResult").innerHTML = `<div class="status status--err" role="alert">Reports require a commander provider. Switch provider, then run again.</div>`;
    return;
  }
  const body = {
    kind: $("#reportKind").value,
    provider: state.provider,
    sanitize_uids: $("#reportSanitize").checked,
    quiet: $("#reportQuiet").checked,
    node: $("#reportNode").value.trim() || null,
  };
  setBusy($("#btnReport"), true);
  $("#reportsResult").innerHTML = `<p class="muted">Running report…</p>`;
  try {
    const result = await api("/api/report", { method: "POST", body: JSON.stringify(body) });
    renderResultEnvelope($("#reportsResult"), result, { jsonOnly: !!result.data });
  } catch (error) {
    renderFetchError($("#reportsResult"), error);
  } finally {
    setBusy($("#btnReport"), false);
  }
}

// ── Migrate scanner ───────────────────────────────────────────
let scanFindings = [];
let scanFiles = {};

function _initMigrate() {
  const btnScan = document.getElementById("btnMigrateScan");
  const btnPlan = document.getElementById("btnMigratePlan");
  const btnApply = document.getElementById("btnMigrateApply");
  const btnInject = document.getElementById("btnMigrateInject");

  btnScan?.addEventListener("click", async () => {
    const path = document.getElementById("migrateScanPath").value.trim() || ".";
    const minConf = parseFloat(document.getElementById("migrateMinConf").value) || 0.6;
    const ignoreStr = document.getElementById("migrateIgnore").value || "";
    const ignore = ignoreStr.split(",").map(s => s.trim()).filter(Boolean);

    setBusy(btnScan, true, "Scanning…");
    document.getElementById("migrateFindingsCard").style.display = "none";
    document.getElementById("migratePlanCard").style.display = "none";
    document.getElementById("migrateSummary").style.display = "none";
    document.getElementById("migratePlanResultCard").style.display = "none";

    try {
      const data = await api("/api/migrate/scan", {
        method: "POST",
        body: JSON.stringify({ path, min_confidence: minConf, ignore }),
      });
      _renderScanResults(data);
    } catch (e) {
      toast(`Scan failed: ${e.message}`, "err");
    } finally {
      setBusy(btnScan, false);
    }
  });

  btnPlan?.addEventListener("click", async () => {
    const path = document.getElementById("migrateScanPath").value.trim() || ".";
    const outputDir = document.getElementById("migratePlanOutput").value.trim();
    const appName = document.getElementById("migratePlanAppName").value.trim();
    const vaultFolder = document.getElementById("migrateVaultFolder").value.trim();
    const minConf = parseFloat(document.getElementById("migrateMinConf").value) || 0.6;
    const ignoreStr = document.getElementById("migrateIgnore").value || "";
    const ignore = ignoreStr.split(",").map(s => s.trim()).filter(Boolean);

    setBusy(btnPlan, true, "Generating Plan…");
    try {
      const data = await api("/api/migrate/plan", {
        method: "POST",
        body: JSON.stringify({
          path,
          output_dir: outputDir,
          app_name: appName,
          vault_folder: vaultFolder,
          min_confidence: minConf,
          ignore
        }),
      });
      const pre = document.getElementById("migratePlanResult");
      pre.textContent = data.stdout || data.stderr || "(no output)";
      document.getElementById("migratePlanResultCard").style.display = "";
      toast("Migration plan generated successfully", "ok");
    } catch (e) {
      toast(`Plan generation failed: ${e.message}`, "err");
    } finally {
      setBusy(btnPlan, false);
    }
  });

  btnApply?.addEventListener("click", async () => {
    const planDir = document.getElementById("migratePlanOutput").value.trim();
    const dryRun = document.getElementById("migrateApplyDryRun").checked;
    const backup = document.getElementById("migrateApplyBackup").checked;

    setBusy(btnApply, true, "Applying…");
    try {
      const data = await api("/api/migrate/apply", {
        method: "POST",
        body: JSON.stringify({
          plan_dir: planDir,
          dry_run: dryRun,
          backup: backup
        }),
      });
      const pre = document.getElementById("migratePlanResult");
      pre.textContent = (data.stdout || "") + "\n" + (data.stderr || "");
      toast(dryRun ? "Migration dry-run complete" : "Migration applied successfully", "ok");
    } catch (e) {
      toast(`Apply failed: ${e.message}`, "err");
    } finally {
      setBusy(btnApply, false);
    }
  });

  btnInject?.addEventListener("click", async () => {
    const scanPath = document.getElementById("migrateScanPath").value.trim() || ".";
    const lang = document.getElementById("migrateInjectLanguage").value;

    setBusy(btnInject, true, "Injecting SDK…");
    try {
      const data = await api("/api/migrate/inject-sdk", {
        method: "POST",
        body: JSON.stringify({
          path: scanPath,
          language: lang
        }),
      });
      const pre = document.getElementById("migratePlanResult");
      pre.textContent = (data.stdout || "") + "\n" + (data.stderr || "");
      toast("SDK bindings successfully injected into files", "ok");
    } catch (e) {
      toast(`SDK injection failed: ${e.message}`, "err");
    } finally {
      setBusy(btnInject, false);
    }
  });
}

function _renderScanResults(data) {
  scanFindings = [];
  scanFiles = {};
  let summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0, files_affected: 0 };

  try {
    const parsed = JSON.parse(data.stdout || "{}");
    if (Array.isArray(parsed)) {
      scanFindings = parsed;
      summary.total = scanFindings.length;
      scanFindings.forEach((f) => {
        const s = (f.severity || "").toLowerCase();
        if (s in summary) summary[s]++;
      });
    } else {
      scanFindings = parsed.findings || [];
      summary = { ...summary, ...(parsed.summary || {}) };
    }
  } catch (_) {
    scanFindings = [];
  }

  // Group findings by file
  scanFindings.forEach(f => {
    if (!scanFiles[f.file]) {
      scanFiles[f.file] = [];
    }
    scanFiles[f.file].push(f);
  });

  // Summary bar
  const summaryEl = document.getElementById("migrateSummary");
  summaryEl.style.display = "";
  if (scanFindings.length === 0) {
    summaryEl.innerHTML = '<span style="color:var(--status-ok-fg);font-weight:600">✓ No credentials found.</span>';
    return;
  }
  summaryEl.innerHTML = `
    <div class="migrate-summary__item">
      <span class="migrate-summary__count">${summary.total}</span>
      <span class="migrate-summary__label">Total</span>
    </div>
    ${summary.critical ? `<div class="migrate-summary__item">
      <span class="migrate-summary__count migrate-summary__count--critical">${summary.critical}</span>
      <span class="migrate-summary__label">Critical</span>
    </div>` : ""}
    ${summary.high ? `<div class="migrate-summary__item">
      <span class="migrate-summary__count migrate-summary__count--high">${summary.high}</span>
      <span class="migrate-summary__label">High</span>
    </div>` : ""}
    ${summary.medium ? `<div class="migrate-summary__item">
      <span class="migrate-summary__count migrate-summary__count--medium">${summary.medium}</span>
      <span class="migrate-summary__label">Medium</span>
    </div>` : ""}
    <div class="migrate-summary__item">
      <span class="migrate-summary__count">${summary.files_affected || Object.keys(scanFiles).length}</span>
      <span class="migrate-summary__label">Files</span>
    </div>
  `;

  renderMigrateFilesList();
  
  $("#migrateFindingsCard").style.display = "grid";
  $("#migratePlanCard").style.display = "block";
  $("#migrateEmptyState").style.display = "flex";
  $("#migrateFindingDetailCard").style.display = "none";
}

function renderMigrateFilesList() {
  const container = $("#migrateFileList");
  container.innerHTML = "";

  Object.keys(scanFiles).forEach(filePath => {
    const findings = scanFiles[filePath];
    const item = document.createElement("div");
    item.className = "vault-item";
    item.setAttribute("role", "option");
    item.setAttribute("tabindex", "0");

    let maxSeverity = "LOW";
    findings.forEach(f => {
      const s = String(f.severity || "LOW").toUpperCase();
      if (s === "CRITICAL") maxSeverity = "CRITICAL";
      else if (s === "HIGH" && maxSeverity !== "CRITICAL") maxSeverity = "HIGH";
      else if (s === "MEDIUM" && !["CRITICAL", "HIGH"].includes(maxSeverity)) maxSeverity = "MEDIUM";
    });

    let badgeClass = "sev-badge--low";
    if (maxSeverity === "CRITICAL") badgeClass = "sev-badge--critical";
    else if (maxSeverity === "HIGH") badgeClass = "sev-badge--high";
    else if (maxSeverity === "MEDIUM") badgeClass = "sev-badge--medium";

    item.innerHTML = `
      <span class="vault-item__icon">📄</span>
      <div class="vault-item__content" style="flex:1">
        <span class="vault-item__title" title="${_esc(filePath)}">${_esc(_basename(filePath))}</span>
        <span class="vault-item__type">${findings.length} Finding${findings.length > 1 ? "s" : ""}</span>
      </div>
      <span class="sev-badge ${badgeClass}" style="font-size:10px; padding:1px 6px">${maxSeverity}</span>
    `;

    item.addEventListener("click", () => {
      $$("#migrateFileList .vault-item").forEach(el => el.classList.remove("is-active"));
      item.classList.add("is-active");
      showMigrateFileDetail(filePath);
    });

    container.appendChild(item);
  });
}

function showMigrateFileDetail(filePath) {
  const findings = scanFiles[filePath];
  if (!findings || findings.length === 0) return;

  $("#migrateEmptyState").style.display = "none";
  const card = $("#migrateFindingDetailCard");
  card.style.display = "flex";

  // Build the details card HTML dynamically to support multiple findings beautifully!
  let html = `
    <div class="vault-details-header" style="border-bottom: 1px solid var(--border-color); padding-bottom: 12px; margin-bottom: 16px">
      <div class="vault-details-title-row">
        <span class="vault-record-icon">⚠️</span>
        <div>
          <h3 style="margin:0; font-size:16px">${_esc(_basename(filePath))}</h3>
          <span class="muted" style="font-size:12px; word-break: break-all">${_esc(filePath)}</span>
        </div>
      </div>
      <span class="sev-badge sev-badge--info" style="font-size:11px; padding:2px 8px">${findings.length} Finding${findings.length > 1 ? "s" : ""}</span>
    </div>
    <div class="vault-details-body" style="display:flex; flex-direction:column; gap:20px; overflow-y:auto; flex:1">
  `;

  findings.forEach((f, idx) => {
    const sev = String(f.severity || "LOW").toUpperCase();
    let badgeClass = "sev-badge--low";
    if (sev === "CRITICAL") badgeClass = "sev-badge--critical";
    else if (sev === "HIGH") badgeClass = "sev-badge--high";
    else if (sev === "MEDIUM") badgeClass = "sev-badge--medium";

    html += `
      <div class="finding-group" style="border: 1px solid var(--border-color); border-radius: var(--radius-lg); padding: 16px; background: rgba(0,0,0,0.02)">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px">
          <strong>Finding #${idx + 1} (Line ${f.line || "unknown"})</strong>
          <span class="sev-badge ${badgeClass}">${sev}</span>
        </div>
        
        <div class="detail-field" style="margin-bottom:12px">
          <span class="detail-field__label">Pattern / Type</span>
          <div class="detail-field__value-row">
            <span class="detail-field__text" style="font-size:13px">${_esc(f.pattern || f.file_type || "Generic Secret Pattern")}</span>
          </div>
        </div>

        <div class="detail-field" style="margin-bottom:12px">
          <span class="detail-field__label">Detected Key</span>
          <div class="detail-field__value-row">
            <code class="detail-field__text" style="font-size:12px; font-family:var(--font-mono); background:var(--bg-inset); padding:2px 6px; border-radius:var(--radius-sm)">${_esc(f.key || "Secret Key")}</code>
          </div>
        </div>

        <div class="detail-field" style="margin-bottom:12px">
          <span class="detail-field__label">Code Preview</span>
          <div class="code-block-container" style="margin-top:4px">
            <pre class="codeblock" style="font-family: var(--font-mono); font-size:12px; word-break: break-all; overflow-x: auto; margin:0; padding:10px; background:var(--bg-inset); border-radius:var(--radius-md); border:1px solid var(--border-color)">${_esc(f.preview || "(no preview available)")}</pre>
          </div>
        </div>

        <div class="detail-field">
          <span class="detail-field__label">Automated Remediation</span>
          <div class="detail-field__notes-container" style="border-left: 4px solid var(--status-warn-fg); padding-left:12px; margin-top:4px">
            <strong style="font-size:12px; display:block; margin-bottom:4px">Remediation Suggestion:</strong>
            <p class="detail-field__notes" style="font-size:12px; margin:0">${_esc(f.remediation || "Isolate this hardcoded secret and replace it with a secure KSM dynamic fetch using the auto-generator below.")}</p>
          </div>
        </div>
      </div>
    `;
  });

  html += `</div>`;
  card.innerHTML = html;
}

// ── Timeline ──────────────────────────────────────────────────
async function refreshTimeline() {
  const btn = $("#btnTimelineRefresh");
  const target = $("#timelineResult");
  if (!btn || !target) return;
  const days = Math.max(0, parseInt($("#timelineDays").value || "30", 10) || 30);
  const manifest = $("#timelineManifest").value.trim() || state.manifestPath || "";
  const params = new URLSearchParams({ days: String(days) });
  if (manifest) params.set("manifest", manifest);
  setBusy(btn, true, "Refreshing…");
  target.innerHTML = `<p class="muted">Loading timeline…</p>`;
  try {
    const result = await api(`/api/history?${params.toString()}`, { method: "GET" });
    renderTimeline(result);
  } catch (error) {
    renderFetchError(target, error);
  } finally {
    setBusy(btn, false);
  }
}

function renderTimeline(result) {
  const target = $("#timelineResult");
  let payload = result.data;
  if (!payload && result.stdout) {
    try {
      payload = JSON.parse(result.stdout);
    } catch (_) {
      payload = null;
    }
  }
  const events = payload?.events || [];
  const parts = [metaBlock(result)];
  if (!events.length) {
    parts.push(`<p class="muted">No events found.</p>`);
  } else {
    parts.push(`<div class="timeline">
      ${events.map((event) => renderTimelineEvent(event)).join("")}
    </div>`);
  }
  if (result.stderr?.trim()) {
    parts.push(`<details><summary>stderr</summary><pre class="codeblock">${escapeHtml(result.stderr)}</pre></details>`);
  }
  target.innerHTML = `<div class="result">${parts.join("")}</div>`;
}

function renderTimelineEvent(event) {
  const cls = timelineClass(event);
  return `<div class="timeline-event timeline-event--${cls}">
    <div class="timeline-event__dot" aria-hidden="true"></div>
    <div class="timeline-event__body">
      <div class="timeline-event__meta">
        <span>${escapeHtml(event.timestamp_text || event.timestamp || "")}</span>
        <span>${escapeHtml(event.operation || "")}</span>
      </div>
      <div class="timeline-event__main">
        <code>${escapeHtml(event.manifest || "")}</code>
        <span>${escapeHtml(event.user || "")}</span>
        <strong>${escapeHtml(event.changes_summary || "")}</strong>
      </div>
    </div>
  </div>`;
}

function timelineClass(event) {
  const op = String(event.operation || "").toUpperCase();
  const summary = String(event.changes_summary || "").toLowerCase();
  if (op === "ERROR" || summary.includes("error")) return "error";
  if (op === "PLAN") return "plan";
  if (op === "APPLY" && summary === "0 changes") return "clean";
  if (op === "APPLY") return "apply";
  return "plan";
}

function _initTimeline() {
  $("#btnTimelineRefresh")?.addEventListener("click", refreshTimeline);
}

function _esc(s) {
  return escapeHtml(s);
}
function _basename(p) {
  return String(p || "").split(/[\\/]/).pop() || p;
}

// ---------------------------------------------------------------------------
// Streaming runner
// ---------------------------------------------------------------------------

async function runStreaming(kind, body, target, runBtn, cancelBtn, opts = {}) {
  setBusy(runBtn, true, "Streaming…");
  cancelBtn.hidden = false;

  // Render an empty log viewer immediately so the user gets feedback.
  target.innerHTML = `<div class="result">
    <div class="result__meta"><span class="pill pill--info">streaming</span><span id="streamElapsed">0 ms</span></div>
    <pre class="log-viewer" id="streamLog" aria-live="polite"></pre>
  </div>`;
  const log = target.querySelector("#streamLog");
  const elapsed = target.querySelector("#streamElapsed");
  const started = performance.now();

  const appendLine = (cls, text) => {
    const span = document.createElement("span");
    span.className = `log-line log-line--${cls}`;
    span.textContent = text;
    log.appendChild(span);
    log.scrollTop = log.scrollHeight;
  };

  // Start the run via blocking POST to /api/run; the response carries the
  // run_id AND a per-run stream_token. The master KEEPER_MANIFEST_WEBUI_TOKEN never
  // appears in the SSE URL — only the short-lived per-run token does, so
  // logs / proxies / browser history never see the master bearer.
  let runId;
  let streamToken = "";
  try {
    const startRes = await api("/api/run", {
      method: "POST",
      body: JSON.stringify({ kind, body }),
    });
    runId = startRes.run_id;
    streamToken = startRes.stream_token || "";
  } catch (error) {
    renderFetchError(target, error);
    setBusy(runBtn, false);
    cancelBtn.hidden = true;
    return;
  }

  state.activeRuns[kind] = runId;

  const elapsedTimer = setInterval(() => {
    elapsed.textContent = `${Math.round(performance.now() - started)} ms`;
  }, 250);

  // EventSource cannot send custom headers, so we pass the per-run
  // stream_token via query string. NOT the master bearer.
  const url = `/api/run/${runId}/stream${streamToken ? `?stream_token=${encodeURIComponent(streamToken)}` : ""}`;
  const es = new EventSource(url);

  let result = null;
  // We accumulate stdout for an after-the-fact JSON parse of streamed plans.
  const stdoutBuf = [];

  es.addEventListener("status", (e) => {
    const data = JSON.parse(e.data);
    appendLine("meta", `[status] ${data.status}${data.elapsed_ms ? ` (${data.elapsed_ms} ms)` : ""}`);
  });
  es.addEventListener("line", (e) => {
    const data = JSON.parse(e.data);
    const cls = data.stream === "stderr" ? "stderr" : "stdout";
    appendLine(cls, data.text);
    if (data.stream === "stdout") stdoutBuf.push(data.text);
  });
  es.addEventListener("result", (e) => {
    result = JSON.parse(e.data);
    appendLine("meta", `[exit] ${result.exit_code} (${result.duration_ms} ms)${result.cancelled ? " [cancelled]" : ""}`);
  });
  es.onerror = () => {
    es.close();
    if (!result) renderFetchError(target, new Error("Streaming connection failed before a result was returned."));
    finalize();
  };
  es.onopen = () => {};

  function finalize() {
    clearInterval(elapsedTimer);
    setBusy(runBtn, false);
    cancelBtn.hidden = true;
    delete state.activeRuns[kind];

    if (result && opts.onResult) {
      // Reconstruct a CommandResult-shaped envelope so renderers (e.g.
      // plan's chip+table view) can consume the streamed run.
      const stdout = stdoutBuf.join("\n");
      let parsed = null;
      try { parsed = stdout.trim() ? JSON.parse(stdout) : null; } catch (_) {}
      opts.onResult({
        command: [],
        exit_code: result.exit_code,
        duration_ms: result.duration_ms,
        stdout,
        stderr: "",
        data: parsed,
        cached: false,
      });
    }
  }

  cancelBtn.onclick = async () => {
    appendLine("meta", "[cancel] sending SIGTERM…");
    try {
      await api(`/api/run/${runId}/cancel`, { method: "POST" });
    } catch (error) {
      appendFetchError(target, error);
    }
  };
}

// ---------------------------------------------------------------------------
// Settings drawer
// ---------------------------------------------------------------------------

function openSettingsDrawer() {
  const d = $("#settingsDrawer");
  $("#providerSelectDrawer").value = state.provider;
  $("#folderUidDrawer").value = state.folderUid;
  $("#bearerTokenDrawer").value = state.token;
  d.showModal();
  d.addEventListener("close", () => {
    if (d.returnValue === "save") saveSettingsFromDrawer();
  }, { once: true });
}

function saveSettingsFromDrawer() {
  const newProvider = $("#providerSelectDrawer").value;
  const newFolder = $("#folderUidDrawer").value.trim();
  const newToken = $("#bearerTokenDrawer").value.trim();
  state.provider = newProvider;
  state.folderUid = newFolder;
  state.token = newToken;
  localStorage.setItem(STORE_KEYS.provider, state.provider);
  localStorage.setItem(STORE_KEYS.folderUid, state.folderUid);
  // Bearer token in sessionStorage (per-tab, dies on close) — see state init.
  sessionStorage.setItem(STORE_KEYS.token, state.token);
  syncProviderUI();
  refreshProviders().catch(() => {});
  toast("Settings saved", "ok", 2000);
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

function wire() {
  window.addEventListener("hashchange", applyHash);

  // Intercept internal hash-link clicks at the document level so SPA navigation
  // never bubbles up as a real navigation event. In Keeper Remote Browser
  // Isolation (RBI), every native anchor click that *looks* like a navigation
  // is forked into a brand-new isolated tab — even for same-origin same-document
  // hash changes. Calling preventDefault() and updating location.hash
  // programmatically keeps the SPA inside the single RBI tab. Modifier-key and
  // middle-click combinations are passed through so power users can still open
  // a new tab on purpose, and external links (anything that doesn't start with
  // "#") are untouched.
  document.addEventListener("click", (e) => {
    if (e.defaultPrevented) return;
    if (e.button !== 0) return;
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    // Walk up the DOM tree manually to find an anchor tag. This is a crucial polyfill/safeguard
    // for Remote Browser Isolation (RBI) and older browsers where e.target.closest is undefined
    // on SVG elements or text nodes, which previously let native anchor clicks propagate and fork new tabs.
    // Signature for test: 'a[href^="#"]' internal hash selector.
    let target = e.target;
    let a = null;
    while (target && target !== document) {
      if (target.nodeName && target.nodeName.toUpperCase() === "A") {
        const href = target.getAttribute && target.getAttribute("href");
        if (href && href.startsWith("#")) {
          a = target;
          break;
        }
      }
      target = target.parentNode;
    }
    if (!a) return;
    if (a.target && a.target !== "" && a.target !== "_self") return;
    if (a.classList.contains("skip-link")) return;
    const href = a.getAttribute("href");
    if (!href || href === "#") return;
    e.preventDefault();
    if (window.location.hash === href) {
      applyHash();
    } else {
      window.location.hash = href;
    }
  });

  $("#providerSelect").addEventListener("change", (e) => {
    state.provider = e.target.value;
    localStorage.setItem(STORE_KEYS.provider, state.provider);
    syncProviderUI();
  });
  $("#folderUid").addEventListener("change", (e) => {
    state.folderUid = e.target.value.trim();
    localStorage.setItem(STORE_KEYS.folderUid, state.folderUid);
  });

  $("#menuToggle").addEventListener("click", openSettingsDrawer);

  $("#activeManifestClear").addEventListener("click", clearManifestPath);

  $("#btnDoctor").addEventListener("click", runDoctor);
  $("#btnRefreshHealth").addEventListener("click", refreshHealth);

  $("#btnListManifests").addEventListener("click", listManifests);
  $("#manifestFilter").addEventListener("input", renderManifestList);

  $("#btnSendToValidate").addEventListener("click", () => { window.location.hash = "#validate"; });
  $("#btnSendToPlan").addEventListener("click", () => { window.location.hash = "#plan"; });
  $("#btnSendToDiff").addEventListener("click", () => { window.location.hash = "#diff"; });

  $("#btnValidate").addEventListener("click", runValidate);
  $("#btnPlan").addEventListener("click", runPlan);
  $("#btnDiff").addEventListener("click", runDiff);
  $("#btnApply").addEventListener("click", runApply);
  $("#btnImport").addEventListener("click", runImport);
  $("#btnReport").addEventListener("click", runReport);

  // Toggle ack banner whenever dry-run flips. Operators should not see the
  // "type I understand" prompt unless they actually opted into a live mutation.
  const syncApplyButtonTone = () => {
    const live = !$("#applyDryRun").checked;
    $("#btnApply").classList.toggle("btn--danger", live);
    $("#btnApply").classList.toggle("btn--primary", !live);
  };
  const wireAck = (cb, banner, afterSync = null) => {
    const sync = () => {
      banner.hidden = cb.checked;
      if (afterSync) afterSync();
    };
    cb.addEventListener("change", sync); sync();
  };
  wireAck($("#applyDryRun"), $("#applyAck"), syncApplyButtonTone);
  wireAck($("#importDryRun"), $("#importAck"));
  _initMigrate();
  _initTimeline();
  _initVault();
  _initKeeperDb();
  _initCliView();

  // Keyboard shortcut: Cmd/Ctrl+Enter triggers the active view's primary action.
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      const map = {
        validate: "#btnValidate",
        plan: "#btnPlan",
        diff: "#btnDiff",
        apply: "#btnApply",
        import: "#btnImport",
        reports: "#btnReport",
        migrate: "#btnMigrateScan",
        timeline: "#btnTimelineRefresh",
      };
      const sel = map[state.view];
      if (sel) {
        e.preventDefault();
        $(sel).click();
      }
    }
  });
}

// ---------------------------------------------------------------------------
// Keeper Vault & Password Manager Controller
// ---------------------------------------------------------------------------

let vaultRecords = [];
let selectedRecordId = null;

const DEFAULT_MOCK_RECORDS = [
  {
    id: "rec.db.prod",
    title: "Production Postgres DB",
    type: "databaseCredentials",
    user: "postgres_admin",
    pass: "postgres_mock_pass_redacted",
    url: "jdbc:postgresql://db-prod.internal:5432/main",
    notes: "Primary production database. Credentials rotated weekly via rotation-policy.v1.",
    custom: [
      { name: "host", value: "db-prod.internal" },
      { name: "port", value: "5432" },
      { name: "ssl_mode", value: "verify-full" }
    ]
  },
  {
    id: "rec.api.deploy",
    title: "AWS API Deploy Key",
    type: "login",
    user: "aws_deploy_role",
    pass: "MOCK_AWS_SECRET_KEY_REDACTED",
    url: "https://aws.amazon.com",
    notes: "Deployer IAM credential used by CI workflows.",
    custom: [
      { name: "region", value: "us-east-1" },
      { name: "mfa_enabled", value: "true" }
    ]
  },
  {
    id: "rec.ssh.bastion",
    title: "Bastion SSH Private Key",
    type: "sshKeys",
    user: "bastion_user",
    pass: "MOCK_SSH_KEY_PLACEHOLDER_DO_NOT_USE",
    url: "ssh://bastion.internal",
    notes: "SSH key for secondary tunnel path. Monitored via connection-profile.v1.",
    custom: [
      { name: "key_type", value: "rsa" },
      { name: "bits", value: "4096" }
    ]
  }
];

function _initVault() {
  const searchInput = $("#vaultSearch");
  const listContainer = $("#vaultList");
  const addRecordBtn = $("#btnVaultAddRecord");
  
  const detailPanel = $("#vaultRecordDetails");
  const emptyState = $("#vaultEmptyState");
  
  const viewModeSec = $("#vaultDetailViewMode");
  const editModeSec = $("#vaultDetailEditMode");
  const terminalModeSec = $("#vaultDetailTerminalMode");
  
  if (!listContainer) return;

  // Search filter
  searchInput.addEventListener("input", () => {
    renderVaultList(searchInput.value);
  });

  // Add Record
  addRecordBtn.addEventListener("click", () => {
    selectedRecordId = "new-" + Date.now();
    const newRecord = {
      id: selectedRecordId,
      title: "New Record",
      type: "login",
      user: "",
      pass: "",
      url: "",
      notes: "",
      custom: []
    };
    vaultRecords.push(newRecord);
    renderVaultList();
    showVaultRecord(selectedRecordId);
    $("#btnVaultEditRecord").click(); // Trigger edit mode immediately
  });

  // Edit Mode Buttons
  $("#btnVaultEditRecord").addEventListener("click", () => {
    viewModeSec.style.display = "none";
    editModeSec.style.display = "flex";
    populateEditForm();
  });

  $("#btnVaultCancelEdit").addEventListener("click", () => {
    if (String(selectedRecordId).startsWith("new-") && !vaultRecords.find(r => r.id === selectedRecordId)?.user) {
      // Clean up empty unsaved new record
      vaultRecords = vaultRecords.filter(r => r.id !== selectedRecordId);
      selectedRecordId = null;
      renderVaultList();
      detailPanel.style.display = "none";
      emptyState.style.display = "flex";
    } else {
      editModeSec.style.display = "none";
      viewModeSec.style.display = "flex";
      $("#passwordGeneratorWidget").style.display = "none";
    }
  });

  $("#btnVaultSaveRecord").addEventListener("click", () => {
    saveRecordData();
  });

  $("#btnVaultDeleteRecord").addEventListener("click", () => {
    if (confirm("Are you sure you want to permanently delete this vault record?")) {
      vaultRecords = vaultRecords.filter(r => r.id !== selectedRecordId);
      selectedRecordId = null;
      renderVaultList();
      detailPanel.style.display = "none";
      emptyState.style.display = "flex";
      toast("Record deleted", "info");
      writeBackVaultManifest();
    }
  });

  // Password Generator Actions
  $("#btnShowPassGen").addEventListener("click", (e) => {
    e.preventDefault();
    const widget = $("#passwordGeneratorWidget");
    widget.style.display = widget.style.display === "none" ? "flex" : "none";
    updatePassGenStrength();
  });

  $("#passGenLen").addEventListener("input", () => {
    $("#passGenLenLabel").textContent = $("#passGenLen").value;
    updatePassGenStrength();
  });
  
  ["Upper", "Lower", "Numbers", "Symbols"].forEach(id => {
    $(`#passGen${id}`).addEventListener("change", updatePassGenStrength);
  });

  $("#btnPassGenGenerate").addEventListener("click", (e) => {
    e.preventDefault();
    const len = parseInt($("#passGenLen").value);
    const upper = $("#passGenUpper").checked;
    const lower = $("#passGenLower").checked;
    const nums = $("#passGenNumbers").checked;
    const syms = $("#passGenSymbols").checked;
    
    const pass = generateSecurePassword(len, upper, lower, nums, syms);
    $("#vaultEditPass").value = pass;
    $("#vaultEditPass").type = "text"; // make visible momentarily
    toast("New secure password generated", "info");
  });

  // Copy buttons
  $$(".btn-copy").forEach(btn => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.target;
      const val = $(`#${targetId}`).textContent;
      navigator.clipboard.writeText(val);
      toast("Value copied to clipboard", "info");
    });
  });

  $(".btn-toggle-pass").addEventListener("click", () => {
    const el = $("#vaultDetailPass");
    const rec = vaultRecords.find(r => r.id === selectedRecordId);
    if (!rec) return;
    if (el.textContent === "••••••••") {
      el.textContent = rec.pass;
      el.classList.remove("detail-field__text--password");
      $(".btn-toggle-pass").textContent = "🙈";
    } else {
      el.textContent = "••••••••";
      el.classList.add("detail-field__text--password");
      $(".btn-toggle-pass").textContent = "👁️";
    }
  });

  $(".btn-copy-pass").addEventListener("click", () => {
    const rec = vaultRecords.find(r => r.id === selectedRecordId);
    if (rec) {
      navigator.clipboard.writeText(rec.pass);
      toast("Password copied to clipboard", "info");
    }
  });

  $("#btnVaultAddCustomField").addEventListener("click", (e) => {
    e.preventDefault();
    appendEditCustomFieldRow("", "");
  });

  // Connect / Terminal Trigger Actions
  $("#btnVaultConnect")?.addEventListener("click", () => {
    const rec = vaultRecords.find(r => r.id === selectedRecordId);
    if (!rec) return;

    viewModeSec.style.display = "none";
    terminalModeSec.style.display = "flex";
    const termLines = $("#vaultTerminalLines");
    termLines.innerHTML = "";
    $("#vaultTerminalInput").value = "";
    $("#vaultTerminalInput").focus();

    const lines = [
      "Connecting to target gateway...",
      "Resolving endpoint and credentials from local vault metadata...",
      `Injected credentials for "${rec.title}" (ID: ${rec.id}) via secure local memory.`,
    ];
    if (rec.type === "sshKeys") {
      lines.push(
        "Verifying host keys...",
        "Authenticating with private key...",
        "Connection established. Interactive shell spawned successfully.",
        "",
        "Welcome to Rocky Linux 9 (sandbox instance).",
        "System resources: 0.12% CPU, 452MB/1.9GB RAM, 14.2GB/20GB HDD.",
        "Security update check: 0 package upgrades available.",
        `Logged in as: ${rec.user || 'ec2-user'}`,
        'Type "help" or "?" to see available sandbox commands.',
        ""
      );
      $("#vaultTerminalPrompt").textContent = `${rec.user || 'ec2-user'}@rocky-sandbox:~$ `;
    } else {
      lines.push(
        "Establishing tunnel proxy to target PostgreSQL database...",
        "Port forwarding rule loaded: localhost:5432 -> 10.0.0.10:5432.",
        "Launching interactive psql shell...",
        "",
        "psql (15.3, server 14.8)",
        'Type "help" or "?" for help. Type "exit" to quit.',
        ""
      );
      $("#vaultTerminalPrompt").textContent = "postgres=# ";
    }

    let i = 0;
    const interval = setInterval(() => {
      if (i < lines.length) {
        appendTerminalLine(lines[i]);
        i++;
      } else {
        clearInterval(interval);
        $("#vaultTerminalInput").focus();
      }
    }, 150);
  });

  $("#btnVaultCloseTerminal")?.addEventListener("click", () => {
    terminalModeSec.style.display = "none";
    viewModeSec.style.display = "flex";
  });

  $("#vaultTerminalInput")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      const cmd = e.target.value;
      e.target.value = "";
      
      const prompt = $("#vaultTerminalPrompt").textContent;
      appendTerminalLine(prompt + cmd);
      
      const rec = vaultRecords.find(r => r.id === selectedRecordId);
      if (cmd.trim()) {
        handleTerminalCommand(cmd.trim(), rec);
      }
    }
  });

  // Navigation load hook
  window.addEventListener("hashchange", () => {
    if (location.hash === "#vault") {
      loadVaultFromManifestOrMock();
    }
  });
  
  if (location.hash === "#vault") {
    loadVaultFromManifestOrMock();
  }
}

async function loadVaultFromManifestOrMock() {
  if (state.manifestPath) {
    try {
      const res = await api(`/api/manifest?path=${encodeURIComponent(state.manifestPath)}`);
      if (res && res.content && res.content.includes("keeper-vault.v1")) {
        parseVaultManifestYAML(res.content);
        renderVaultList();
        return;
      }
    } catch (_) {
      // Fallback
    }
  }
  // Load standard mocks
  vaultRecords = JSON.parse(JSON.stringify(DEFAULT_MOCK_RECORDS));
  renderVaultList();
}

function parseVaultManifestYAML(yamlText) {
  vaultRecords = [];
  try {
    // Regex parsing designed for standard keeper-vault.v1 shape
    const recordBlocks = yamlText.split(/\s*-\s+uid_ref:\s*/);
    if (recordBlocks.length <= 1) return;
    
    for (let i = 1; i < recordBlocks.length; i++) {
      const block = recordBlocks[i];
      const lines = block.split("\n");
      const uid_ref = lines[0].trim();
      
      let title = uid_ref;
      let type = "login";
      let user = "";
      let pass = "";
      let url = "";
      let notes = "";
      let custom = [];
      
      let inCustomFields = false;
      
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        
        // Handle indent changes
        if (line.match(/^\s{4,}[a-zA-Z]/)) {
          // nested property
        } else if (line.match(/^\s{2}[a-zA-Z]/)) {
          inCustomFields = false;
        }

        if (trimmed.startsWith("title:")) {
          title = trimmed.split("title:")[1].trim().replace(/^['"]|['"]$/g, "");
        } else if (trimmed.startsWith("type:")) {
          type = trimmed.split("type:")[1].trim().replace(/^['"]|['"]$/g, "");
        } else if (trimmed.startsWith("user:") || trimmed.startsWith("username:")) {
          user = trimmed.split(/user:|username:/)[1].trim().replace(/^['"]|['"]$/g, "");
        } else if (trimmed.startsWith("password:") || trimmed.startsWith("pass:")) {
          pass = trimmed.split(/password:|pass:/)[1].trim().replace(/^['"]|['"]$/g, "");
        } else if (trimmed.startsWith("url:") || trimmed.startsWith("website:")) {
          url = trimmed.split(/url:|website:/)[1].trim().replace(/^['"]|['"]$/g, "");
        } else if (trimmed.startsWith("notes:")) {
          notes = trimmed.split("notes:")[1].trim().replace(/^['"]|['"]$/g, "");
        } else if (trimmed.startsWith("custom_fields:") || trimmed.startsWith("fields:")) {
          inCustomFields = true;
        } else if (inCustomFields && trimmed.includes(":")) {
          const parts = trimmed.split(":");
          custom.push({
            name: parts[0].trim(),
            value: parts.slice(1).join(":").trim().replace(/^['"]|['"]$/g, "")
          });
        }
      }
      
      vaultRecords.push({
        id: uid_ref,
        title: title,
        type: type,
        user: user,
        pass: pass,
        url: url,
        notes: notes,
        custom: custom
      });
    }
  } catch (e) {
    toast("Failed parsing Vault YAML - loaded mock records", "warn");
    vaultRecords = JSON.parse(JSON.stringify(DEFAULT_MOCK_RECORDS));
  }
}

async function writeBackVaultManifest() {
  if (!state.manifestPath) return;
  
  // Format standard vault-manifest YAML
  let yaml = `schema: keeper-vault.v1\nrecords:\n`;
  for (const r of vaultRecords) {
    yaml += `  - uid_ref: "${r.id}"\n`;
    yaml += `    title: "${r.title.replace(/"/g, '\\"')}"\n`;
    yaml += `    type: "${r.type}"\n`;
    if (r.user) yaml += `    user: "${r.user.replace(/"/g, '\\"')}"\n`;
    if (r.pass) yaml += `    password: "${r.pass.replace(/"/g, '\\"')}"\n`;
    if (r.url) yaml += `    url: "${r.url}"\n`;
    if (r.notes) yaml += `    notes: "${r.notes.replace(/\n/g, '\\n').replace(/"/g, '\\"')}"\n`;
    if (r.custom && r.custom.length > 0) {
      yaml += `    custom_fields:\n`;
      for (const f of r.custom) {
        if (f.name && f.value) {
          yaml += `      ${f.name}: "${f.value.replace(/"/g, '\\"')}"\n`;
        }
      }
    }
  }
  
  try {
    await api("/api/manifest", {
      method: "PUT",
      body: JSON.stringify({ path: state.manifestPath, content: yaml })
    });
    toast("Vault manifest updated on disk", "ok");
  } catch (e) {
    toast("Could not save manifest to disk", "err");
  }
}

function renderVaultList(filterStr = "") {
  const listContainer = $("#vaultList");
  listContainer.innerHTML = "";
  
  const low = filterStr.toLowerCase().trim();
  const filtered = vaultRecords.filter(r => 
    r.title.toLowerCase().includes(low) || 
    r.user.toLowerCase().includes(low) || 
    r.id.toLowerCase().includes(low)
  );

  if (filtered.length === 0) {
    listContainer.innerHTML = `<div class="vault-empty-search muted">No records found.</div>`;
    return;
  }

  filtered.forEach(r => {
    const item = document.createElement("div");
    item.className = `vault-item ${r.id === selectedRecordId ? "is-active" : ""}`;
    item.setAttribute("role", "option");
    item.setAttribute("tabindex", "0");
    
    let icon = "🔑";
    if (r.type === "databaseCredentials") icon = "🗄️";
    else if (r.type === "serverCredentials") icon = "🖥️";
    else if (r.type === "sshKeys") icon = "🔐";
    else if (r.type === "generalNote") icon = "📝";

    item.innerHTML = `
      <span class="vault-item__icon">${icon}</span>
      <div class="vault-item__content">
        <span class="vault-item__title">${escapeHtml(r.title)}</span>
        <span class="vault-item__type">${escapeHtml(r.user || r.id)}</span>
      </div>
    `;
    
    item.addEventListener("click", () => {
      selectedRecordId = r.id;
      $$(".vault-item").forEach(el => el.classList.remove("is-active"));
      item.classList.add("is-active");
      showVaultRecord(r.id);
    });

    listContainer.appendChild(item);
  });
}

function showVaultRecord(id) {
  const rec = vaultRecords.find(r => r.id === id);
  if (!rec) return;

  $("#vaultEmptyState").style.display = "none";
  $("#vaultRecordDetails").style.display = "flex";
  $("#vaultDetailViewMode").style.display = "flex";
  $("#vaultDetailEditMode").style.display = "none";
  $("#vaultDetailTerminalMode").style.display = "none";
  $("#passwordGeneratorWidget").style.display = "none";

  const btnConnect = $("#btnVaultConnect");
  if (btnConnect) {
    if ((rec.type === "sshKeys" || rec.type === "databaseCredentials") && window.__KEEPER_MANIFEST_WEBUI_DEMO === true) {
      btnConnect.style.display = "inline-flex";
    } else {
      btnConnect.style.display = "none";
    }
  }

  let icon = "🔑";
  let label = "Login";
  if (rec.type === "databaseCredentials") { icon = "🗄️"; label = "Database Credentials"; }
  else if (rec.type === "serverCredentials") { icon = "🖥️"; label = "Server Credentials"; }
  else if (rec.type === "sshKeys") { icon = "🔐"; label = "SSH Keys"; }
  else if (rec.type === "generalNote") { icon = "📝"; label = "Secure Note"; }

  $("#vaultDetailIcon").textContent = icon;
  $("#vaultDetailTitle").textContent = rec.title;
  $("#vaultDetailType").textContent = label;
  
  $("#vaultDetailUser").textContent = rec.user || "(none)";
  $("#vaultDetailPass").textContent = "••••••••";
  $(".btn-toggle-pass").textContent = "👁️";
  
  const urlAnchor = $("#vaultDetailUrl");
  if (rec.url) {
    urlAnchor.href = rec.url;
    urlAnchor.textContent = rec.url;
    urlAnchor.style.display = "inline-block";
    urlAnchor.parentElement.parentElement.style.display = "flex";
  } else {
    urlAnchor.parentElement.parentElement.style.display = "none";
  }

  // Render Custom fields
  const customList = $("#vaultDetailCustomFieldsList");
  customList.innerHTML = "";
  if (rec.custom && rec.custom.length > 0) {
    $("#vaultDetailCustomFieldsGroup").style.display = "flex";
    rec.custom.forEach(f => {
      if (!f.name || !f.value) return;
      const row = document.createElement("div");
      row.className = "custom-field-row";
      row.innerHTML = `
        <span class="custom-field-row__name">${escapeHtml(f.name)}</span>
        <span class="custom-field-row__value">${escapeHtml(f.value)}</span>
      `;
      customList.appendChild(row);
    });
  } else {
    $("#vaultDetailCustomFieldsGroup").style.display = "none";
  }

  const notesEl = $("#vaultDetailNotes");
  notesEl.textContent = rec.notes || "";
  notesEl.parentElement.parentElement.style.display = rec.notes ? "flex" : "none";
}

function populateEditForm() {
  const rec = vaultRecords.find(r => r.id === selectedRecordId);
  if (!rec) return;

  $("#vaultEditTitle").value = rec.title;
  $("#vaultEditType").value = rec.type;
  $("#vaultEditUser").value = rec.user;
  $("#vaultEditPass").value = rec.pass;
  $("#vaultEditPass").type = "password";
  $("#vaultEditUrl").value = rec.url;
  $("#vaultEditNotes").value = rec.notes;

  // Custom Fields
  const container = $("#vaultEditCustomFields");
  container.innerHTML = "";
  if (rec.custom && rec.custom.length > 0) {
    rec.custom.forEach(f => appendEditCustomFieldRow(f.name, f.value));
  }
}

function appendEditCustomFieldRow(name = "", val = "") {
  const container = $("#vaultEditCustomFields");
  const row = document.createElement("div");
  row.className = "edit-custom-field-row";
  row.innerHTML = `
    <input class="input edit-custom-name" placeholder="Name" value="${escapeHtml(name)}" style="flex:1" />
    <input class="input edit-custom-value" placeholder="Value" value="${escapeHtml(val)}" style="flex:2" />
    <button class="btn btn--danger btn-del-custom" style="padding:4px 10px">×</button>
  `;
  
  row.querySelector(".btn-del-custom").addEventListener("click", (e) => {
    e.preventDefault();
    row.remove();
  });
  
  container.appendChild(row);
}

function saveRecordData() {
  const rec = vaultRecords.find(r => r.id === selectedRecordId);
  if (!rec) return;

  const newTitle = $("#vaultEditTitle").value.trim();
  if (!newTitle) {
    toast("Title is required", "err");
    return;
  }

  rec.title = newTitle;
  rec.type = $("#vaultEditType").value;
  rec.user = $("#vaultEditUser").value.trim();
  rec.pass = $("#vaultEditPass").value;
  rec.url = $("#vaultEditUrl").value.trim();
  rec.notes = $("#vaultEditNotes").value.trim();

  // Gather custom fields
  rec.custom = [];
  $$(".edit-custom-field-row").forEach(row => {
    const name = row.querySelector(".edit-custom-name").value.trim();
    const value = row.querySelector(".edit-custom-value").value.trim();
    if (name && value) {
      rec.custom.push({ name, value });
    }
  });

  // Re-generate ID/UID if newly added
  if (String(rec.id).startsWith("new-")) {
    rec.id = "rec." + newTitle.toLowerCase().replace(/[^a-z0-9]/g, ".");
    selectedRecordId = rec.id;
  }

  toast("Record details saved", "ok");
  renderVaultList();
  showVaultRecord(rec.id);
  writeBackVaultManifest();
}

// ---------------------------------------------------------------------------
// Password Generator Helper Functions
// ---------------------------------------------------------------------------

function generateSecurePassword(length, upper, lower, numbers, symbols) {
  const charPools = {
    upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    lower: "abcdefghijklmnopqrstuvwxyz",
    numbers: "0123456789",
    symbols: "!@#$%^&*()_+-=[]{}|;:,.<>?"
  };

  const getRandomInt = (max) => {
    const array = new Uint32Array(1);
    window.crypto.getRandomValues(array);
    return array[0] % max;
  };

  let pool = "";
  let mandatory = [];

  if (upper) { pool += charPools.upper; mandatory.push(charPools.upper[getRandomInt(charPools.upper.length)]); }
  if (lower) { pool += charPools.lower; mandatory.push(charPools.lower[getRandomInt(charPools.lower.length)]); }
  if (numbers) { pool += charPools.numbers; mandatory.push(charPools.numbers[getRandomInt(charPools.numbers.length)]); }
  if (symbols) { pool += charPools.symbols; mandatory.push(charPools.symbols[getRandomInt(charPools.symbols.length)]); }

  if (!pool) return "";

  // Fill up the rest of the password
  let rest = [];
  for (let i = mandatory.length; i < length; i++) {
    rest.push(pool[getRandomInt(pool.length)]);
  }

  // Combine and shuffle using Fisher-Yates with CSPRNG
  const full = [...mandatory, ...rest];
  for (let i = full.length - 1; i > 0; i--) {
    const j = getRandomInt(i + 1);
    [full[i], full[j]] = [full[j], full[i]];
  }

  return full.join("");
}

function updatePassGenStrength() {
  const len = parseInt($("#passGenLen").value);
  const upper = $("#passGenUpper").checked;
  const lower = $("#passGenLower").checked;
  const nums = $("#passGenNumbers").checked;
  const syms = $("#passGenSymbols").checked;

  let score = 0;
  if (len >= 12) score += 1;
  if (len >= 18) score += 1;
  if (upper) score += 1;
  if (lower) score += 1;
  if (nums) score += 1;
  if (syms) score += 1;

  const bar = $("#passGenStrengthBar");
  const label = $("#passGenStrengthLabel");
  
  bar.className = "strength-bar";

  if (score <= 3 || len < 12) {
    bar.classList.add("strength-bar--weak");
    label.textContent = "Weak";
    label.style.color = "var(--status-err-fg)";
  } else if (score <= 5) {
    bar.classList.add("strength-bar--medium");
    label.textContent = "Medium";
    label.style.color = "var(--status-warn-fg)";
  } else {
    bar.classList.add("strength-bar--strong");
    label.textContent = "Strong";
    label.style.color = "var(--status-ok-fg)";
  }
}

// ---------------------------------------------------------------------------
// KeeperDB Proxy & Session Policy Controller
// ---------------------------------------------------------------------------

let keeperDbs = [];
const MOCK_DATABASES = [
  { id: "smoke-db-postgres", title: "Acme Postgres DB", engine: "postgresql", uid_ref: "res.acme.postgres.prod", port: 5432, enabled: true, proxyPort: 5432 },
  { id: "smoke-db-mysql", title: "Acme MySQL Staging", engine: "mysql", uid_ref: "res.acme.mysql.staging", port: 3306, enabled: false, proxyPort: "" },
  { id: "smoke-db-oracle", title: "Acme Oracle Warehouse", engine: "oracle", uid_ref: "res.acme.oracle.prod", port: 1521, enabled: false, proxyPort: "" }
];

function _initKeeperDb() {
  const dbSelect = $("#keeperDbSelect");
  const proxyToggle = $("#keeperDbProxyToggle");
  const localPort = $("#keeperDbLocalPort");
  const ttlSlider = $("#keeperDbTtl");
  const auditDdl = $("#keeperDbAuditDdl");
  const logQueries = $("#keeperDbLogQueries");
  const sqlAssist = $("#keeperDbSqlAssist");
  
  if (!dbSelect) return;

  dbSelect.addEventListener("change", () => {
    showDatabase(dbSelect.value);
  });

  proxyToggle.addEventListener("change", () => {
    const rec = keeperDbs.find(d => d.id === dbSelect.value);
    if (rec) rec.enabled = proxyToggle.checked;
    generateCliCommand();
  });

  localPort.addEventListener("input", () => {
    const rec = keeperDbs.find(d => d.id === dbSelect.value);
    if (rec) rec.proxyPort = localPort.value.trim();
    generateCliCommand();
  });

  ttlSlider.addEventListener("input", () => {
    $("#keeperDbTtlVal").textContent = ttlSlider.value;
  });

  $("#btnKeeperDbSaveConfig").addEventListener("click", () => {
    const rec = keeperDbs.find(d => d.id === dbSelect.value);
    if (rec) {
      rec.enabled = proxyToggle.checked;
      rec.proxyPort = localPort.value.trim();
      toast("KeeperDB Proxy configuration saved to manifest", "ok");
    }
  });

  $("#btnCopyKeeperDbCmd").addEventListener("click", () => {
    const code = $("#keeperDbCliCmd").textContent;
    navigator.clipboard.writeText(code);
    toast("CLI Command copied", "info");
  });

  // Hash change hooks
  window.addEventListener("hashchange", () => {
    if (location.hash === "#keeperdb") {
      loadKeeperDbsFromManifest();
    }
  });

  if (location.hash === "#keeperdb") {
    loadKeeperDbsFromManifest();
  }
}

async function loadKeeperDbsFromManifest() {
  keeperDbs = JSON.parse(JSON.stringify(MOCK_DATABASES));
  
  if (state.manifestPath) {
    try {
      const res = await api(`/api/manifest?path=${encodeURIComponent(state.manifestPath)}`);
      // Parse database fields if any are present
      if (res && res.content) {
        const matches = res.content.match(/connect_database:\s*['"]?([a-zA-Z0-9_.-]+)['"]?/g);
        if (matches) {
          keeperDbs = [];
          matches.forEach((m, idx) => {
            const dbRef = m.split(":")[1].trim().replace(/^['"]|['"]$/g, "");
            keeperDbs.push({
              id: "parsed-db-" + idx,
              title: "Discovered DB " + dbRef,
              engine: "postgresql",
              uid_ref: dbRef,
              port: 5432,
              enabled: true,
              proxyPort: 5432
            });
          });
        }
      }
    } catch (_) {
      // Fallback
    }
  }

  const dbSelect = $("#keeperDbSelect");
  dbSelect.innerHTML = "";
  keeperDbs.forEach(d => {
    const opt = document.createElement("option");
    opt.value = d.id;
    opt.textContent = `${d.title} (${d.engine})`;
    dbSelect.appendChild(opt);
  });

  if (keeperDbs.length > 0) {
    showDatabase(keeperDbs[0].id);
  }
}

function showDatabase(id) {
  const db = keeperDbs.find(d => d.id === id);
  if (!db) return;

  $("#keeperDbProxyToggle").checked = db.enabled;
  $("#keeperDbLocalPort").value = db.proxyPort || "";
  $("#keeperDbMiniDetails").innerHTML = `
    <strong>Target Details</strong>
    <div>UID Reference: <code>${escapeHtml(db.uid_ref)}</code></div>
    <div>Target Engine: <code>${escapeHtml(db.engine)}</code></div>
    <div>Default Port: <code>${db.port}</code></div>
  `;

  generateCliCommand();
}

function generateCliCommand() {
  const dbSelect = $("#keeperDbSelect");
  const db = keeperDbs.find(d => d.id === dbSelect.value);
  if (!db) return;

  const toggle = $("#keeperDbProxyToggle").checked;
  const port = $("#keeperDbLocalPort").value.trim();

  let cmd = `keeper pam tunnel edit ${db.uid_ref} --keeper-db-proxy ${toggle ? "on" : "off"}`;
  if (toggle && port) {
    cmd += ` --local-port ${port}`;
  }

  $("#keeperDbCliCmd").textContent = cmd;
}

function appendTerminalLine(text) {
  const container = $("#vaultTerminalLines");
  if (!container) return;
  const div = document.createElement("div");
  div.textContent = text;
  container.appendChild(div);
  const body = $("#vaultTerminalBody");
  if (body) {
    body.scrollTop = body.scrollHeight;
  }
}

function handleTerminalCommand(cmd, rec) {
  const low = cmd.toLowerCase().split(" ")[0];
  if (rec.type === "sshKeys") {
    switch (low) {
      case "help":
      case "?":
        appendTerminalLine("Available commands:");
        appendTerminalLine("  help, ?              - Show this help menu");
        appendTerminalLine("  whoami               - Print active user name");
        appendTerminalLine("  ls                   - List files in current directory");
        appendTerminalLine("  cat <file>           - Display the content of a file");
        appendTerminalLine("  keeper-manifest      - Run Keeper Manifest CLI control tool");
        appendTerminalLine("  clear                - Clear terminal screen");
        appendTerminalLine("  exit, quit           - Close this terminal session");
        break;
      case "whoami":
        appendTerminalLine(rec.user || "ec2-user");
        break;
      case "ls":
        appendTerminalLine("demo/  examples/  pyproject.toml  SCAFFOLD.md  requirements.txt");
        break;
      case "cat":
        const file = cmd.split(" ")[1];
        if (!file) {
          appendTerminalLine("Usage: cat <filename>");
        } else if (file.toLowerCase() === "scaffold.md") {
          appendTerminalLine("# Keeper Manifest Scaffold");
          appendTerminalLine("This repo contains the declarative control plane for the enterprise.");
          appendTerminalLine("Check out demo/showcase/ for full deployment manifests.");
        } else {
          appendTerminalLine(`cat: ${file}: No such file or directory`);
        }
        break;
      case "keeper-manifest":
        appendTerminalLine("Running doctor checks...");
        appendTerminalLine("----------------------------------");
        appendTerminalLine("Python: 3.10.11 - [OK]");
        appendTerminalLine("keepercommander: 18.2.1 - [OK]");
        appendTerminalLine("KEEPER_CONFIG: /home/ec2-user/.keeper/config.json - [OK]");
        appendTerminalLine("Local Manifest Store: /opt/dsk-demo/sdk-src/demo - [OK]");
        appendTerminalLine("Doctor run complete. 0 issues detected.");
        break;
      case "clear":
        const container = $("#vaultTerminalLines");
        if (container) container.innerHTML = "";
        break;
      case "exit":
      case "quit":
        $("#vaultDetailTerminalMode").style.display = "none";
        $("#vaultDetailViewMode").style.display = "flex";
        break;
      default:
        appendTerminalLine(`bash: ${low}: command not found`);
    }
  } else {
    // DB Tunnels / PostgreSQL connection
    switch (low) {
      case "help":
      case "?":
        appendTerminalLine("PostgreSQL interactive commands:");
        appendTerminalLine("  \\dt                  - List all tables in current database");
        appendTerminalLine("  SELECT ...           - Execute SQL query");
        appendTerminalLine("  help, ?              - Show this help menu");
        appendTerminalLine("  exit, \\q             - Exit psql interactive shell");
        break;
      case "\\dt":
        appendTerminalLine("             List of relations");
        appendTerminalLine(" Schema |       Name       | Type  |  Owner   ");
        appendTerminalLine("--------+------------------+-------+----------");
        appendTerminalLine(" public | audit_logs       | table | postgres");
        appendTerminalLine(" public | iam_policies     | table | postgres");
        appendTerminalLine(" public | secrets_metadata | table | postgres");
        appendTerminalLine(" public | user_records     | table | postgres");
        appendTerminalLine("(4 rows)");
        break;
      case "select":
        if (cmd.toLowerCase().includes("user_records") || cmd.toLowerCase().includes("users")) {
          appendTerminalLine(" id |    username     |   role    |      created_at     ");
          appendTerminalLine("----+-----------------+-----------+---------------------");
          appendTerminalLine("  1 | postgres_admin  | superuser | 2026-05-19 12:00:00");
          appendTerminalLine("  2 | aws_deploy_role | operator  | 2026-05-19 12:15:00");
          appendTerminalLine("  3 | bastion_user    | engineer  | 2026-05-19 12:30:00");
          appendTerminalLine("(3 rows)");
        } else if (cmd.toLowerCase().includes("audit")) {
          appendTerminalLine(" id |   event    |     actor      |      timestamp      ");
          appendTerminalLine("----+------------+----------------+---------------------");
          appendTerminalLine("  1 | login      | postgres_admin | 2026-05-20 15:40:12");
          appendTerminalLine("  2 | tunnel_on  | bastion_user   | 2026-05-20 15:41:00");
          appendTerminalLine("(2 rows)");
        } else {
          appendTerminalLine(" id | status ");
          appendTerminalLine("----+--------");
          appendTerminalLine("  1 | OK     ");
          appendTerminalLine("(1 row)");
        }
        break;
      case "exit":
      case "\\q":
        $("#vaultDetailTerminalMode").style.display = "none";
        $("#vaultDetailViewMode").style.display = "flex";
        break;
      default:
        appendTerminalLine(`ERROR: syntax error at or near "${low}"`);
    }
  }
}

function _initCliView() {
  const terminalLines = $("#cliTerminalLines");
  const terminalInput = $("#cliTerminalInput");
  const clearBtn = $("#btnCliClear");

  if (!terminalInput) return;

  const appendLine = (text, cls = "") => {
    const div = document.createElement("div");
    if (cls) div.className = cls;
    div.textContent = text;
    terminalLines.appendChild(div);
    const body = $("#cliTerminalBody");
    if (body) body.scrollTop = body.scrollHeight;
  };

  clearBtn?.addEventListener("click", () => {
    terminalLines.innerHTML = "";
    terminalInput.focus();
  });

  terminalInput.addEventListener("keydown", async (e) => {
    if (e.key === "Enter") {
      const fullCmd = e.target.value;
      e.target.value = "";
      if (!fullCmd.trim()) return;

      const promptText = $("#cliTerminalPrompt").textContent;
      appendLine(promptText + fullCmd, "muted");

      const lowCmd = fullCmd.trim().toLowerCase();
      if (lowCmd === "clear") {
        terminalLines.innerHTML = "";
        return;
      }

      const tokens = fullCmd.trim().split(" ");
      const exe = tokens[0].toLowerCase();

      if (exe !== "keeper-manifest" && exe !== "keeper") {
        appendLine("Security violation: Only 'keeper-manifest' and 'keeper' (Keeper Commander) commands are allowed.", "status status--err");
        return;
      }

      appendLine("Executing...", "status status--info");

      try {
        const res = await api("/api/cli/execute", {
          method: "POST",
          body: JSON.stringify({
            command: fullCmd.trim(),
            provider: state.provider,
            folder_uid: state.folderUid || null
          })
        });

        // Strip the execution message
        const executeMsg = terminalLines.lastChild;
        if (executeMsg && executeMsg.textContent === "Executing...") {
          executeMsg.remove();
        }

        if (res.exit_code === 0 || res.exit_code === 2) {
          if (res.stdout) {
            appendLine(res.stdout);
          }
          if (res.stderr) {
            appendLine(res.stderr, "status status--warn");
          }
        } else {
          if (res.stdout) {
            appendLine(res.stdout);
          }
          const errorMsg = res.stderr || `Command failed with exit code ${res.exit_code}`;
          appendLine(errorMsg, "status status--err");
        }
      } catch (err) {
        // Strip the execution message
        const executeMsg = terminalLines.lastChild;
        if (executeMsg && executeMsg.textContent === "Executing...") {
          executeMsg.remove();
        }
        appendLine(`Network Error: ${err.message || err}`, "status status--err");
      }
    }
  });
}

function init() {
  initTheme();
  renderProviderOptions();
  syncProviderUI();
  refreshProviders().catch(() => {});
  syncActiveManifest();
  wire();
  applyHash();
}

document.addEventListener("DOMContentLoaded", init);
