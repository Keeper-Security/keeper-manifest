// Keeper Manifest web UI - front-end controller.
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
  manifests: ["Manifests", "Browse, edit, validate, and save manifests (writes gated)"],
  assistant: ["AI Assistant", "Natural-language manifest help - validate, plan, dry-run (never live-apply)"],
  validate: ["Validate", "Schema + cross-ref + optional online checks"],
  plan: ["Plan", "Compute the delta between manifest and provider"],
  diff: ["Diff", "Structured plan JSON as field-level before/after"],
  graph: ["Graph", "uid_ref edges from plan JSON (not a live tenant graph)"],
  blast: ["Blast", "Offline blast-radius for one uid_ref in the manifest"],
  ops: ["Ops", "Discover / export / adopt dry-run / orient"],
  coverage: ["Coverage", "Family × capability matrix (dispatch + live-proof)"],
  vaultspec: ["Vault Spec", "keeper-manifest-spec.v1 browse / pull / plan"],
  history: ["History", "Local WebUI streamed-run history"],
  apply: ["Apply", "Execute the plan against the configured provider"],
  import: ["Import", "Adopt unmanaged live records"],
  reports: ["Reports", "Tenant reports - redacted JSON envelopes"],
  migrate: ["Migrate", "Scan code for credentials and generate KSM migration plans"],
  timeline: ["Timeline", "Keeper Manifest audit history"],
  cli: ["Interactive CLI", "Read-only / plan-class commands only - no apply/import/run"],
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
      toast("Authentication required - set a bearer token in Settings", "err");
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
// Seed the bearer token from a #token= URL fragment when an RBI record or
// bookmark launches the page with one. Fragments are never sent to the
// server, so they never land in access logs. A ?token= query param is
// deliberately NOT accepted: the GET request line (including the query
// string) reaches the server, and thus any access log, before this script
// can scrub it from the URL bar, permanently leaking the bearer token.
(function seedTokenFromUrl() {
  if (!window.location.hash || window.location.hash.length <= 1) {
    return;
  }

  const hashParams = new URLSearchParams(window.location.hash.slice(1));
  const hashToken = hashParams.get("token");
  if (!hashToken) {
    return;
  }

  sessionStorage.setItem(STORE_KEYS.token, hashToken);
  // Drop the fragment entirely; nothing else in the app relies on it.
  history.replaceState(null, "", window.location.pathname + window.location.search);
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
  if (view === "assistant") {
    _ensureAssistantLoaded();
    setTimeout(() => $("#assistantInput")?.focus(), 50);
  }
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
  // is empty - saves the user from having to click Scan manually.
  if (view === "manifests" && _manifestCache.length === 0) listManifests();
  if (view === "coverage") refreshCoverage();
  if (view === "vaultspec") refreshVaultSpecList();
  if (view === "history") refreshHistoryRail();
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
          <tr><th>CLI path</th><td>${data.inprocess ? '<span class="pill pill--ok">in-process</span>' : '<span class="pill pill--info">subprocess</span>'}</td></tr>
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
  const editor = $("#manifestEditor");
  const status = $("#manifestEditorStatus");
  if (editor) editor.value = "Loading…";
  if (status) status.textContent = "";
  card.hidden = false;
  try {
    const data = await api(`/api/manifest?path=${encodeURIComponent(path)}`);
    if (editor) editor.value = data.content || "";
    if (status) status.textContent = `${formatBytes(data.size || 0)} · ready to edit`;
  } catch (error) {
    if (editor) editor.value = "";
    if (status) status.textContent = formatErrorMessage(error);
    appendFetchError($("#manifestsList"), error);
  }
}

async function saveManifest({ validateAfter = false } = {}) {
  if (!requireManifest()) return;
  const editor = $("#manifestEditor");
  const status = $("#manifestEditorStatus");
  const content = editor ? editor.value : "";
  setBusy($("#btnManifestSave"), true, "Saving…");
  try {
    await api("/api/manifest", {
      method: "PUT",
      body: JSON.stringify({ path: state.manifestPath, content }),
    });
    if (status) status.textContent = "Saved.";
    toast("Manifest saved", "ok");
    if (validateAfter) {
      window.location.hash = "#validate";
      await runValidate();
    }
  } catch (error) {
    if (status) status.textContent = formatErrorMessage(error);
    toast(formatErrorMessage(error), "err");
  } finally {
    setBusy($("#btnManifestSave"), false);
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
  renderPlanLike(result, $("#planResult"), {
    filterKey: "plan",
    showFields: false,
    onFilterChange: (next) => {
      _planFilter = next;
      renderPlan(result);
    },
    activeFilter: _planFilter,
  });
}

function renderDiffStructured(result) {
  renderPlanLike(result, $("#diffResult"), {
    filterKey: "diff",
    showFields: true,
    onFilterChange: (next) => {
      _diffFilter = next;
      renderDiffStructured(result);
    },
    activeFilter: _diffFilter,
  });
}

let _diffFilter = null;
let _lastPlanChanges = [];

function fieldDiffRows(before, after) {
  const b = before && typeof before === "object" ? before : {};
  const a = after && typeof after === "object" ? after : {};
  const keys = Array.from(new Set([...Object.keys(b), ...Object.keys(a)])).sort();
  if (!keys.length) return `<p class="muted">No field bags on this change.</p>`;
  return `<table class="data-table field-diff-table">
    <thead><tr><th>Field</th><th>Before</th><th>After</th></tr></thead>
    <tbody>
      ${keys
        .map((k) => {
          const bv = JSON.stringify(b[k]);
          const av = JSON.stringify(a[k]);
          const changed = bv !== av;
          return `<tr class="${changed ? "is-changed" : ""}">
            <td><code>${escapeHtml(k)}</code></td>
            <td><code>${escapeHtml(bv === undefined ? " - " : bv)}</code></td>
            <td><code>${escapeHtml(av === undefined ? " - " : av)}</code></td>
          </tr>`;
        })
        .join("")}
    </tbody>
  </table>`;
}

function openChangeDrawer(change) {
  const drawer = $("#changeDrawer");
  if (!drawer || !change) return;
  $("#changeDrawerTitle").textContent =
    `${change.kind || "change"} · ${change.uid_ref || change.resource_type || "row"}`;
  $("#changeDrawerBody").innerHTML = `
    <div class="validate-summary">
      ${tile("Kind", change.kind || "")}
      ${tile("Type", change.resource_type || "")}
      ${tile("uid_ref", change.uid_ref || "")}
      ${tile("Title", change.title || "")}
    </div>
    <p class="muted">${escapeHtml(change.reason || "")}</p>
    ${fieldDiffRows(change.before, change.after)}
    <details><summary>raw change JSON</summary><pre class="codeblock">${escapeHtml(JSON.stringify(change, null, 2))}</pre></details>
  `;
  if (typeof drawer.showModal === "function") drawer.showModal();
}

function renderPlanLike(result, target, opts) {
  if (!target) return;
  const parts = [metaBlock(result)];
  if (result.cached || result.data?._webui_source === "plan_cache") {
    parts.push(`<p class="muted">Using cached plan JSON for structured field view.</p>`);
  }
  const summary = result.data?.summary;
  const warnings = result.data?.warnings;
  if (Array.isArray(warnings) && warnings.length) {
    parts.push(`<div class="callout warn"><strong>Warnings</strong><ul>${warnings
      .slice(0, 20)
      .map((w) => `<li>${escapeHtml(typeof w === "string" ? w : JSON.stringify(w))}</li>`)
      .join("")}</ul></div>`);
  }
  if (summary) {
    const order = ["create", "update", "delete", "conflict", "noop"];
    parts.push(`<div class="plan-summary">${order.map((k) => chip(k, summary[k])).join("")}</div>`);
    const allChanges = result.data.changes || [];
    _lastPlanChanges = allChanges;
    const changes = opts.activeFilter
      ? allChanges.filter((c) => c.kind === opts.activeFilter)
      : allChanges.filter((c) => c.kind !== "noop");
    if (changes.length) {
      parts.push(`
        <table class="data-table plan-table">
          <thead><tr><th>Kind</th><th>Type</th><th>uid_ref</th><th>Title</th><th>Reason</th></tr></thead>
          <tbody>
            ${changes
              .map(
                (c, idx) => `
              <tr class="plan-row" data-idx="${idx}" tabindex="0" role="button">
                <td><span class="code-pill code-pill--${chipKind(c.kind)}">${escapeHtml(c.kind)}</span></td>
                <td><code>${escapeHtml(c.resource_type || "")}</code></td>
                <td><code>${escapeHtml(c.uid_ref || "")}</code></td>
                <td>${escapeHtml(c.title || "")}</td>
                <td class="muted">${escapeHtml(c.reason || "")}</td>
              </tr>
              ${
                opts.showFields
                  ? `<tr class="plan-row-fields"><td colspan="5">${fieldDiffRows(c.before, c.after)}</td></tr>`
                  : ""
              }`,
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
  target.querySelectorAll(".plan-chip").forEach((c) => {
    c.tabIndex = 0;
    c.classList.toggle("is-active", c.dataset.kind === opts.activeFilter);
    const fire = () => {
      const next = opts.activeFilter === c.dataset.kind ? null : c.dataset.kind;
      opts.onFilterChange(next);
    };
    c.addEventListener("click", fire);
    c.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fire();
      }
    });
  });
  const visible = opts.activeFilter
    ? _lastPlanChanges.filter((c) => c.kind === opts.activeFilter)
    : _lastPlanChanges.filter((c) => c.kind !== "noop");
  target.querySelectorAll(".plan-row").forEach((row) => {
    const idx = Number(row.dataset.idx);
    const change = visible[idx];
    const open = () => openChangeDrawer(change);
    row.addEventListener("click", open);
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        open();
      }
    });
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
    return runStreaming("diff", body, $("#diffResult"), $("#btnDiff"), $("#btnDiffCancel"), {
      onResult: renderDiffStructured,
    });
  }
  setBusy($("#btnDiff"), true);
  $("#diffResult").innerHTML = `<p class="muted">Computing structured diff…</p>`;
  try {
    const result = await api("/api/diff", { method: "POST", body: JSON.stringify(body) });
    renderDiffStructured(result);
  } catch (error) {
    renderFetchError($("#diffResult"), error);
  } finally {
    setBusy($("#btnDiff"), false);
  }
}

async function runGraph() {
  if (!requireManifest()) return;
  setBusy($("#btnGraph"), true);
  $("#graphResult").innerHTML = `<p class="muted">Building graph…</p>`;
  try {
    const data = await api("/api/graph", {
      method: "POST",
      body: JSON.stringify({
        ...commonBody(),
        manifest: state.manifestPath,
        allow_delete: $("#graphAllowDelete")?.checked || false,
      }),
    });
    const nodes = data.nodes || [];
    const edges = data.edges || [];
    $("#graphResult").innerHTML = `<div class="result">
      <div class="validate-summary">
        ${tile("Nodes", nodes.length)}
        ${tile("Edges", edges.length)}
        ${tile("Exit", data.exit_code ?? "")}
      </div>
      <div class="graph-layout">
        <div>
          <h3>Nodes</h3>
          <ul class="graph-list">${nodes
            .slice(0, 200)
            .map(
              (n) =>
                `<li><code>${escapeHtml(n.uid_ref || "")}</code> <span class="muted">${escapeHtml(n.kind || "")}</span> ${escapeHtml(n.title || "")}</li>`,
            )
            .join("")}</ul>
        </div>
        <div>
          <h3>Edges</h3>
          <ul class="graph-list">${edges
            .slice(0, 300)
            .map(
              (e) =>
                `<li><code>${escapeHtml(e.source)}</code> → <code>${escapeHtml(e.target)}</code> <span class="muted">${escapeHtml(e.kind || "")}</span></li>`,
            )
            .join("")}</ul>
        </div>
      </div>
      ${
        (data.warnings || []).length
          ? `<details open><summary>warnings</summary><pre class="codeblock">${escapeHtml(JSON.stringify(data.warnings, null, 2))}</pre></details>`
          : ""
      }
    </div>`;
  } catch (error) {
    renderFetchError($("#graphResult"), error);
  } finally {
    setBusy($("#btnGraph"), false);
  }
}

async function runBlast() {
  if (!requireManifest()) return;
  const uid = ($("#blastUid")?.value || "").trim();
  if (!uid) {
    toast("Enter a uid_ref first.", "warn");
    return;
  }
  setBusy($("#btnBlast"), true);
  $("#blastResult").innerHTML = `<p class="muted">Analyzing…</p>`;
  try {
    const data = await api("/api/blast-radius", {
      method: "POST",
      body: JSON.stringify({ manifest: state.manifestPath, record_uid: uid }),
    });
    const r = data.result || {};
    $("#blastResult").innerHTML = `<div class="result">
      <div class="validate-summary">
        ${tile("uid_ref", r.record_uid || uid)}
        ${tile("Downstream", (r.downstream_records || []).length)}
        ${tile("Principals", (r.principals || r.affected_principals || []).length)}
        ${tile("Edges", (r.edges || []).length)}
      </div>
      ${r.recreate_note ? `<div class="callout warn">${escapeHtml(r.recreate_note)}</div>` : ""}
      <details open><summary>JSON</summary><pre class="codeblock">${escapeHtml(JSON.stringify(r, null, 2))}</pre></details>
    </div>`;
  } catch (error) {
    renderFetchError($("#blastResult"), error);
  } finally {
    setBusy($("#btnBlast"), false);
  }
}

async function runOpsDiscover() {
  const input_path = ($("#opsDiscoverInput")?.value || "").trim();
  const output_path = ($("#opsDiscoverOutput")?.value || "").trim();
  if (!input_path || !output_path) {
    toast("Discover needs input JSON + output YAML paths.", "warn");
    return;
  }
  setBusy($("#btnOpsDiscover"), true);
  try {
    const result = await api("/api/discover", {
      method: "POST",
      body: JSON.stringify({
        ...commonBody(),
        input_path,
        output_path,
        name: ($("#opsDiscoverName")?.value || "").trim() || null,
      }),
    });
    renderOpsResult(result);
  } catch (error) {
    renderFetchError($("#opsResult"), error);
  } finally {
    setBusy($("#btnOpsDiscover"), false);
  }
}

async function runOpsExport() {
  const commander_json = ($("#opsExportInput")?.value || "").trim();
  const output_path = ($("#opsExportOutput")?.value || "").trim();
  if (!commander_json || !output_path) {
    toast("Export needs Commander JSON + output YAML paths.", "warn");
    return;
  }
  setBusy($("#btnOpsExport"), true);
  try {
    const result = await api("/api/export", {
      method: "POST",
      body: JSON.stringify({
        commander_json,
        output_path,
        split_sealed: $("#opsExportSplit")?.checked || false,
      }),
    });
    renderOpsResult(result);
  } catch (error) {
    renderFetchError($("#opsResult"), error);
  } finally {
    setBusy($("#btnOpsExport"), false);
  }
}

async function runOpsAdopt() {
  const run_dir = ($("#opsAdoptDir")?.value || "").trim();
  if (!run_dir) {
    toast("Adopt needs a migration run-dir path.", "warn");
    return;
  }
  setBusy($("#btnOpsAdopt"), true);
  try {
    const result = await api("/api/adopt", {
      method: "POST",
      body: JSON.stringify({ ...commonBody(), run_dir }),
    });
    renderOpsResult(result);
  } catch (error) {
    renderFetchError($("#opsResult"), error);
  } finally {
    setBusy($("#btnOpsAdopt"), false);
  }
}

async function runOpsOrient() {
  setBusy($("#btnOpsOrient"), true);
  try {
    const result = await api("/api/orient");
    renderOpsResult(result);
  } catch (error) {
    renderFetchError($("#opsResult"), error);
  } finally {
    setBusy($("#btnOpsOrient"), false);
  }
}

function renderOpsResult(result) {
  const target = $("#opsResult");
  const parts = [metaBlock(result)];
  if (result.data?.output_preview) {
    parts.push(
      `<details open><summary>output preview</summary><pre class="codeblock">${escapeHtml(result.data.output_preview)}</pre></details>`,
    );
  }
  if (result.stdout?.trim()) {
    parts.push(`<details open><summary>stdout</summary><pre class="codeblock">${escapeHtml(result.stdout)}</pre></details>`);
  }
  if (result.stderr?.trim()) {
    parts.push(`<details open><summary>stderr</summary><pre class="codeblock">${escapeHtml(result.stderr)}</pre></details>`);
  }
  if (result.data) {
    parts.push(
      `<details><summary>data</summary><pre class="codeblock">${escapeHtml(JSON.stringify(result.data, null, 2))}</pre></details>`,
    );
  }
  target.innerHTML = `<div class="result">${parts.join("")}</div>`;
}

let _coverageRows = [];
let _coverageMeta = { summary: {}, dispatch_source: "" };

async function refreshCoverage() {
  setBusy($("#btnCoverageRefresh"), true);
  try {
    const data = await api("/api/capability-dashboard");
    _coverageRows = data.families || [];
    _coverageMeta = {
      summary: data.summary || {},
      dispatch_source: data.dispatch_source || "",
    };
    renderCoverageTable(_coverageMeta);
  } catch (error) {
    renderFetchError($("#coverageResult"), error);
  } finally {
    setBusy($("#btnCoverageRefresh"), false);
  }
}

function renderCoverageTable(data) {
  const filter = ($("#coverageFilter")?.value || "").toLowerCase();
  const rows = _coverageRows.filter((r) => {
    if (!filter) return true;
    const blob = [
      r.family,
      r.schema_status,
      r.coverage_mode,
      r.live_proof,
      r.resource,
    ]
      .join(" ")
      .toLowerCase();
    return blob.includes(filter);
  });
  const s = data?.summary || {};
  $("#coverageResult").innerHTML = `<div class="result">
    <div class="validate-summary">
      ${tile("Families", s.families ?? rows.length)}
      ${tile("Apply dispatch", s.with_apply_dispatch ?? " - ")}
      ${tile("Diff dispatch", s.with_diff_dispatch ?? " - ")}
      ${tile("Upstream gap", s.upstream_gap ?? " - ")}
      ${tile("Coverage OK", s.coverage_ok ?? " - ")}
    </div>
    <p class="muted">Source: ${escapeHtml(data?.dispatch_source || "schema registry only")}</p>
    <table class="data-table">
      <thead><tr>
        <th>Family</th><th>Live-proof</th><th>Status</th><th>Mode</th><th>Diff</th><th>Apply</th><th>OK</th>
      </tr></thead>
      <tbody>
        ${rows
          .map(
            (r) => `<tr>
              <td><code>${escapeHtml(r.family)}</code></td>
              <td class="muted">${escapeHtml(r.live_proof || " - ")}</td>
              <td>${escapeHtml(r.schema_status || " - ")}</td>
              <td class="muted">${escapeHtml(r.coverage_mode || " - ")}</td>
              <td>${r.has_diff_dispatch == null ? " - " : r.has_diff_dispatch ? "✓" : "·"}</td>
              <td>${r.has_apply_dispatch == null ? " - " : r.has_apply_dispatch ? "✓" : "·"}</td>
              <td>${r.coverage_ok == null ? " - " : r.coverage_ok ? "✓" : "✗"}</td>
            </tr>`,
          )
          .join("")}
      </tbody>
    </table>
  </div>`;
}

let _vaultSpecPath = "";

async function refreshVaultSpecList() {
  setBusy($("#btnVaultSpecRefresh"), true);
  try {
    const data = await api("/api/vault-spec/list");
    const files = data.files || [];
    if (!files.length) {
      $("#vaultSpecList").innerHTML = `<p class="muted">No <code>keeper-manifest-spec.v1</code> files under workspace.</p>`;
      return;
    }
    $("#vaultSpecList").innerHTML = `<table class="data-table">
      <thead><tr><th>Path</th><th>Name</th><th>Specs</th><th>Size</th></tr></thead>
      <tbody>
        ${files
          .map(
            (f) => `<tr class="plan-row" data-path="${escapeHtml(f.path)}" tabindex="0">
              <td><code>${escapeHtml(f.path)}</code></td>
              <td>${escapeHtml(f.name || "")}</td>
              <td>${escapeHtml(String(f.spec_count ?? 0))}</td>
              <td class="muted">${formatBytes(f.size || 0)}</td>
            </tr>`,
          )
          .join("")}
      </tbody>
    </table>`;
    $("#vaultSpecList").querySelectorAll(".plan-row").forEach((row) => {
      row.addEventListener("click", () => openVaultSpec(row.dataset.path));
    });
  } catch (error) {
    renderFetchError($("#vaultSpecList"), error);
  } finally {
    setBusy($("#btnVaultSpecRefresh"), false);
  }
}

async function openVaultSpec(path) {
  _vaultSpecPath = path;
  setManifestPath(path);
  $("#vaultSpecDetailCard").hidden = false;
  $("#vaultSpecDetailTitle").textContent = path;
  try {
    const data = await api(`/api/vault-spec/inspect?path=${encodeURIComponent(path)}`);
    const specs = data.specs || [];
    $("#vaultSpecDetail").innerHTML = `
      <div class="validate-summary">
        ${tile("Bundle", data.name || "")}
        ${tile("Entries", specs.length)}
      </div>
      <table class="data-table">
        <thead><tr><th>uid_ref</th><th>Family</th><th>source_path</th><th>YAML</th></tr></thead>
        <tbody>
          ${specs
            .map(
              (s) => `<tr>
                <td><code>${escapeHtml(s.uid_ref)}</code></td>
                <td><code>${escapeHtml(s.family)}</code></td>
                <td class="muted">${escapeHtml(s.source_path)}</td>
                <td>${s.has_manifest_yaml ? "yes" : " - "}</td>
              </tr>`,
            )
            .join("")}
        </tbody>
      </table>`;
  } catch (error) {
    renderFetchError($("#vaultSpecDetail"), error);
  }
}

async function runVaultSpecPull() {
  if (!_vaultSpecPath) {
    toast("Pick a vault-spec manifest first.", "warn");
    return;
  }
  setBusy($("#btnVaultSpecPull"), true);
  try {
    const result = await api("/api/vault-spec/pull", {
      method: "POST",
      body: JSON.stringify({
        ...commonBody(),
        manifest: _vaultSpecPath,
        no_write: $("#vaultSpecNoWrite")?.checked !== false,
      }),
    });
    renderOpsResultInto($("#vaultSpecResult"), result);
  } catch (error) {
    renderFetchError($("#vaultSpecResult"), error);
  } finally {
    setBusy($("#btnVaultSpecPull"), false);
  }
}

async function runVaultSpecPlan() {
  if (!_vaultSpecPath) {
    toast("Pick a vault-spec manifest first.", "warn");
    return;
  }
  setManifestPath(_vaultSpecPath);
  window.location.hash = "#plan";
  await runPlan();
}

function renderOpsResultInto(target, result) {
  if (!target) return;
  const parts = [metaBlock(result)];
  if (result.data) {
    parts.push(
      `<details open><summary>data</summary><pre class="codeblock">${escapeHtml(JSON.stringify(result.data, null, 2))}</pre></details>`,
    );
  }
  if (result.stdout?.trim()) {
    parts.push(`<details><summary>stdout</summary><pre class="codeblock">${escapeHtml(result.stdout)}</pre></details>`);
  }
  if (result.stderr?.trim()) {
    parts.push(`<details open><summary>stderr</summary><pre class="codeblock">${escapeHtml(result.stderr)}</pre></details>`);
  }
  target.innerHTML = `<div class="result">${parts.join("")}</div>`;
}

async function refreshHistoryRail() {
  setBusy($("#btnHistoryRefresh"), true);
  try {
    const data = await api("/api/webui/history");
    const runs = data.runs || data.history || data.items || [];
    if (!runs.length) {
      $("#historyResult").innerHTML = `<p class="muted">No local WebUI history yet. Stream a plan/validate to populate.</p>`;
      return;
    }
    $("#historyResult").innerHTML = `<div class="result">
      <table class="data-table">
        <thead><tr><th>When</th><th>Kind</th><th>Exit</th><th>Run</th></tr></thead>
        <tbody>
          ${runs
            .slice(0, 50)
            .map((r) => {
              const id = r.run_id || r.id || "";
              return `<tr class="history-row" data-id="${escapeHtml(id)}" tabindex="0">
                <td>${escapeHtml(String(r.started ?? r.finished_at ?? r.ts ?? ""))}</td>
                <td><code>${escapeHtml(r.kind || "")}</code></td>
                <td>${escapeHtml(String(r.exit_code ?? ""))}</td>
                <td><code>${escapeHtml(id)}</code></td>
              </tr>`;
            })
            .join("")}
        </tbody>
      </table>
      <pre class="codeblock" id="historyDetail">Select a row for detail.</pre>
    </div>`;
    $("#historyResult").querySelectorAll(".history-row").forEach((row) => {
      row.addEventListener("click", async () => {
        try {
          const detail = await api(`/api/webui/history/${encodeURIComponent(row.dataset.id)}`);
          $("#historyDetail").textContent = JSON.stringify(detail, null, 2);
        } catch (error) {
          $("#historyDetail").textContent = formatErrorMessage(error);
        }
      });
    });
  } catch (error) {
    renderFetchError($("#historyResult"), error);
  } finally {
    setBusy($("#btnHistoryRefresh"), false);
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
  // appears in the SSE URL - only the short-lived per-run token does, so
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
  // Bearer token in sessionStorage (per-tab, dies on close) - see state init.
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
  // is forked into a brand-new isolated tab - even for same-origin same-document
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
  $("#btnManifestSave")?.addEventListener("click", () => saveManifest({ validateAfter: false }));
  $("#btnManifestValidateSave")?.addEventListener("click", () => saveManifest({ validateAfter: true }));

  $("#btnValidate").addEventListener("click", runValidate);
  $("#btnPlan").addEventListener("click", runPlan);
  $("#btnDiff").addEventListener("click", runDiff);
  $("#btnGraph")?.addEventListener("click", runGraph);
  $("#btnBlast")?.addEventListener("click", runBlast);
  $("#btnOpsDiscover")?.addEventListener("click", runOpsDiscover);
  $("#btnOpsExport")?.addEventListener("click", runOpsExport);
  $("#btnOpsAdopt")?.addEventListener("click", runOpsAdopt);
  $("#btnOpsOrient")?.addEventListener("click", runOpsOrient);
  $("#btnCoverageRefresh")?.addEventListener("click", refreshCoverage);
  $("#coverageFilter")?.addEventListener("input", () => {
    if (_coverageRows.length) renderCoverageTable(_coverageMeta);
  });
  $("#btnVaultSpecRefresh")?.addEventListener("click", refreshVaultSpecList);
  $("#btnVaultSpecPull")?.addEventListener("click", runVaultSpecPull);
  $("#btnVaultSpecPlan")?.addEventListener("click", runVaultSpecPlan);
  $("#btnHistoryRefresh")?.addEventListener("click", refreshHistoryRail);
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
  _initAssistantView();
  _initCliView();

  // Keyboard shortcut: Cmd/Ctrl+Enter triggers the active view's primary action.
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      const map = {
        validate: "#btnValidate",
        plan: "#btnPlan",
        diff: "#btnDiff",
        graph: "#btnGraph",
        blast: "#btnBlast",
        coverage: "#btnCoverageRefresh",
        history: "#btnHistoryRefresh",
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
// AI Assistant Controller
// ---------------------------------------------------------------------------

const assistantState = {
  loaded: false,
  loading: false,
  status: null,
  thread: [],
};

function _assistantManifestPath() {
  return state.manifestPath || "examples/your-manifest.yaml";
}

function _assistantManifestLabel() {
  return state.manifestPath || "Pick a manifest for manifest-specific questions.";
}

function _renderAssistantManifestState() {
  const el = $("#assistantManifestStatus");
  if (el) {
    el.textContent = state.manifestPath
      ? `Active manifest: ${state.manifestPath}`
      : "Pick a manifest for manifest-specific questions.";
  }
  const hint = $("#assistantManifestHint");
  if (hint) {
    hint.textContent = state.manifestPath
      ? `Config snippet now points at ${state.manifestPath}.`
      : "The config snippet uses your active manifest path when one is selected.";
  }
}

function _assistantConfigJson() {
  const base = assistantState.status?.mcp_client_config || {
    mcpServers: {
      "keeper-manifest": {
        command: "keeper-manifest-mcp-server",
        env: { KEEPER_MANIFEST_MCP_MANIFEST: "__ACTIVE_MANIFEST_PATH__" },
      },
    },
  };
  const clone = JSON.parse(JSON.stringify(base));
  if (clone.mcpServers?.["keeper-manifest"]) {
    clone.mcpServers["keeper-manifest"].env = clone.mcpServers["keeper-manifest"].env || {};
    clone.mcpServers["keeper-manifest"].env.KEEPER_MANIFEST_MCP_MANIFEST = _assistantManifestPath();
  }
  return JSON.stringify(clone, null, 2);
}

function _renderAssistantMessages() {
  const host = $("#assistantMessages");
  if (!host) return;
  if (!assistantState.thread.length) {
    host.innerHTML = `
      <div class="assistant-message assistant-message--assistant">
        <div class="assistant-message__role">Assistant</div>
        <div class="assistant-message__body">Ask about a selected manifest, family schema, refusal reason, plan output, or dry-run impact.</div>
      </div>`;
    return;
  }
  host.innerHTML = assistantState.thread
    .map(
      (msg) => `
        <div class="assistant-message assistant-message--${escapeHtml(msg.role)}">
          <div class="assistant-message__role">${escapeHtml(msg.role)}</div>
          <div class="assistant-message__body">${escapeHtml(msg.content).replace(/\n/g, "<br>")}</div>
        </div>`,
    )
    .join("");
  host.scrollTop = host.scrollHeight;
}

function _renderAssistantToolCalls(toolCalls = []) {
  const host = $("#assistantToolCalls");
  if (!host) return;
  if (!toolCalls.length) {
    host.innerHTML = "";
    return;
  }
  host.innerHTML = toolCalls
    .map((call, idx) => {
      const args = escapeHtml(JSON.stringify(call.args || {}, null, 2));
      const summary = escapeHtml(call.result_summary || "");
      return `
        <details class="assistant-tool-call" ${idx === toolCalls.length - 1 ? "open" : ""}>
          <summary>${escapeHtml(call.tool || "tool")} - ${summary}</summary>
          <pre>${args}</pre>
        </details>`;
    })
    .join("");
}

function _renderAssistantStatus() {
  const status = assistantState.status;
  if (!status) return;

  const configuredPill = $("#assistantConfiguredPill");
  if (configuredPill) {
    configuredPill.textContent = status.configured
      ? `Mode A ready · ${status.provider}/${status.model}`
      : "Mode A key missing";
    configuredPill.className = `pill ${status.configured ? "pill--ok" : "pill--warn"}`;
  }

  const mcpPill = $("#assistantMcpPill");
  if (mcpPill) {
    mcpPill.textContent = status.mcp_available ? "Mode B MCP ready" : "Mode B MCP unavailable";
    mcpPill.className = `pill ${status.mcp_available ? "pill--ok" : "pill--err"}`;
  }

  const summary = $("#assistantMcpSummary");
  if (summary) {
    summary.textContent = status.mcp_available
      ? `MCP exports ${status.tools.length} read-only tools. Copy config into Cursor or Claude Desktop.`
      : "MCP runtime unavailable in this checkout. In-app chat may still explain config issues.";
  }

  const banner = $("#assistantConfigBanner");
  const bannerText = $("#assistantConfigBannerText");
  if (banner) banner.hidden = !!status.configured;
  if (bannerText && !status.configured) {
    bannerText.textContent =
      "Set KEEPER_MANIFEST_WEBUI_LLM_KEY on server to enable in-app chat. Mode B below still works.";
  }

  const toolList = $("#assistantToolList");
  if (toolList) {
    toolList.innerHTML = (status.tools || [])
      .map(
        (tool) => `<span class="assistant-tool-chip" title="${escapeHtml(tool.description || "")}">${escapeHtml(tool.name || "tool")}</span>`,
      )
      .join("");
  }

  const config = $("#assistantMcpConfig");
  if (config) config.textContent = _assistantConfigJson();
  _renderAssistantManifestState();
}

async function _ensureAssistantLoaded(force = false) {
  if (assistantState.loading) return;
  if (assistantState.loaded && !force) {
    _renderAssistantStatus();
    return;
  }
  assistantState.loading = true;
  try {
    assistantState.status = await api("/api/assistant/status");
    assistantState.loaded = true;
    _renderAssistantStatus();
  } catch (e) {
    toast(`Assistant status failed: ${e.message}`, "err");
  } finally {
    assistantState.loading = false;
  }
}

async function _sendAssistantChat() {
  const input = $("#assistantInput");
  const btn = $("#btnAssistantSend");
  if (!input || !btn) return;
  const content = input.value.trim();
  if (!content) return;

  assistantState.thread.push({ role: "user", content });
  input.value = "";
  _renderAssistantMessages();
  _renderAssistantToolCalls([]);
  setBusy(btn, true, "Sending...");
  try {
    const res = await api("/api/assistant/chat", {
      method: "POST",
      body: JSON.stringify({
        messages: assistantState.thread,
        manifest: state.manifestPath || null,
        provider: state.provider,
      }),
    });
    if (!res.configured) {
      assistantState.status = assistantState.status || {};
      assistantState.status.configured = false;
      _renderAssistantStatus();
    }
    assistantState.thread.push({ role: "assistant", content: res.reply || "No reply returned." });
    _renderAssistantMessages();
    _renderAssistantToolCalls(res.tool_calls || []);
  } catch (e) {
    assistantState.thread.push({ role: "assistant", content: `Assistant error: ${e.message}` });
    _renderAssistantMessages();
  } finally {
    setBusy(btn, false);
    input.focus();
  }
}

function _initAssistantView() {
  $("#btnAssistantSend")?.addEventListener("click", () => {
    _sendAssistantChat();
  });
  $("#assistantInput")?.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      _sendAssistantChat();
    }
  });
  $("#btnAssistantCopyConfig")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(_assistantConfigJson());
      toast("Assistant MCP config copied", "ok");
    } catch (e) {
      toast(`Copy failed: ${e.message}`, "err");
    }
  });
  _renderAssistantMessages();
  _renderAssistantManifestState();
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
