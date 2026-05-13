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
  validate: ["Validate", "Schema, graph, and optional online checks"],
  plan: ["Plan", "Compute the delta between manifest and provider"],
  diff: ["Diff", "Field-level view of pending changes"],
  apply: ["Apply", "Execute the plan against the configured provider"],
  import: ["Import", "Adopt unmanaged live records"],
  reports: ["Reports", "Tenant reports — redacted JSON envelopes"],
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
  folderUid: localStorage.getItem(STORE_KEYS.folderUid) || "",
  manifestPath: localStorage.getItem(STORE_KEYS.manifest) || "",
  token: sessionStorage.getItem(STORE_KEYS.token) || "",
  authRequired: false,
  // Active SSE-backed runs keyed by view (validate/plan/diff/apply/import).
  activeRuns: {},
};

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
  if (state.provider !== "commander") {
    banner.hidden = false;
    detail.textContent = ` Reports require provider=commander; currently set to ${state.provider}. Switch in Settings or the topbar.`;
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
  const root = $("#manifestRoot").value.trim() || "examples";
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
  if (state.provider !== "commander") {
    toast("Reports require provider=commander.", "warn");
    $("#reportsResult").innerHTML = `<div class="status status--err" role="alert">Reports require provider=commander. Switch provider, then run again.</div>`;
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
  toast("Settings saved", "ok", 2000);
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

function wire() {
  window.addEventListener("hashchange", applyHash);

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
      };
      const sel = map[state.view];
      if (sel) {
        e.preventDefault();
        $(sel).click();
      }
    }
  });
}

function init() {
  initTheme();
  syncProviderUI();
  syncActiveManifest();
  wire();
  applyHash();
}

document.addEventListener("DOMContentLoaded", init);
