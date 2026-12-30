import fs from 'fs';
import http from 'http';
import path from 'path';
import { URL } from 'url';

const PORT = Number(process.env.PORT || 8097);
const DATA_DIR = process.env.STATE_DATA_DIR || '/data';
const STORE_FILE = path.join(DATA_DIR, 'store.json');

// Persistent store keyed by state name (e.g. "prod-app", "env-dev")
const states = new Map();
const locks = new Map();
const driftReports = new Map();
const events = [];

function loadStore() {
  try {
    if (!fs.existsSync(STORE_FILE)) return;
    const data = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
    if (data && typeof data === 'object') {
      if (data.states && typeof data.states === 'object') {
        for (const [k, v] of Object.entries(data.states)) states.set(k, v);
      }
      if (data.locks && typeof data.locks === 'object') {
        for (const [k, v] of Object.entries(data.locks)) locks.set(k, v);
      }
      if (data.driftReports && typeof data.driftReports === 'object') {
        for (const [k, v] of Object.entries(data.driftReports)) driftReports.set(k, v);
      }
      if (Array.isArray(data.events)) {
        events.push(...data.events.slice(0, 80));
      }
    }
  } catch (err) {
    console.warn(`[state-backend] Could not load persisted store from ${STORE_FILE}:`, err.message);
  }
}

let persistenceError = null;

function checkDataDirWritable() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const probe = path.join(DATA_DIR, `.write-probe-${process.pid}-${Date.now()}`);
    fs.writeFileSync(probe, 'ok', 'utf8');
    fs.unlinkSync(probe);
    persistenceError = null;
  } catch (err) {
    persistenceError = `State directory ${DATA_DIR} is not writable: ${err.message}`;
    console.error(`[state-backend] ${persistenceError}`);
  }
}

function saveStore() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = `${STORE_FILE}.${process.pid}.${Date.now()}.tmp`;
    const payload = JSON.stringify(
      {
        states: Object.fromEntries(states.entries()),
        locks: Object.fromEntries(locks.entries()),
        driftReports: Object.fromEntries(driftReports.entries()),
        events,
      },
      null,
      2
    );
    fs.writeFileSync(tmp, payload, 'utf8');
    fs.renameSync(tmp, STORE_FILE);
    persistenceError = null;
  } catch (err) {
    persistenceError = `Could not persist store to ${STORE_FILE}: ${err.message}`;
    console.error(`[state-backend] ${persistenceError}`);
    throw new Error(persistenceError);
  }
}

checkDataDirWritable();
loadStore();

function pushEvent(entry) {
  events.unshift({ timestamp: new Date().toISOString(), ...entry });
  if (events.length > 80) events.pop();
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 5 * 1024 * 1024) {
        reject(new Error('Request body too large'));
      }
    });
    req.on('end', () => resolve(raw));
    req.on('error', reject);
  });
}

function summarizeState(name, rawJson) {
  let parsed = {};
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    parsed = {};
  }
  const resources = Array.isArray(parsed.resources) ? parsed.resources : [];
  const resourceAddresses = [];
  for (const res of resources) {
    const prefix = res.module ? `${res.module}.` : '';
    const modePrefix = res.mode === 'data' ? 'data.' : '';
    const instances = Array.isArray(res.instances) ? res.instances : [];
    if (instances.length === 0) {
      resourceAddresses.push(`${prefix}${modePrefix}${res.type}.${res.name}`);
    } else {
      for (const inst of instances) {
        const keySuffix =
          inst.index_key !== undefined ? `[${JSON.stringify(inst.index_key)}]` : '';
        resourceAddresses.push(`${prefix}${modePrefix}${res.type}.${res.name}${keySuffix}`);
      }
    }
  }
  const outputs = {};
  if (parsed.outputs && typeof parsed.outputs === 'object') {
    for (const [k, v] of Object.entries(parsed.outputs)) {
      outputs[k] = v?.sensitive ? '<sensitive>' : v?.value;
    }
  }
  return {
    name,
    serial: parsed.serial ?? 0,
    lineage: parsed.lineage || '',
    terraformVersion: parsed.terraform_version || '',
    resourcesCount: resourceAddresses.length,
    resourceAddresses,
    outputs,
    sizeBytes: Buffer.byteLength(rawJson, 'utf8'),
  };
}

function sendJson(res, status, payload) {
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(payload, null, 2));
}

function buildSnapshot() {
  const stateList = [];
  const allNames = new Set([...states.keys(), ...locks.keys(), ...driftReports.keys()]);
  for (const name of [...allNames].sort()) {
    const st = states.get(name);
    const lock = locks.get(name) || null;
    const drift = driftReports.get(name) || null;
    stateList.push({
      name,
      hasState: Boolean(st),
      updatedAt: st?.updatedAt || null,
      summary: st ? st.summary : null,
      lock,
      drift,
    });
  }
  return {
    ok: true,
    service: 'terraform-004-state-backend',
    port: PORT,
    statesCount: states.size,
    activeLocksCount: locks.size,
    driftReportsCount: driftReports.size,
    states: stateList,
    events,
  };
}

function renderDashboardHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Terraform 004 — HTTP State Backend, Lock &amp; Drift Inspector</title>
  <style>
    :root {
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #7c3aed;
      --ok: #22c55e;
      --warn: #f59e0b;
      --err: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 20px;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
      margin-bottom: 18px;
    }
    h1 { margin: 0; font-size: 1.25rem; }
    .sub { color: var(--muted); font-size: 0.85rem; margin-top: 4px; }
    .stats { display: flex; gap: 12px; margin-bottom: 18px; flex-wrap: wrap; }
    .stat {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 16px;
      min-width: 140px;
    }
    .stat .label { color: var(--muted); font-size: 0.75rem; text-transform: uppercase; }
    .stat .val { font-size: 1.35rem; font-weight: 700; margin-top: 2px; }
    .grid { display: grid; grid-template-columns: 1.4fr 1fr; gap: 16px; }
    @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
      margin-bottom: 14px;
    }
    .card h2 { margin: 0 0 10px; font-size: 1rem; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
    }
    .badge-ok { background: rgba(34,197,94,0.18); color: var(--ok); }
    .badge-lock { background: rgba(245,158,11,0.2); color: var(--warn); }
    .badge-drift { background: rgba(239,68,68,0.2); color: var(--err); }
    .state-item {
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px;
      margin-bottom: 10px;
      background: rgba(15,23,42,0.5);
    }
    .state-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    code, pre {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
    }
    ul { margin: 6px 0 0 18px; padding: 0; }
    li { margin: 2px 0; }
    .events { max-height: 460px; overflow-y: auto; }
    .ev {
      display: flex;
      gap: 8px;
      font-size: 0.8rem;
      padding: 5px 0;
      border-bottom: 1px solid rgba(51,65,85,0.6);
    }
    .ev-method { font-weight: 700; min-width: 64px; color: #c4b5fd; }
    .ev-status-200, .ev-status-204 { color: var(--ok); }
    .ev-status-423, .ev-status-409 { color: var(--err); }
    button {
      background: var(--accent);
      color: #fff;
      border: 0;
      border-radius: 6px;
      padding: 6px 12px;
      cursor: pointer;
      font-size: 0.8rem;
    }
    button:hover { opacity: 0.9; }
    .muted { color: var(--muted); font-size: 0.82rem; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Terraform 004 — HTTP State Backend, Lock &amp; Drift Inspector</h1>
      <div class="sub">Local Terraform HTTP Backend (<code>http://state-backend:8097/state/&lt;name&gt;</code>) &bull; Auto-refreshes every 3s</div>
    </div>
    <button onclick="refresh()">Refresh Now</button>
  </header>

  <div class="stats">
    <div class="stat"><div class="label">Remote States</div><div class="val" id="stat-states">0</div></div>
    <div class="stat"><div class="label">Active Locks</div><div class="val" id="stat-locks">0</div></div>
    <div class="stat"><div class="label">Drift Reports</div><div class="val" id="stat-drift">0</div></div>
    <div class="stat"><div class="label">Backend Events</div><div class="val" id="stat-events">0</div></div>
  </div>

  <div class="grid">
    <div>
      <div class="card">
        <h2>Managed States, Locks &amp; Drift Status</h2>
        <div id="states-list" class="muted">No remote states recorded yet. Run a Terraform lab using the HTTP backend.</div>
      </div>
    </div>
    <div>
      <div class="card">
        <h2>Recent Backend API Events</h2>
        <div id="events-list" class="events muted">Waiting for backend activity...</div>
      </div>
    </div>
  </div>

  <script>
    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    async function forceUnlock(name) {
      await fetch('/api/states/' + encodeURIComponent(name) + '/force-unlock', { method: 'POST' });
      refresh();
    }
    async function refresh() {
      try {
        const res = await fetch('/api/states');
        const data = await res.json();
        document.getElementById('stat-states').textContent = data.statesCount;
        document.getElementById('stat-locks').textContent = data.activeLocksCount;
        document.getElementById('stat-drift').textContent = data.driftReportsCount;
        document.getElementById('stat-events').textContent = data.events.length;

        const statesEl = document.getElementById('states-list');
        if (!data.states.length) {
          statesEl.innerHTML = '<div class="muted">No remote states recorded yet. Run a Terraform lab using the HTTP backend.</div>';
        } else {
          statesEl.innerHTML = data.states.map(st => {
            const lockBadge = st.lock
              ? '<span class="badge badge-lock">LOCKED (' + esc(st.lock.Operation || 'apply') + ')</span>'
              : '<span class="badge badge-ok">UNLOCKED</span>';
            const driftBadge = st.drift && st.drift.drifted
              ? ' <span class="badge badge-drift">DRIFT DETECTED</span>'
              : (st.drift ? ' <span class="badge badge-ok">IN SYNC</span>' : '');
            const resItems = st.summary && st.summary.resourceAddresses.length
              ? '<ul>' + st.summary.resourceAddresses.map(a => '<li><code>' + esc(a) + '</code></li>').join('') + '</ul>'
              : '<div class="muted">0 managed resources</div>';
            const lockDetails = st.lock
              ? '<div class="muted" style="margin-top:6px;">Lock ID: <code>' + esc(st.lock.ID) + '</code> | Who: <code>' + esc(st.lock.Who) + '</code> <button style="margin-left:8px;padding:2px 8px;" onclick="forceUnlock(\\'' + esc(st.name) + '\\')">Force Unlock</button></div>'
              : '';
            const driftDetails = st.drift
              ? '<div class="muted" style="margin-top:6px;">Drift: ' + esc(st.drift.summary || (st.drift.drifted ? 'Changes detected outside Terraform' : 'No drift')) + '</div>'
              : '';
            const meta = st.summary
              ? 'Serial #' + st.summary.serial + ' &bull; Terraform ' + esc(st.summary.terraformVersion) + ' &bull; ' + st.summary.resourcesCount + ' resource(s)'
              : 'No state snapshot saved yet';
            return '<div class="state-item"><div class="state-head"><strong><code>' + esc(st.name) + '</code></strong><div>' + lockBadge + driftBadge + '</div></div><div class="muted" style="margin-top:4px;">' + meta + '</div>' + resItems + lockDetails + driftDetails + '</div>';
          }).join('');
        }

        const eventsEl = document.getElementById('events-list');
        if (!data.events.length) {
          eventsEl.innerHTML = '<div class="muted">Waiting for backend activity...</div>';
        } else {
          eventsEl.innerHTML = data.events.map(ev =>
            '<div class="ev"><span class="ev-method">' + esc(ev.method) + '</span><span class="ev-status-' + ev.status + '">' + ev.status + '</span><code>' + esc(ev.path) + '</code><span class="muted">' + esc(ev.detail || '') + '</span></div>'
          ).join('');
        }
      } catch (err) {
        console.error(err);
      }
    }
    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>`;
}

const server = http.createServer(async (req, res) => {
  const parsedUrl = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  const pathname = parsedUrl.pathname;
  const method = (req.method || 'GET').toUpperCase();

  try {
    if (method === 'GET' && pathname === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(renderDashboardHtml());
      return;
    }

    if (method === 'GET' && pathname === '/health') {
      if (persistenceError) {
        sendJson(res, 503, {
          ok: false,
          service: 'terraform-004-state-backend',
          error: persistenceError,
        });
        return;
      }
      sendJson(res, 200, {
        ok: true,
        service: 'terraform-004-state-backend',
        statesCount: states.size,
        activeLocksCount: locks.size,
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/states') {
      sendJson(res, 200, buildSnapshot());
      return;
    }

    if (method === 'POST' && pathname === '/api/reset') {
      states.clear();
      locks.clear();
      driftReports.clear();
      events.length = 0;
      saveStore();
      sendJson(res, 200, { ok: true, reset: true });
      return;
    }

    if (method === 'POST' && pathname === '/api/drift') {
      const raw = await readRawBody(req);
      const body = raw ? JSON.parse(raw) : {};
      const name = String(body.state || 'default');
      const report = {
        state: name,
        drifted: Boolean(body.drifted),
        driftedResources: Array.isArray(body.driftedResources) ? body.driftedResources : [],
        summary: String(body.summary || ''),
        detectedAt: new Date().toISOString(),
      };
      driftReports.set(name, report);
      pushEvent({ method: 'DRIFT', path: `/state/${name}`, status: 200, detail: report.drifted ? 'drift detected' : 'in sync' });
      saveStore();
      sendJson(res, 200, { ok: true, report });
      return;
    }

    const forceUnlockMatch = pathname.match(/^\/api\/states\/([^/]+)\/force-unlock$/);
    if (method === 'POST' && forceUnlockMatch) {
      const name = decodeURIComponent(forceUnlockMatch[1]);
      const hadLock = locks.delete(name);
      pushEvent({ method: 'FORCE_UNLOCK', path: `/state/${name}`, status: 200, detail: hadLock ? 'lock cleared' : 'no active lock' });
      saveStore();
      sendJson(res, 200, { ok: true, name, unlocked: hadLock });
      return;
    }

    // Lock endpoint: LOCK or POST /state/:name/lock
    const lockMatch = pathname.match(/^\/state\/([^/]+)\/lock$/);
    if (lockMatch && (method === 'LOCK' || method === 'POST')) {
      const name = decodeURIComponent(lockMatch[1]);
      const raw = await readRawBody(req);
      let lockPayload = {};
      try {
        lockPayload = raw ? JSON.parse(raw) : {};
      } catch {
        lockPayload = { Info: raw };
      }
      const existing = locks.get(name);
      if (existing) {
        pushEvent({ method, path: pathname, status: 423, detail: `blocked by lock ${existing.ID}` });
        sendJson(res, 423, existing);
        return;
      }
      const lockObj = {
        ID: lockPayload.ID || `lock-${Date.now()}`,
        Operation: lockPayload.Operation || 'OperationTypeApply',
        Info: lockPayload.Info || '',
        Who: lockPayload.Who || 'learner@workbench',
        Version: lockPayload.Version || '1.17.3',
        Created: lockPayload.Created || new Date().toISOString(),
        Path: lockPayload.Path || name,
      };
      locks.set(name, lockObj);
      pushEvent({ method, path: pathname, status: 200, detail: `acquired ${lockObj.ID}` });
      saveStore();
      sendJson(res, 200, lockObj);
      return;
    }

    // Unlock endpoint: UNLOCK or DELETE or POST /state/:name/unlock
    const unlockMatch = pathname.match(/^\/state\/([^/]+)\/unlock$/);
    if (unlockMatch && (method === 'UNLOCK' || method === 'DELETE' || method === 'POST')) {
      const name = decodeURIComponent(unlockMatch[1]);
      const raw = await readRawBody(req);
      let unlockPayload = {};
      try {
        unlockPayload = raw ? JSON.parse(raw) : {};
      } catch {
        unlockPayload = {};
      }
      const existing = locks.get(name);
      const reqId = unlockPayload.ID || parsedUrl.searchParams.get('ID');
      if (existing && reqId && existing.ID !== reqId && parsedUrl.searchParams.get('force') !== 'true') {
        pushEvent({ method, path: pathname, status: 409, detail: `lock ID mismatch (${reqId} != ${existing.ID})` });
        sendJson(res, 409, { error: 'lock_id_mismatch', existing });
        return;
      }
      locks.delete(name);
      pushEvent({ method, path: pathname, status: 200, detail: `released ${existing?.ID || 'none'}` });
      saveStore();
      sendJson(res, 200, { ok: true, unlocked: true });
      return;
    }

    // State CRUD: GET/POST/DELETE /state/:name
    const stateMatch = pathname.match(/^\/state\/([^/]+)$/);
    if (stateMatch) {
      const name = decodeURIComponent(stateMatch[1]);
      if (method === 'GET') {
        const st = states.get(name);
        if (!st) {
          pushEvent({ method, path: pathname, status: 204, detail: 'empty state' });
          res.writeHead(204);
          res.end();
          return;
        }
        pushEvent({ method, path: pathname, status: 200, detail: `serial #${st.summary.serial}` });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(st.raw);
        return;
      }

      if (method === 'POST' || method === 'PUT') {
        // Read the body BEFORE checking the lock — awaiting it yields the event
        // loop, so a lock acquired mid-upload must still block this write.
        const raw = await readRawBody(req);
        const lockId = parsedUrl.searchParams.get('ID');
        const existingLock = locks.get(name);
        if (existingLock && existingLock.ID !== lockId) {
          pushEvent({ method, path: pathname, status: 423, detail: `write blocked by lock ${existingLock.ID}` });
          sendJson(res, 423, existingLock);
          return;
        }
        const summary = summarizeState(name, raw);
        states.set(name, {
          raw,
          summary,
          updatedAt: new Date().toISOString(),
        });
        pushEvent({ method, path: pathname, status: 200, detail: `saved serial #${summary.serial} (${summary.resourcesCount} res)` });
        saveStore();
        sendJson(res, 200, { ok: true, serial: summary.serial, resourcesCount: summary.resourcesCount });
        return;
      }

      if (method === 'DELETE') {
        const lockId = parsedUrl.searchParams.get('ID');
        const existingLock = locks.get(name);
        if (existingLock && existingLock.ID !== lockId) {
          pushEvent({ method, path: pathname, status: 423, detail: `delete blocked by lock ${existingLock.ID}` });
          sendJson(res, 423, existingLock);
          return;
        }
        states.delete(name);
        pushEvent({ method, path: pathname, status: 200, detail: 'state deleted' });
        saveStore();
        sendJson(res, 200, { ok: true, deleted: true });
        return;
      }
    }

    sendJson(res, 404, { error: 'not_found', method, path: pathname });
  } catch (err) {
    pushEvent({ method, path: pathname, status: 500, detail: err.message });
    sendJson(res, 500, { error: err.message });
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Terraform 004 HTTP State Backend listening on :${PORT}`);
});
