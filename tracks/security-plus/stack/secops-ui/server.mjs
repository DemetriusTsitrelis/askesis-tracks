import http from 'http';
import crypto from 'crypto';

const PORT = Number(process.env.PORT || 8094);
const reports = [];

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1024 * 1024) {
        reject(new Error('Request body too large'));
      }
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function buildStatusSummary() {
  const byCategory = {
    pki: 0,
    crypto: 0,
    soc: 0,
    hardening: 0,
    vuln: 0,
    governance: 0,
  };
  let passCount = 0;
  let warnCount = 0;
  let failCount = 0;

  for (const r of reports) {
    if (Object.prototype.hasOwnProperty.call(byCategory, r.category)) {
      byCategory[r.category] += 1;
    }
    if (r.status === 'pass') passCount += 1;
    else if (r.status === 'warning') warnCount += 1;
    else if (r.status === 'fail') failCount += 1;
  }

  return {
    ok: true,
    service: 'security-plus-secops-ui',
    exam: 'CompTIA Security+ (SY0-701)',
    port: PORT,
    totalReports: reports.length,
    counts: { pass: passCount, warning: warnCount, fail: failCount },
    byCategory,
    updatedAt: new Date().toISOString(),
  };
}

function renderDashboardHtml() {
  const summary = buildStatusSummary();
  const rowsHtml =
    reports.length === 0
      ? '<tr><td colspan="5" class="muted">No defensive security reports submitted yet. Run a lab step to publish PKI, hardening, SOC, SBOM, or risk findings here.</td></tr>'
      : reports
          .map((r) => {
            const badgeClass =
              r.status === 'pass' ? 'badge-pass' : r.status === 'warning' ? 'badge-warn' : 'badge-fail';
            return `<tr>
              <td><code>${escapeHtml(r.timestamp)}</code></td>
              <td><code>${escapeHtml(r.category)}</code></td>
              <td><strong>${escapeHtml(r.title)}</strong><div class="sub">${escapeHtml(r.labId || 'general')}</div></td>
              <td><span class="badge ${badgeClass}">${escapeHtml(r.status.toUpperCase())}</span></td>
              <td>${escapeHtml(r.summary)}</td>
            </tr>`;
          })
          .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Security+ (SY0-701) SecOps &amp; Compliance UI</title>
  <style>
    :root { color-scheme: dark; }
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 24px; background: #0f172a; color: #e2e8f0; }
    .container { max-width: 1080px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; border-bottom: 1px solid #334155; padding-bottom: 14px; }
    h1 { margin: 0; font-size: 1.35rem; color: #f8fafc; }
    .subtitle { color: #94a3b8; font-size: 0.9rem; margin-top: 4px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 22px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }
    .card-label { color: #94a3b8; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }
    .card-value { font-size: 1.6rem; font-weight: 700; margin-top: 6px; color: #38bdf8; }
    .card-value.pass { color: #4ade80; }
    .card-value.warn { color: #facc15; }
    .card-value.fail { color: #f87171; }
    table { width: 100%; border-collapse: collapse; background: #1e293b; border: 1px solid #334155; border-radius: 10px; overflow: hidden; }
    th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid #334155; font-size: 0.9rem; vertical-align: top; }
    th { background: #0b1220; color: #94a3b8; font-weight: 600; }
    .muted { color: #94a3b8; text-align: center; padding: 28px; }
    .sub { color: #94a3b8; font-size: 0.8rem; margin-top: 2px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }
    .badge-pass { background: #14532d; color: #86efac; }
    .badge-warn { background: #713f12; color: #fde047; }
    .badge-fail { background: #7f1d1d; color: #fca5a5; }
    .btn { background: #2563eb; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; cursor: pointer; font-weight: 600; }
    .btn:hover { background: #1d4ed8; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; color: #cbd5e1; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>CompTIA Security+ (SY0-701) &mdash; Local SecOps &amp; Compliance UI</h1>
        <div class="subtitle">Defensive Security Operations, PKI, Hardening, SBOM &amp; Governance Status Dashboard (127.0.0.1:${PORT})</div>
      </div>
      <button class="btn" onclick="window.location.reload()">Refresh Status</button>
    </header>

    <div class="grid">
      <div class="card"><div class="card-label">Total Findings</div><div class="card-value">${summary.totalReports}</div></div>
      <div class="card"><div class="card-label">Compliant / Pass</div><div class="card-value pass">${summary.counts.pass}</div></div>
      <div class="card"><div class="card-label">Warnings / Triage</div><div class="card-value warn">${summary.counts.warning}</div></div>
      <div class="card"><div class="card-label">Non-Compliant</div><div class="card-value fail">${summary.counts.fail}</div></div>
    </div>

    <table>
      <thead>
        <tr>
          <th>Timestamp (UTC)</th>
          <th>Category</th>
          <th>Check / Lab</th>
          <th>Status</th>
          <th>Summary</th>
        </tr>
      </thead>
      <tbody>
        ${rowsHtml}
      </tbody>
    </table>
  </div>
</body>
</html>`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);

  if (req.method === 'GET' && url.pathname === '/health') {
    return sendJson(res, 200, { ok: true, service: 'security-plus-secops-ui', port: PORT });
  }

  if (req.method === 'GET' && url.pathname === '/api/status') {
    return sendJson(res, 200, buildStatusSummary());
  }

  if (req.method === 'GET' && url.pathname === '/api/reports') {
    const category = url.searchParams.get('category');
    const labId = url.searchParams.get('labId');
    const filtered = reports.filter((r) => {
      if (category && r.category !== category) return false;
      if (labId && r.labId !== labId) return false;
      return true;
    });
    return sendJson(res, 200, { ok: true, total: filtered.length, reports: filtered });
  }

  if (req.method === 'POST' && url.pathname === '/api/reports') {
    try {
      const body = await readJsonBody(req);
      const allowedCategories = new Set(['pki', 'crypto', 'soc', 'hardening', 'vuln', 'governance']);
      const allowedStatuses = new Set(['pass', 'warning', 'fail']);
      const category = allowedCategories.has(body.category) ? body.category : 'governance';
      const status = allowedStatuses.has(body.status) ? body.status : 'pass';
      const entry = {
        id: `rep-${crypto.randomBytes(4).toString('hex')}`,
        timestamp: new Date().toISOString(),
        labId: String(body.labId || 'unknown'),
        category,
        status,
        title: String(body.title || 'Security Check'),
        summary: String(body.summary || 'Completed defensive verification'),
        details: body.details && typeof body.details === 'object' ? body.details : {},
      };
      reports.unshift(entry);
      if (reports.length > 100) reports.pop();
      return sendJson(res, 201, { ok: true, report: entry, totalReports: reports.length });
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message || 'Invalid JSON body' });
    }
  }

  if (req.method === 'POST' && url.pathname === '/api/reset') {
    reports.length = 0;
    return sendJson(res, 200, { ok: true, reset: true, totalReports: 0 });
  }

  if (req.method === 'GET' && url.pathname === '/') {
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    });
    return res.end(renderDashboardHtml());
  }

  return sendJson(res, 404, { ok: false, error: 'Not Found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`security-plus-secops-ui listening on 0.0.0.0:${PORT}`);
});
