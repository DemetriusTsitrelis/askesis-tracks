import http from 'http';
import crypto from 'crypto';

const PORT = Number(process.env.PORT || 8090);
const traces = [];
const cachePrefixes = new Set();
const failedOnceKeys = new Set();
const batches = new Map();

function pushTrace(entry) {
  traces.unshift({ timestamp: new Date().toISOString(), ...entry });
  if (traces.length > 50) traces.pop();
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 2 * 1024 * 1024) {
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

function extractText(content) {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map((b) => (typeof b === 'string' ? b : b?.text || b?.content || ''))
      .join('\n');
  }
  return '';
}

function extractCacheablePrefix(body) {
  const orderedBlocks = [];
  if (Array.isArray(body.tools)) {
    for (const tool of body.tools) {
      orderedBlocks.push({
        key: `tool:${JSON.stringify(tool)}`,
        isBreakpoint: tool?.cache_control?.type === 'ephemeral',
      });
    }
  }
  if (typeof body.system === 'string' && body.system.length > 0) {
    orderedBlocks.push({ key: `sys:${JSON.stringify(body.system)}`, isBreakpoint: false });
  } else if (Array.isArray(body.system)) {
    for (const blk of body.system) {
      orderedBlocks.push({
        key: `sys:${JSON.stringify(blk)}`,
        isBreakpoint: blk?.cache_control?.type === 'ephemeral',
      });
    }
  }
  if (Array.isArray(body.messages)) {
    for (const msg of body.messages) {
      if (typeof msg.content === 'string') {
        orderedBlocks.push({ key: `msg:${msg.role}:${JSON.stringify(msg.content)}`, isBreakpoint: false });
      } else if (Array.isArray(msg.content)) {
        for (const blk of msg.content) {
          orderedBlocks.push({
            key: `msg:${msg.role}:${JSON.stringify(blk)}`,
            isBreakpoint: blk?.cache_control?.type === 'ephemeral',
          });
        }
      }
    }
  }
  let lastBreakpointIdx = -1;
  for (let i = 0; i < orderedBlocks.length; i += 1) {
    if (orderedBlocks[i].isBreakpoint) lastBreakpointIdx = i;
  }
  if (lastBreakpointIdx < 0) return null;
  return orderedBlocks
    .slice(0, lastBreakpointIdx + 1)
    .map((b) => b.key)
    .join('\n---\n');
}

function buildToolInput(tool, promptText) {
  const name = tool.name || 'tool';
  const props = tool.input_schema?.properties || {};
  const required = Array.isArray(tool.input_schema?.required) ? tool.input_schema.required : [];
  const input = {};
  for (const [key, schema] of Object.entries(props)) {
    const t = schema?.type || 'string';
    if (Array.isArray(schema?.enum) && schema.enum.length > 0) {
      input[key] = schema.enum[0];
    } else if (key === 'customer_id') {
      const m = promptText.match(/CUST-\d+/i);
      input[key] = m ? m[0].toUpperCase() : 'CUST-1042';
    } else if (key === 'order_id') {
      const m = promptText.match(/ORD-\d+/i);
      input[key] = m ? m[0].toUpperCase() : 'ORD-9001';
    } else if (key === 'amount' || t === 'number' || t === 'integer') {
      const m = promptText.match(/\$(\d+)/);
      input[key] = m ? Number(m[1]) : 45;
    } else if (t === 'boolean') {
      input[key] = true;
    } else if (t === 'array') {
      input[key] = ['item-1'];
    } else if (t === 'object') {
      input[key] = {};
    } else if (key === 'severity') {
      input[key] = /critical|outage|security/i.test(promptText) ? 'high' : 'medium';
    } else if (key === 'category') {
      input[key] = /refund|billing/i.test(promptText) ? 'billing' : 'support';
    } else if (key === 'action' || key === 'decision') {
      input[key] = /escalate|500|policy/i.test(promptText) ? 'escalate' : 'resolve';
    } else {
      input[key] = `${name}-${key}-value`;
    }
  }
  for (const reqKey of required) {
    if (!(reqKey in input)) {
      input[reqKey] = `${name}-${reqKey}`;
    }
  }
  return input;
}

function handleMessages(req, body) {
  const model = body.model || 'claude-sonnet-4-5';
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const tools = Array.isArray(body.tools) ? body.tools : [];
  const toolChoice = body.tool_choice || { type: 'auto' };

  const failKey = req.headers['x-mock-fail-once'];
  if (typeof failKey === 'string' && failKey && !failedOnceKeys.has(failKey)) {
    failedOnceKeys.add(failKey);
    pushTrace({ endpoint: '/v1/messages', model, status: 429, stop_reason: 'rate_limit_error' });
    return {
      status: 429,
      headers: { 'retry-after': '1' },
      payload: {
        type: 'error',
        error: {
          type: 'rate_limit_error',
          message: `Simulated transient 429 rate limit for key=${failKey}. Retry with backoff.`,
        },
      },
    };
  }

  // Prompt caching accounting
  const cacheable = extractCacheablePrefix(body);
  let cacheCreation = 0;
  let cacheRead = 0;
  if (cacheable) {
    const hash = crypto.createHash('sha256').update(cacheable).digest('hex');
    const approxTokens = Math.max(1024, Math.ceil(cacheable.length / 4));
    if (cachePrefixes.has(hash)) {
      cacheRead = approxTokens;
    } else {
      cachePrefixes.add(hash);
      cacheCreation = approxTokens;
    }
  }

  const allText = messages.map((m) => extractText(m.content)).join('\n');
  const toolResults = [];
  for (const msg of messages) {
    if (Array.isArray(msg.content)) {
      for (const blk of msg.content) {
        if (blk?.type === 'tool_result') {
          toolResults.push(blk);
        }
      }
    }
  }

  // Forced tool_choice (structured output extraction pattern)
  if (toolChoice?.type === 'tool' && toolChoice.name) {
    const chosen = tools.find((t) => t.name === toolChoice.name);
    if (!chosen) {
      return {
        status: 400,
        headers: {},
        payload: {
          type: 'error',
          error: { type: 'invalid_request_error', message: `Unknown tool_choice: ${toolChoice.name}` },
        },
      };
    }
    const toolUseId = `toolu_${crypto.randomBytes(6).toString('hex')}`;
    const input = buildToolInput(chosen, allText);
    const response = {
      id: `msg_${crypto.randomBytes(6).toString('hex')}`,
      type: 'message',
      role: 'assistant',
      model,
      content: [{ type: 'tool_use', id: toolUseId, name: chosen.name, input }],
      stop_reason: 'tool_use',
      usage: {
        input_tokens: Math.max(120, Math.ceil(allText.length / 4)),
        output_tokens: 85,
        cache_creation_input_tokens: cacheCreation,
        cache_read_input_tokens: cacheRead,
      },
    };
    pushTrace({
      endpoint: '/v1/messages',
      model,
      status: 200,
      stop_reason: 'tool_use',
      tools: [chosen.name],
      cacheCreation,
      cacheRead,
    });
    return { status: 200, headers: {}, payload: response };
  }

  // Agentic loop: if tools are provided and no tool_result yet, invoke first relevant tool
  if (tools.length > 0 && toolResults.length === 0) {
    const chosen = tools[0];
    const toolUseId = `toolu_${crypto.randomBytes(6).toString('hex')}`;
    const input = buildToolInput(chosen, allText);
    const response = {
      id: `msg_${crypto.randomBytes(6).toString('hex')}`,
      type: 'message',
      role: 'assistant',
      model,
      content: [
        { type: 'text', text: `Calling tool ${chosen.name} to gather grounded data.` },
        { type: 'tool_use', id: toolUseId, name: chosen.name, input },
      ],
      stop_reason: 'tool_use',
      usage: {
        input_tokens: Math.max(140, Math.ceil(allText.length / 4)),
        output_tokens: 72,
        cache_creation_input_tokens: cacheCreation,
        cache_read_input_tokens: cacheRead,
      },
    };
    pushTrace({
      endpoint: '/v1/messages',
      model,
      status: 200,
      stop_reason: 'tool_use',
      tools: [chosen.name],
      cacheCreation,
      cacheRead,
    });
    return { status: 200, headers: {}, payload: response };
  }

  // Final turn: synthesize grounded response incorporating any tool_results
  const hasErrorResult = toolResults.some((r) => r.is_error === true);
  const summaryLines = toolResults.map((r) => extractText(r.content)).filter(Boolean);
  const text = hasErrorResult
    ? `Tool reported an error (${summaryLines.join('; ')}). Escalating to a human operator per reliability policy.`
    : summaryLines.length > 0
      ? `Completed workflow using grounded tool output: ${summaryLines.join(' | ')}`
      : `Grounded response from local CCAR-F mock Messages API (model=${model}).`;

  const response = {
    id: `msg_${crypto.randomBytes(6).toString('hex')}`,
    type: 'message',
    role: 'assistant',
    model,
    content: [{ type: 'text', text }],
    stop_reason: 'end_turn',
    usage: {
      input_tokens: Math.max(110, Math.ceil(allText.length / 4)),
      output_tokens: 64,
      cache_creation_input_tokens: cacheCreation,
      cache_read_input_tokens: cacheRead,
    },
  };
  pushTrace({
    endpoint: '/v1/messages',
    model,
    status: 200,
    stop_reason: 'end_turn',
    tools: [],
    cacheCreation,
    cacheRead,
  });
  return { status: 200, headers: {}, payload: response };
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderHtml() {
  const rows = traces
    .map(
      (t) =>
        `<tr><td>${escapeHtml(t.timestamp)}</td><td>${escapeHtml(t.endpoint)}</td><td>${escapeHtml(t.model || '-')}</td><td>${escapeHtml(t.status)}</td><td><code>${escapeHtml(t.stop_reason || '-')}</code></td><td>${escapeHtml((t.tools || []).join(', ') || '-')}</td><td>write=${escapeHtml(t.cacheCreation || 0)} / read=${escapeHtml(t.cacheRead || 0)}</td></tr>`
    )
    .join('');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Askesis — CCAR-F Local Messages API & Trace Inspector</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; margin: 24px; }
    h1 { font-size: 18px; margin-bottom: 4px; }
    p { color: #8b949e; font-size: 13px; margin-top: 0; }
    .meta { display: flex; gap: 16px; margin: 16px 0; font-size: 13px; }
    .pill { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 6px 10px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 12px; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #21262d; }
    th { color: #8b949e; }
    code { color: #79c0ff; }
  </style>
</head>
<body>
  <h1>CCAR-F Local Anthropic Messages API &amp; Trace Inspector</h1>
  <p>Zero-cost local emulator speaking <code>/v1/messages</code> &amp; <code>/v1/messages/batches</code> for agentic loops, tool_use, prompt caching, and retry labs.</p>
  <div class="meta">
    <div class="pill">Endpoint: <code>http://mock-claude:8090</code></div>
    <div class="pill">Traces recorded: <strong>${traces.length}</strong></div>
    <div class="pill">Cached prefixes: <strong>${cachePrefixes.size}</strong></div>
    <div class="pill">Batches: <strong>${batches.size}</strong></div>
  </div>
  <table>
    <thead><tr><th>Time</th><th>Endpoint</th><th>Model</th><th>HTTP</th><th>stop_reason</th><th>Tools</th><th>Prompt Cache</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="7">No API requests recorded yet. Run a CCAR-F lab step in the terminal and refresh.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  if (req.method === 'GET' && url.pathname === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, service: 'mock-claude', traces: traces.length }));
    return;
  }
  if (req.method === 'GET' && url.pathname === '/api/traces') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ traces, cachedPrefixes: cachePrefixes.size, batches: batches.size }));
    return;
  }
  if (req.method === 'POST' && url.pathname === '/api/reset') {
    traces.length = 0;
    cachePrefixes.clear();
    failedOnceKeys.clear();
    batches.clear();
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  if (req.method === 'GET' && url.pathname === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(renderHtml());
    return;
  }
  if (req.method === 'POST' && url.pathname === '/v1/messages') {
    try {
      const body = await readJsonBody(req);
      const result = handleMessages(req, body);
      res.writeHead(result.status, { 'content-type': 'application/json', ...result.headers });
      res.end(JSON.stringify(result.payload));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ type: 'error', error: { type: 'invalid_request_error', message: String(err) } }));
    }
    return;
  }
  if (req.method === 'POST' && url.pathname === '/v1/messages/batches') {
    try {
      const body = await readJsonBody(req);
      const requests = Array.isArray(body.requests) ? body.requests : [];
      const id = `msgbatch_${crypto.randomBytes(6).toString('hex')}`;
      const results = requests.map((r) => ({
        custom_id: r.custom_id,
        result: {
          type: 'succeeded',
          message: handleMessages(req, r.params || {}).payload,
        },
      }));
      const batch = {
        id,
        type: 'message_batch',
        processing_status: 'ended',
        request_counts: {
          processing: 0,
          succeeded: results.length,
          errored: 0,
          canceled: 0,
          expired: 0,
        },
        results,
      };
      batches.set(id, batch);
      pushTrace({ endpoint: '/v1/messages/batches', model: 'batch', status: 200, stop_reason: `ended(${results.length})` });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(batch));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ type: 'error', error: { type: 'invalid_request_error', message: String(err) } }));
    }
    return;
  }
  if (req.method === 'GET' && url.pathname.startsWith('/v1/messages/batches/')) {
    const id = url.pathname.split('/').pop();
    const batch = id ? batches.get(id) : null;
    if (!batch) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ type: 'error', error: { type: 'not_found_error', message: 'Batch not found' } }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(batch));
    return;
  }
  res.writeHead(404, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`mock-claude listening on :${PORT}`);
});
