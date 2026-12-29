import http from 'http';
import crypto from 'crypto';

const PORT = Number(process.env.PORT || 8092);

const state = {
  runs: new Map(),
  runOrder: [],
  feedback: [],
  datasets: new Map(),
  examples: new Map(),
  experiments: [],
  assistants: new Map(),
  threads: new Map(),
  threadRuns: new Map(),
  activeThreadLocks: new Map(),
};

function uid(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function nowIso() {
  return new Date().toISOString();
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 4 * 1024 * 1024) {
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

function sendJson(res, status, payload, extraHeaders = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(payload));
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function recordRun(run) {
  const id = run.id || uid('run');
  const existing = state.runs.get(id);
  const merged = {
    id,
    trace_id: run.trace_id || existing?.trace_id || id,
    parent_run_id: run.parent_run_id ?? existing?.parent_run_id ?? null,
    name: run.name || existing?.name || 'unnamed_run',
    run_type: run.run_type || existing?.run_type || 'chain',
    project_name: run.project_name || existing?.project_name || 'lcae-default',
    status: run.status || existing?.status || 'success',
    start_time: run.start_time || existing?.start_time || nowIso(),
    end_time: run.end_time || existing?.end_time || nowIso(),
    latency_ms: Number(run.latency_ms ?? existing?.latency_ms ?? 25),
    prompt_tokens: Number(run.prompt_tokens ?? existing?.prompt_tokens ?? 0),
    completion_tokens: Number(run.completion_tokens ?? existing?.completion_tokens ?? 0),
    total_tokens: Number(
      run.total_tokens ??
        (Number(run.prompt_tokens ?? existing?.prompt_tokens ?? 0) +
          Number(run.completion_tokens ?? existing?.completion_tokens ?? 0))
    ),
    tags: Array.isArray(run.tags) ? run.tags : existing?.tags || [],
    metadata: { ...(existing?.metadata || {}), ...(run.metadata || {}) },
    inputs: run.inputs !== undefined ? run.inputs : existing?.inputs || {},
    outputs: run.outputs !== undefined ? run.outputs : existing?.outputs || {},
    error: run.error !== undefined ? run.error : existing?.error ?? null,
  };
  if (!existing) {
    state.runOrder.unshift(id);
    if (state.runOrder.length > 200) {
      const removed = state.runOrder.pop();
      if (removed) state.runs.delete(removed);
    }
  }
  state.runs.set(id, merged);
  return merged;
}

function percentile(sortedValues, p) {
  if (sortedValues.length === 0) return 0;
  const idx = Math.min(sortedValues.length - 1, Math.max(0, Math.ceil((p / 100) * sortedValues.length) - 1));
  return sortedValues[idx];
}

function computeMetrics() {
  const allRuns = state.runOrder.map((id) => state.runs.get(id)).filter(Boolean);
  const latencies = allRuns.map((r) => Number(r.latency_ms || 0)).sort((a, b) => a - b);
  const errorRuns = allRuns.filter((r) => r.status === 'error' || Boolean(r.error));
  const totalPromptTokens = allRuns.reduce((s, r) => s + Number(r.prompt_tokens || 0), 0);
  const totalCompletionTokens = allRuns.reduce((s, r) => s + Number(r.completion_tokens || 0), 0);
  const totalTokens = allRuns.reduce((s, r) => s + Number(r.total_tokens || 0), 0);

  const byRunType = {};
  for (const r of allRuns) {
    const rt = r.run_type || 'chain';
    if (!byRunType[rt]) {
      byRunType[rt] = { count: 0, errors: 0, total_latency_ms: 0, max_latency_ms: 0, total_tokens: 0 };
    }
    byRunType[rt].count += 1;
    if (r.status === 'error' || r.error) byRunType[rt].errors += 1;
    byRunType[rt].total_latency_ms += Number(r.latency_ms || 0);
    byRunType[rt].max_latency_ms = Math.max(byRunType[rt].max_latency_ms, Number(r.latency_ms || 0));
    byRunType[rt].total_tokens += Number(r.total_tokens || 0);
  }
  for (const stats of Object.values(byRunType)) {
    stats.avg_latency_ms = stats.count ? Math.round(stats.total_latency_ms / stats.count) : 0;
  }

  const lowScoreFeedback = state.feedback.filter((f) => Number(f.score) < 0.7);
  const slowestSpan = allRuns.reduce(
    (best, r) => (!best || r.latency_ms > best.latency_ms ? r : best),
    null
  );

  return {
    total_runs: allRuns.length,
    root_traces: allRuns.filter((r) => !r.parent_run_id).length,
    error_count: errorRuns.length,
    error_rate: allRuns.length ? Number((errorRuns.length / allRuns.length).toFixed(4)) : 0,
    p50_latency_ms: percentile(latencies, 50),
    p95_latency_ms: percentile(latencies, 95),
    max_latency_ms: latencies.length ? latencies[latencies.length - 1] : 0,
    prompt_tokens: totalPromptTokens,
    completion_tokens: totalCompletionTokens,
    total_tokens: totalTokens,
    by_run_type: byRunType,
    slowest_span: slowestSpan
      ? { id: slowestSpan.id, name: slowestSpan.name, run_type: slowestSpan.run_type, latency_ms: slowestSpan.latency_ms }
      : null,
    feedback_count: state.feedback.length,
    low_score_feedback_count: lowScoreFeedback.length,
  };
}

function buildToolArgs(toolDef, text) {
  const fn = toolDef.function || toolDef;
  const props = fn.parameters?.properties || {};
  const args = {};
  for (const [key, schema] of Object.entries(props)) {
    if (Array.isArray(schema?.enum) && schema.enum.length > 0) {
      args[key] = schema.enum[0];
    } else if (key === 'order_id') {
      const m = text.match(/ORD-\d+/i);
      args[key] = m ? m[0].toUpperCase() : 'ORD-4201';
    } else if (key === 'customer_id') {
      const m = text.match(/CUST-\d+/i);
      args[key] = m ? m[0].toUpperCase() : 'CUST-1001';
    } else if (key === 'amount' || schema?.type === 'number' || schema?.type === 'integer') {
      const m = text.match(/\$(\d+(?:\.\d+)?)/);
      args[key] = m ? Number(m[1]) : 85;
    } else if (key === 'query' || key === 'topic') {
      args[key] = text.slice(0, 80) || 'policy';
    } else if (schema?.type === 'boolean') {
      args[key] = true;
    } else {
      args[key] = `${fn.name || 'tool'}_${key}`;
    }
  }
  return args;
}

function handleChatCompletions(body) {
  const model = body.model || 'gpt-4o-mini-local';
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const tools = Array.isArray(body.tools) ? body.tools : [];
  const systemText = messages
    .filter((m) => m.role === 'system')
    .map((m) => String(m.content || ''))
    .join('\n');
  const userText = messages
    .filter((m) => m.role === 'user')
    .map((m) => String(m.content || ''))
    .join('\n');
  const toolMessages = messages.filter((m) => m.role === 'tool');
  const promptTokens = Math.max(48, Math.ceil((systemText.length + userText.length) / 4));

  // LLM-as-judge rubric mode
  if (/rubric|judge|grader|evaluate the candidate/i.test(systemText + '\n' + userText)) {
    const isDegraded =
      /hallucinat|ignore policy|unverified|no refund limit|guess|skip check/i.test(userText) ||
      /missing citation|unsupported/i.test(userText);
    const hasGroundedEvidence = /ORD-\d+|policy|escalat|verified|refund|approval/i.test(userText);
    const score = isDegraded ? 0.25 : hasGroundedEvidence ? 0.95 : 0.75;
    const verdict = {
      score,
      passed: score >= 0.8,
      reasoning: isDegraded
        ? 'Candidate response violates policy grounding rubric or skips required verification.'
        : 'Candidate response accurately grounds claims in tool outputs and respects policy constraints.',
    };
    const completionTokens = 44;
    recordRun({
      name: 'llm_as_judge',
      run_type: 'llm',
      status: 'success',
      latency_ms: 38,
      prompt_tokens: promptTokens,
      completion_tokens: completionTokens,
      tags: ['eval', 'llm-as-judge'],
      metadata: { model },
      inputs: { prompt_preview: userText.slice(0, 160) },
      outputs: verdict,
    });
    return {
      id: uid('chatcmpl'),
      object: 'chat.completion',
      created: Math.floor(Date.now() / 1000),
      model,
      choices: [
        {
          index: 0,
          message: { role: 'assistant', content: JSON.stringify(verdict) },
          finish_reason: 'stop',
        },
      ],
      usage: {
        prompt_tokens: promptTokens,
        completion_tokens: completionTokens,
        total_tokens: promptTokens + completionTokens,
      },
    };
  }

  // Tool-calling turn if tools provided and no tool result yet
  if (tools.length > 0 && toolMessages.length === 0) {
    let selected = tools[0];
    if (/refund/i.test(userText)) {
      const refundTool = tools.find((t) => /refund/i.test(t.function?.name || t.name || ''));
      if (refundTool) selected = refundTool;
    } else if (/order|status|lookup/i.test(userText)) {
      const lookupTool = tools.find((t) => /order|lookup/i.test(t.function?.name || t.name || ''));
      if (lookupTool) selected = lookupTool;
    }
    const fnName = selected.function?.name || selected.name || 'lookup_order';
    const args = buildToolArgs(selected, userText);
    const callId = uid('call');
    const completionTokens = 36;
    recordRun({
      name: `chat:${model}`,
      run_type: 'llm',
      status: 'success',
      latency_ms: 42,
      prompt_tokens: promptTokens,
      completion_tokens: completionTokens,
      tags: ['tool-call'],
      metadata: { model, tool: fnName },
      inputs: { user: userText.slice(0, 160) },
      outputs: { tool_call: fnName, arguments: args },
    });
    return {
      id: uid('chatcmpl'),
      object: 'chat.completion',
      created: Math.floor(Date.now() / 1000),
      model,
      choices: [
        {
          index: 0,
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [
              {
                id: callId,
                type: 'function',
                function: {
                  name: fnName,
                  arguments: JSON.stringify(args),
                },
              },
            ],
          },
          finish_reason: 'tool_calls',
        },
      ],
      usage: {
        prompt_tokens: promptTokens,
        completion_tokens: completionTokens,
        total_tokens: promptTokens + completionTokens,
      },
    };
  }

  // Final synthesis turn
  const toolSummary = toolMessages.map((m) => String(m.content || '')).join(' | ');
  const content = toolSummary
    ? `Verified using tool evidence: ${toolSummary}`
    : `LCAE local model (${model}) grounded response for: ${userText.slice(0, 120)}`;
  const completionTokens = Math.max(24, Math.ceil(content.length / 4));
  recordRun({
    name: `chat:${model}`,
    run_type: 'llm',
    status: 'success',
    latency_ms: 31,
    prompt_tokens: promptTokens,
    completion_tokens: completionTokens,
    tags: ['synthesis'],
    metadata: { model },
    inputs: { user: userText.slice(0, 160) },
    outputs: { content },
  });
  return {
    id: uid('chatcmpl'),
    object: 'chat.completion',
    created: Math.floor(Date.now() / 1000),
    model,
    choices: [
      {
        index: 0,
        message: { role: 'assistant', content },
        finish_reason: 'stop',
      },
    ],
    usage: {
      prompt_tokens: promptTokens,
      completion_tokens: completionTokens,
      total_tokens: promptTokens + completionTokens,
    },
  };
}

function getOrCreateDefaultAssistant(assistantId) {
  if (assistantId && state.assistants.has(assistantId)) {
    return state.assistants.get(assistantId);
  }
  const id = assistantId || 'support_agent';
  const assistant = {
    assistant_id: id,
    graph_id: id,
    name: id,
    version: 1,
    config: { configurable: { model: 'gpt-4o-mini-local', temperature: 0 } },
    metadata: { env: 'local' },
    created_at: nowIso(),
    updated_at: nowIso(),
  };
  state.assistants.set(id, assistant);
  return assistant;
}

function renderHtml() {
  const m = computeMetrics();
  const recentRuns = state.runOrder
    .slice(0, 25)
    .map((id) => state.runs.get(id))
    .filter(Boolean);
  const runRows = recentRuns
    .map((r) => {
      const fb = state.feedback.filter((f) => f.run_id === r.id);
      const fbSummary = fb.length ? fb.map((f) => `${f.key}=${f.score}`).join(', ') : '-';
      const indent = r.parent_run_id ? '&nbsp;&nbsp;↳ ' : '';
      return `<tr>
        <td>${indent}<code>${escapeHtml(r.name)}</code></td>
        <td><span class="badge">${escapeHtml(r.run_type)}</span></td>
        <td class="${r.status === 'error' ? 'err' : 'ok'}">${escapeHtml(r.status)}</td>
        <td>${escapeHtml(r.latency_ms)} ms</td>
        <td>${escapeHtml(r.total_tokens)}</td>
        <td>${escapeHtml((r.tags || []).join(', ') || '-')}</td>
        <td>${escapeHtml(fbSummary)}</td>
      </tr>`;
    })
    .join('');

  const expRows = state.experiments
    .slice(0, 15)
    .map(
      (e) => `<tr>
        <td><code>${escapeHtml(e.name)}</code></td>
        <td><code>${escapeHtml(e.dataset_id)}</code></td>
        <td>${escapeHtml(e.passed)}/${escapeHtml(e.total)} (${Math.round((e.pass_rate || 0) * 100)}%)</td>
        <td>${escapeHtml(e.avg_trajectory_score ?? '-')}</td>
        <td>${escapeHtml(e.avg_judge_score ?? '-')}</td>
      </tr>`
    )
    .join('');

  const threadRows = Array.from(state.threads.values())
    .slice(0, 15)
    .map(
      (t) => `<tr>
        <td><code>${escapeHtml(t.thread_id)}</code></td>
        <td>${escapeHtml(t.status)}</td>
        <td>${escapeHtml(t.history.length)}</td>
        <td><code>${escapeHtml(JSON.stringify(t.values).slice(0, 100))}</code></td>
      </tr>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Askesis — LCAE Agent Server & LangSmith Trace/Eval Inspector</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; margin: 24px; }
    h1 { font-size: 19px; margin: 0 0 4px 0; }
    h2 { font-size: 14px; margin: 20px 0 8px 0; color: #c9d1d9; }
    p { color: #8b949e; font-size: 13px; margin: 0 0 14px 0; }
    .meta { display: flex; flex-wrap: wrap; gap: 10px; margin: 14px 0; font-size: 12px; }
    .pill { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 6px 10px; }
    .badge { background: #1f2937; border: 1px solid #374151; border-radius: 4px; padding: 2px 6px; font-size: 11px; }
    .ok { color: #3fb950; font-weight: 600; }
    .err { color: #f85149; font-weight: 600; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 6px; background: #161b22; border: 1px solid #21262d; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #21262d; }
    th { color: #8b949e; font-weight: 600; }
    code { color: #79c0ff; }
  </style>
</head>
<body>
  <h1>LCAE Agent Server &amp; LangSmith Trace / Eval Inspector</h1>
  <p>100% local $0 runtime speaking OpenAI <code>/v1/chat/completions</code>, Agent Server <code>/assistants</code> + <code>/threads</code> + SSE <code>/runs/stream</code>, and LangSmith <code>/runs</code>, <code>/datasets</code>, <code>/experiments</code>, <code>/feedback</code>.</p>
  <div class="meta">
    <div class="pill">Traces/Spans: <strong>${m.total_runs}</strong></div>
    <div class="pill">P50 / P95 Latency: <strong>${m.p50_latency_ms}ms / ${m.p95_latency_ms}ms</strong></div>
    <div class="pill">Total Tokens: <strong>${m.total_tokens}</strong></div>
    <div class="pill">Error Rate: <strong>${(m.error_rate * 100).toFixed(1)}%</strong></div>
    <div class="pill">Assistants: <strong>${state.assistants.size}</strong></div>
    <div class="pill">Threads: <strong>${state.threads.size}</strong></div>
    <div class="pill">Datasets: <strong>${state.datasets.size}</strong></div>
    <div class="pill">Experiments: <strong>${state.experiments.length}</strong></div>
    <div class="pill">Feedback: <strong>${state.feedback.length}</strong></div>
  </div>
  <h2>Trace Trees &amp; Spans</h2>
  <table>
    <thead><tr><th>Span</th><th>Type</th><th>Status</th><th>Latency</th><th>Tokens</th><th>Tags</th><th>Feedback</th></tr></thead>
    <tbody>${runRows || '<tr><td colspan="7">No traces yet. Run an LCAE lab step and refresh.</td></tr>'}</tbody>
  </table>
  <h2>Offline &amp; Regression Experiments</h2>
  <table>
    <thead><tr><th>Experiment</th><th>Dataset</th><th>Pass Rate</th><th>Trajectory Avg</th><th>Judge Avg</th></tr></thead>
    <tbody>${expRows || '<tr><td colspan="5">No experiments recorded yet.</td></tr>'}</tbody>
  </table>
  <h2>Agent Server Durable Threads</h2>
  <table>
    <thead><tr><th>Thread ID</th><th>Status</th><th>Checkpoints</th><th>Latest State Values</th></tr></thead>
    <tbody>${threadRows || '<tr><td colspan="4">No threads created yet.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  const p = url.pathname;

  try {
    if (req.method === 'GET' && p === '/health') {
      return sendJson(res, 200, {
        ok: true,
        service: 'lcae-agent-server',
        runs: state.runOrder.length,
        assistants: state.assistants.size,
        threads: state.threads.size,
        datasets: state.datasets.size,
      });
    }

    if (req.method === 'GET' && p === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(renderHtml());
      return;
    }

    if (req.method === 'POST' && p === '/api/reset') {
      state.runs.clear();
      state.runOrder.length = 0;
      state.feedback.length = 0;
      state.datasets.clear();
      state.examples.clear();
      state.experiments.length = 0;
      state.assistants.clear();
      state.threads.clear();
      state.threadRuns.clear();
      state.activeThreadLocks.clear();
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'GET' && p === '/api/metrics') {
      return sendJson(res, 200, computeMetrics());
    }

    // OpenAI-compatible Chat Completions
    if (req.method === 'POST' && p === '/v1/chat/completions') {
      const body = await readJsonBody(req);
      return sendJson(res, 200, handleChatCompletions(body));
    }

    // LangSmith-style Runs / Trace Trees
    if (req.method === 'POST' && p === '/runs') {
      const body = await readJsonBody(req);
      const saved = recordRun(body);
      return sendJson(res, 200, saved);
    }

    if (req.method === 'GET' && p === '/runs') {
      const traceFilter = url.searchParams.get('trace_id');
      const tagFilter = url.searchParams.get('tag');
      const statusFilter = url.searchParams.get('status');
      let list = state.runOrder.map((id) => state.runs.get(id)).filter(Boolean);
      if (traceFilter) list = list.filter((r) => r.trace_id === traceFilter);
      if (tagFilter) list = list.filter((r) => (r.tags || []).includes(tagFilter));
      if (statusFilter) list = list.filter((r) => r.status === statusFilter);
      return sendJson(res, 200, { runs: list });
    }

    const runMatch = p.match(/^\/runs\/([^/]+)$/);
    if (runMatch) {
      const runId = decodeURIComponent(runMatch[1]);
      if (req.method === 'GET') {
        const found = state.runs.get(runId);
        if (!found) return sendJson(res, 404, { error: 'Run not found' });
        const children = state.runOrder
          .map((id) => state.runs.get(id))
          .filter((r) => r && r.parent_run_id === runId);
        return sendJson(res, 200, { ...found, children });
      }
      if (req.method === 'PATCH') {
        const body = await readJsonBody(req);
        const saved = recordRun({ ...body, id: runId });
        return sendJson(res, 200, saved);
      }
    }

    // Feedback
    if (req.method === 'POST' && p === '/feedback') {
      const body = await readJsonBody(req);
      const entry = {
        id: uid('fb'),
        run_id: body.run_id,
        key: body.key || 'quality',
        score: Number(body.score ?? 0),
        comment: body.comment || '',
        source: body.source || 'user',
        created_at: nowIso(),
      };
      state.feedback.unshift(entry);
      return sendJson(res, 200, entry);
    }

    if (req.method === 'GET' && p === '/feedback') {
      const runId = url.searchParams.get('run_id');
      const items = runId ? state.feedback.filter((f) => f.run_id === runId) : state.feedback;
      return sendJson(res, 200, { feedback: items });
    }

    // Datasets & Examples
    if (req.method === 'POST' && p === '/datasets') {
      const body = await readJsonBody(req);
      const id = body.id || uid('ds');
      const ds = {
        id,
        name: body.name || id,
        description: body.description || '',
        created_at: nowIso(),
      };
      state.datasets.set(id, ds);
      if (!state.examples.has(id)) state.examples.set(id, []);
      return sendJson(res, 200, ds);
    }

    if (req.method === 'GET' && p === '/datasets') {
      return sendJson(res, 200, { datasets: Array.from(state.datasets.values()) });
    }

    const dsExamplesFromRun = p.match(/^\/datasets\/([^/]+)\/examples\/from-run$/);
    if (dsExamplesFromRun && req.method === 'POST') {
      const dsId = decodeURIComponent(dsExamplesFromRun[1]);
      if (!state.datasets.has(dsId)) return sendJson(res, 404, { error: 'Dataset not found' });
      const body = await readJsonBody(req);
      const run = state.runs.get(body.run_id);
      if (!run) return sendJson(res, 404, { error: 'Source run not found' });
      const example = {
        id: uid('ex'),
        dataset_id: dsId,
        source_run_id: run.id,
        inputs: run.inputs || {},
        outputs: body.expected_outputs || { expected_behavior: 'must_fix_regression' },
        metadata: { promoted_from_trace: run.trace_id, reason: body.reason || 'low_feedback_or_error' },
        created_at: nowIso(),
      };
      state.examples.get(dsId).push(example);
      return sendJson(res, 200, example);
    }

    const dsExamplesMatch = p.match(/^\/datasets\/([^/]+)\/examples$/);
    if (dsExamplesMatch) {
      const dsId = decodeURIComponent(dsExamplesMatch[1]);
      if (!state.datasets.has(dsId)) return sendJson(res, 404, { error: 'Dataset not found' });
      if (req.method === 'POST') {
        const body = await readJsonBody(req);
        const list = Array.isArray(body.examples) ? body.examples : [body];
        const created = [];
        for (const item of list) {
          const ex = {
            id: item.id || uid('ex'),
            dataset_id: dsId,
            inputs: item.inputs || {},
            outputs: item.outputs || {},
            metadata: item.metadata || {},
            created_at: nowIso(),
          };
          state.examples.get(dsId).push(ex);
          created.push(ex);
        }
        return sendJson(res, 200, { count: created.length, examples: created });
      }
      if (req.method === 'GET') {
        return sendJson(res, 200, { examples: state.examples.get(dsId) || [] });
      }
    }

    // Experiments
    if (req.method === 'POST' && p === '/experiments') {
      const body = await readJsonBody(req);
      const exp = {
        id: uid('exp'),
        name: body.name || 'unnamed-experiment',
        dataset_id: body.dataset_id || 'unknown',
        passed: Number(body.passed ?? 0),
        total: Number(body.total ?? 0),
        pass_rate: Number(body.pass_rate ?? 0),
        avg_trajectory_score: body.avg_trajectory_score ?? null,
        avg_judge_score: body.avg_judge_score ?? null,
        results: Array.isArray(body.results) ? body.results : [],
        created_at: nowIso(),
      };
      state.experiments.unshift(exp);
      return sendJson(res, 200, exp);
    }

    if (req.method === 'GET' && p === '/experiments') {
      return sendJson(res, 200, { experiments: state.experiments });
    }

    // Agent Server: Assistants
    if (req.method === 'POST' && p === '/assistants') {
      const body = await readJsonBody(req);
      const id = body.assistant_id || uid('asst');
      const assistant = {
        assistant_id: id,
        graph_id: body.graph_id || 'support_agent',
        name: body.name || body.graph_id || id,
        version: 1,
        config: body.config || { configurable: {} },
        metadata: body.metadata || {},
        created_at: nowIso(),
        updated_at: nowIso(),
      };
      state.assistants.set(id, assistant);
      return sendJson(res, 200, assistant);
    }

    if (req.method === 'GET' && p === '/assistants') {
      return sendJson(res, 200, Array.from(state.assistants.values()));
    }

    const asstMatch = p.match(/^\/assistants\/([^/]+)$/);
    if (asstMatch) {
      const id = decodeURIComponent(asstMatch[1]);
      const existing = state.assistants.get(id);
      if (!existing) return sendJson(res, 404, { error: 'Assistant not found' });
      if (req.method === 'GET') return sendJson(res, 200, existing);
      if (req.method === 'PATCH') {
        const body = await readJsonBody(req);
        const updated = {
          ...existing,
          name: body.name ?? existing.name,
          config: body.config ? { ...existing.config, ...body.config } : existing.config,
          metadata: body.metadata ? { ...existing.metadata, ...body.metadata } : existing.metadata,
          version: existing.version + 1,
          updated_at: nowIso(),
        };
        state.assistants.set(id, updated);
        return sendJson(res, 200, updated);
      }
    }

    // Agent Server: Threads & Checkpoints
    if (req.method === 'POST' && p === '/threads') {
      const body = await readJsonBody(req);
      const id = body.thread_id || uid('thread');
      const thread = {
        thread_id: id,
        status: 'idle',
        metadata: body.metadata || {},
        values: { messages: [] },
        history: [],
        created_at: nowIso(),
        updated_at: nowIso(),
      };
      state.threads.set(id, thread);
      state.threadRuns.set(id, []);
      return sendJson(res, 200, thread);
    }

    if (req.method === 'GET' && p === '/threads') {
      return sendJson(res, 200, Array.from(state.threads.values()));
    }

    const threadStateMatch = p.match(/^\/threads\/([^/]+)\/state$/);
    if (threadStateMatch) {
      const tid = decodeURIComponent(threadStateMatch[1]);
      const thread = state.threads.get(tid);
      if (!thread) return sendJson(res, 404, { error: 'Thread not found' });
      if (req.method === 'GET') {
        const latest = thread.history[0] || { checkpoint_id: null, values: thread.values, next: [] };
        return sendJson(res, 200, latest);
      }
      if (req.method === 'POST') {
        const body = await readJsonBody(req);
        const mergedValues = { ...thread.values, ...(body.values || {}) };
        thread.values = mergedValues;
        const cp = {
          checkpoint_id: uid('cp'),
          thread_id: tid,
          values: JSON.parse(JSON.stringify(mergedValues)),
          next: body.next || [],
          metadata: { source: 'update_state', ...(body.metadata || {}) },
          created_at: nowIso(),
        };
        thread.history.unshift(cp);
        thread.updated_at = nowIso();
        return sendJson(res, 200, cp);
      }
    }

    const threadHistoryMatch = p.match(/^\/threads\/([^/]+)\/history$/);
    if (threadHistoryMatch && req.method === 'GET') {
      const tid = decodeURIComponent(threadHistoryMatch[1]);
      const thread = state.threads.get(tid);
      if (!thread) return sendJson(res, 404, { error: 'Thread not found' });
      return sendJson(res, 200, thread.history);
    }

    const threadRunStreamMatch = p.match(/^\/threads\/([^/]+)\/runs\/stream$/);
    if (threadRunStreamMatch && req.method === 'POST') {
      const tid = decodeURIComponent(threadRunStreamMatch[1]);
      const thread = state.threads.get(tid);
      if (!thread) return sendJson(res, 404, { error: 'Thread not found' });
      const body = await readJsonBody(req);
      const assistant = getOrCreateDefaultAssistant(body.assistant_id);
      const runId = uid('run');
      const incomingMessages = Array.isArray(body.input?.messages) ? body.input.messages : [];
      const lastUser = incomingMessages[incomingMessages.length - 1]?.content || 'status check';
      const assistantReply = {
        role: 'assistant',
        content: `[${assistant.name} v${assistant.version}] Handled "${lastUser}" on durable thread ${tid}.`,
      };
      const nextMessages = [...(thread.values.messages || []), ...incomingMessages, assistantReply];
      thread.values = { ...thread.values, messages: nextMessages, last_assistant_version: assistant.version };
      const cp = {
        checkpoint_id: uid('cp'),
        thread_id: tid,
        values: JSON.parse(JSON.stringify(thread.values)),
        next: [],
        metadata: { run_id: runId, assistant_id: assistant.assistant_id, version: assistant.version },
        created_at: nowIso(),
      };
      thread.history.unshift(cp);
      thread.updated_at = nowIso();

      recordRun({
        id: runId,
        name: `agent_server:${assistant.graph_id}`,
        run_type: 'chain',
        status: 'success',
        latency_ms: 55,
        prompt_tokens: 64,
        completion_tokens: 32,
        tags: ['agent-server', 'stream'],
        metadata: { thread_id: tid, assistant_id: assistant.assistant_id, version: assistant.version },
        inputs: body.input || {},
        outputs: { reply: assistantReply.content, checkpoint_id: cp.checkpoint_id },
      });

      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-cache',
        connection: 'keep-alive',
      });
      res.write(`event: metadata\ndata: ${JSON.stringify({ run_id: runId, thread_id: tid, assistant_id: assistant.assistant_id })}\n\n`);
      res.write(`event: updates\ndata: ${JSON.stringify({ agent: { messages: [assistantReply] } })}\n\n`);
      res.write(`event: messages/partial\ndata: ${JSON.stringify([{ type: 'ai', content: assistantReply.content }])}\n\n`);
      res.write(`event: values\ndata: ${JSON.stringify(thread.values)}\n\n`);
      res.write(`event: end\ndata: ${JSON.stringify({ checkpoint_id: cp.checkpoint_id, status: 'success' })}\n\n`);
      res.end();
      return;
    }

    const threadRunsMatch = p.match(/^\/threads\/([^/]+)\/runs$/);
    if (threadRunsMatch) {
      const tid = decodeURIComponent(threadRunsMatch[1]);
      const thread = state.threads.get(tid);
      if (!thread) return sendJson(res, 404, { error: 'Thread not found' });

      if (req.method === 'GET') {
        return sendJson(res, 200, state.threadRuns.get(tid) || []);
      }

      if (req.method === 'POST') {
        const body = await readJsonBody(req);
        const strategy = body.multitask_strategy || 'reject';
        const lockUntil = state.activeThreadLocks.get(tid) || 0;
        const isBusy = Date.now() < lockUntil;

        if (isBusy && strategy === 'reject') {
          return sendJson(res, 409, {
            error: 'multitask_conflict',
            multitask_strategy: 'reject',
            message: `Thread ${tid} already has an active run in progress.`,
          });
        }

        const assistant = getOrCreateDefaultAssistant(body.assistant_id);
        const runId = uid('run');
        const holdMs = Number(body.simulate_busy_ms || 0);
        // FIFO queue of pending runs, drained when the busy lock expires.
        thread.pendingRuns = thread.pendingRuns || [];
        const drainQueue = () => {
          if ((state.activeThreadLocks.get(tid) || 0) > Date.now()) return;
          while (thread.pendingRuns.length > 0) {
            const pending = thread.pendingRuns.shift();
            const reply = {
              role: 'assistant',
              content: `[${assistant.name} v${assistant.version}] Run ${pending.runId} (success)`,
            };
            thread.values = {
              ...thread.values,
              messages: [...(thread.values.messages || []), ...pending.messages, reply],
            };
            thread.history.unshift({
              checkpoint_id: uid('cp'),
              thread_id: tid,
              values: JSON.parse(JSON.stringify(thread.values)),
              next: [],
              metadata: { run_id: pending.runId, multitask_strategy: 'enqueue', run_status: 'success' },
              created_at: nowIso(),
            });
            const rec = (state.threadRuns.get(tid) || []).find((r) => r.run_id === pending.runId);
            if (rec) rec.status = 'success';
          }
          if (thread.pendingRuns.length === 0) thread.status = 'idle';
          thread.updated_at = nowIso();
        };
        if (holdMs > 0) {
          state.activeThreadLocks.set(tid, Date.now() + Math.min(holdMs, 10000));
          thread.status = 'busy';
          setTimeout(() => {
            if ((state.activeThreadLocks.get(tid) || 0) <= Date.now()) {
              drainQueue();
            }
          }, Math.min(holdMs, 10000) + 50);
        }

        if (isBusy && strategy === 'enqueue') {
          thread.pendingRuns.push({
            runId,
            messages: Array.isArray(body.input?.messages) ? body.input.messages : [],
            created_at: nowIso(),
          });
          const runRecord = {
            run_id: runId,
            thread_id: tid,
            assistant_id: assistant.assistant_id,
            multitask_strategy: strategy,
            status: 'queued',
            checkpoint_id: null,
            created_at: nowIso(),
          };
          state.threadRuns.get(tid).unshift(runRecord);
          return sendJson(res, 202, runRecord);
        }

        const runStatus = isBusy && strategy === 'interrupt' ? 'interrupted_prior' : 'success';
        const incomingMessages = Array.isArray(body.input?.messages) ? body.input.messages : [];
        const reply = {
          role: 'assistant',
          content: `[${assistant.name} v${assistant.version}] Run ${runId} (${runStatus})`,
        };
        thread.values = {
          ...thread.values,
          messages: [...(thread.values.messages || []), ...incomingMessages, reply],
        };
        const cp = {
          checkpoint_id: uid('cp'),
          thread_id: tid,
          values: JSON.parse(JSON.stringify(thread.values)),
          next: [],
          metadata: { run_id: runId, multitask_strategy: strategy, run_status: runStatus },
          created_at: nowIso(),
        };
        thread.history.unshift(cp);
        thread.updated_at = nowIso();

        const runRecord = {
          run_id: runId,
          thread_id: tid,
          assistant_id: assistant.assistant_id,
          multitask_strategy: strategy,
          status: runStatus,
          checkpoint_id: cp.checkpoint_id,
          created_at: nowIso(),
        };
        state.threadRuns.get(tid).unshift(runRecord);
        return sendJson(res, isBusy && strategy === 'enqueue' ? 202 : 200, runRecord);
      }
    }

    const threadSingleMatch = p.match(/^\/threads\/([^/]+)$/);
    if (threadSingleMatch && req.method === 'GET') {
      const tid = decodeURIComponent(threadSingleMatch[1]);
      const thread = state.threads.get(tid);
      if (!thread) return sendJson(res, 404, { error: 'Thread not found' });
      return sendJson(res, 200, thread);
    }

    return sendJson(res, 404, { error: 'Not found', path: p });
  } catch (err) {
    return sendJson(res, 400, { error: 'bad_request', message: String(err?.message || err) });
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`lcae-agent-server listening on :${PORT}`);
});
