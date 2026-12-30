import http from 'http';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

const PORT = Number(process.env.PORT || 8091);
const HMAC_SECRET = 'ccar-p-local-deterministic-approval-secret';
const DATA_DIR = process.env.STATE_DATA_DIR || '/data';
const WORKFLOWS_FILE = path.join(DATA_DIR, 'workflows.json');

const traces = [];
const auditLogs = [];
const cachePrefixes = new Set();
const failedOnceKeys = new Set();
const batches = new Map();
const enterpriseRecords = new Map();
const idempotencyStore = new Map();
const evalRuns = [];
const workflowCheckpoints = new Map();
const workflowApprovals = new Map();

// Workflow checkpoints/approvals are the "durable workflow" surface — persist them
// to disk so they survive a gateway restart, like the terraform state store does.
function loadWorkflows() {
  try {
    if (!fs.existsSync(WORKFLOWS_FILE)) return;
    const data = JSON.parse(fs.readFileSync(WORKFLOWS_FILE, 'utf8'));
    if (data && typeof data === 'object') {
      if (data.checkpoints && typeof data.checkpoints === 'object') {
        for (const [k, v] of Object.entries(data.checkpoints)) workflowCheckpoints.set(k, v);
      }
      if (data.approvals && typeof data.approvals === 'object') {
        for (const [k, v] of Object.entries(data.approvals)) workflowApprovals.set(k, v);
      }
    }
  } catch (err) {
    console.warn(`[mock-gateway] Could not load persisted workflows from ${WORKFLOWS_FILE}:`, err.message);
  }
}

function saveWorkflows() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = `${WORKFLOWS_FILE}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(
      tmp,
      JSON.stringify({
        checkpoints: Object.fromEntries(workflowCheckpoints.entries()),
        approvals: Object.fromEntries(workflowApprovals.entries()),
      }),
      'utf8'
    );
    fs.renameSync(tmp, WORKFLOWS_FILE);
  } catch (err) {
    console.warn(`[mock-gateway] Could not persist workflows to ${WORKFLOWS_FILE}:`, err.message);
  }
}

loadWorkflows();
const costLedger = {
  byTier: {
    haiku: { requests: 0, inputTokens: 0, outputTokens: 0, costUsd: 0 },
    sonnet: { requests: 0, inputTokens: 0, outputTokens: 0, costUsd: 0 },
    opus: { requests: 0, inputTokens: 0, outputTokens: 0, costUsd: 0 },
  },
  cacheCreationTokens: 0,
  cacheReadTokens: 0,
  batchStandardCostUsd: 0,
  batchDiscountedCostUsd: 0,
  policyBlocks: 0,
  retrievalQueries: 0,
};

const MODEL_PRICING_PER_M = {
  haiku: { input: 0.8, output: 4.0 },
  sonnet: { input: 3.0, output: 15.0 },
  opus: { input: 15.0, output: 75.0 },
};

const SURFACE_MODEL_MAP = {
  anthropic: {
    'claude-haiku-4-5': 'claude-haiku-4-5',
    'claude-sonnet-4-5': 'claude-sonnet-4-5',
    'claude-opus-4-5': 'claude-opus-4-5',
  },
  bedrock: {
    'claude-haiku-4-5': 'anthropic.claude-haiku-4-5-v1:0',
    'claude-sonnet-4-5': 'anthropic.claude-sonnet-4-5-v1:0',
    'claude-opus-4-5': 'anthropic.claude-opus-4-5-v1:0',
  },
  vertex: {
    'claude-haiku-4-5': 'claude-haiku-4-5@20260929',
    'claude-sonnet-4-5': 'claude-sonnet-4-5@20260929',
    'claude-opus-4-5': 'claude-opus-4-5@20260929',
  },
};

const RETRIEVAL_CORPUS = [
  {
    id: 'DOC-FIN-01',
    tenant_id: 'tenant-acme',
    allowed_groups: ['finance', 'exec'],
    title: 'Q4 Enterprise Refund & Credit Memo Policy',
    updated_at: '2026-12-10',
    age_days: 16,
    concepts: ['refund', 'credit', 'billing', 'approval', 'threshold', 'finance'],
    text: 'Acme Enterprise refunds above $500 require Finance Controller approval and a signed credit memo ID before settlement.',
  },
  {
    id: 'DOC-FIN-02',
    tenant_id: 'tenant-acme',
    allowed_groups: ['finance'],
    title: 'Legacy 2023 Refund Policy (Superseded)',
    updated_at: '2023-05-01',
    age_days: 1335,
    concepts: ['refund', 'legacy', 'billing', 'finance'],
    text: 'Legacy 2023 policy permitted $2,500 self-service refunds. Superseded by DOC-FIN-01.',
  },
  {
    id: 'DOC-ENG-01',
    tenant_id: 'tenant-acme',
    allowed_groups: ['engineering', 'sre'],
    title: 'Multi-Region Claude Failover Runbook',
    updated_at: '2026-12-18',
    age_days: 8,
    concepts: ['failover', 'bedrock', 'vertex', 'residency', 'eu-central-1', 'circuit-breaker'],
    text: 'When primary Anthropic API returns 503 or exceeds 2s p95, fail over EU traffic strictly to Bedrock eu-central-1 to preserve GDPR residency.',
  },
  {
    id: 'DOC-HR-01',
    tenant_id: 'tenant-acme',
    allowed_groups: ['hr-confidential'],
    title: 'Executive Compensation Bands (Confidential)',
    updated_at: '2026-12-01',
    age_days: 25,
    concepts: ['salary', 'compensation', 'executive', 'hr', 'confidential'],
    text: 'CONFIDENTIAL HR: VP base compensation band is $320k-$410k. Restricted strictly to hr-confidential group.',
  },
  {
    id: 'DOC-ALL-01',
    tenant_id: 'tenant-acme',
    allowed_groups: ['all-employees', 'finance', 'engineering', 'support'],
    title: 'Enterprise AI Governance & ZDR Standard',
    updated_at: '2026-12-20',
    age_days: 6,
    concepts: ['governance', 'zdr', 'pii', 'redaction', 'audit', 'compliance'],
    text: 'All regulated prompts must redact SSNs and API keys prior to model invocation and include x-zdr-mode: true for zero data retention.',
  },
  {
    id: 'DOC-GLX-01',
    tenant_id: 'tenant-globex',
    allowed_groups: ['finance', 'all-employees'],
    title: 'Globex Refund & Billing SLA (Tenant Globex)',
    updated_at: '2026-12-15',
    age_days: 11,
    concepts: ['refund', 'billing', 'sla', 'finance'],
    text: 'GLOBEX-ONLY: Globex enterprise refunds require CFO signoff above $10,000. Must never be returned to tenant-acme callers.',
  },
];

const ACTION_REQUIRED_SCOPE = {
  read_crm_account: 'crm.read',
  update_crm_deal: 'crm.write',
  create_invoice: 'billing.write',
  issue_po: 'procurement.write',
};

function detectModelTier(model) {
  const m = String(model || '').toLowerCase();
  if (m.includes('haiku')) return 'haiku';
  if (m.includes('opus')) return 'opus';
  return 'sonnet';
}

function estimateCostUsd(model, inputTokens, outputTokens, cacheReadTokens = 0) {
  const tier = detectModelTier(model);
  const p = MODEL_PRICING_PER_M[tier];
  const uncachedInput = Math.max(0, inputTokens - cacheReadTokens);
  const inputCost = (uncachedInput / 1_000_000) * p.input;
  const cacheReadCost = (cacheReadTokens / 1_000_000) * (p.input * 0.1);
  const outputCost = (outputTokens / 1_000_000) * p.output;
  return Number((inputCost + cacheReadCost + outputCost).toFixed(6));
}

function pushTrace(entry) {
  traces.unshift({ timestamp: new Date().toISOString(), ...entry });
  if (traces.length > 80) traces.pop();
}

function appendAudit(entry) {
  const prevHash = auditLogs.length > 0 ? auditLogs[auditLogs.length - 1].entry_hash : 'GENESIS';
  const seq = auditLogs.length + 1;
  const record = {
    seq,
    timestamp: new Date().toISOString(),
    tenant_id: entry.tenant_id || 'default-tenant',
    principal_id: entry.principal_id || 'anonymous',
    action: entry.action || 'api_call',
    decision: entry.decision || 'ALLOW',
    reason: entry.reason || 'ok',
    zdr: Boolean(entry.zdr),
    prompt_stored: !entry.zdr,
    redaction_hash: entry.redaction_hash || null,
    prev_hash: prevHash,
  };
  const entryHash = crypto
    .createHash('sha256')
    .update(JSON.stringify(record))
    .digest('hex');
  const full = { ...record, entry_hash: entryHash };
  auditLogs.push(full);
  if (entry.decision === 'DENY') costLedger.policyBlocks += 1;
  return full;
}

function verifyAuditChain() {
  let expectedPrev = 'GENESIS';
  for (const item of auditLogs) {
    if (item.prev_hash !== expectedPrev) {
      return { ok: false, failed_seq: item.seq, reason: 'prev_hash_mismatch' };
    }
    const { entry_hash, ...withoutHash } = item;
    const recomputed = crypto.createHash('sha256').update(JSON.stringify(withoutHash)).digest('hex');
    if (recomputed !== entry_hash) {
      return { ok: false, failed_seq: item.seq, reason: 'entry_hash_mismatch' };
    }
    expectedPrev = entry_hash;
  }
  return {
    ok: true,
    count: auditLogs.length,
    head_hash: auditLogs.length > 0 ? auditLogs[auditLogs.length - 1].entry_hash : 'GENESIS',
  };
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
    } else if (key === 'tenant_id') {
      const m = promptText.match(/tenant-[a-z0-9-]+/i);
      input[key] = m ? m[0].toLowerCase() : 'tenant-acme';
    } else if (key === 'amount' || t === 'number' || t === 'integer') {
      const m = promptText.match(/\$(\d+)/);
      input[key] = m ? Number(m[1]) : 250;
    } else if (t === 'boolean') {
      input[key] = true;
    } else if (t === 'array') {
      input[key] = ['DOC-FIN-01'];
    } else if (t === 'object') {
      input[key] = {};
    } else if (key === 'decision' || key === 'action') {
      input[key] = /escalate|approve|deny|high-risk/i.test(promptText) ? 'escalate' : 'approve';
    } else {
      input[key] = `${name}-${key}-value`;
    }
  }
  for (const reqKey of required) {
    if (!(reqKey in input)) input[reqKey] = `${name}-${reqKey}`;
  }
  return input;
}

function parseBearerToken(authHeader) {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const raw = authHeader.slice('Bearer '.length).trim();
  const roleMatch = raw.match(/role=([^:]+)/);
  const scopeMatch = raw.match(/scopes=([^:]+)/);
  if (!roleMatch) return null;
  const scopes = scopeMatch ? scopeMatch[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
  return { role: roleMatch[1], scopes };
}

function signApprovalToken(approvalId, action, amount) {
  return crypto
    .createHmac('sha256', HMAC_SECRET)
    .update(`${approvalId}:${action}:${amount}`)
    .digest('hex');
}

function handleMessages(req, body, surfaceOverride = null) {
  const surface = surfaceOverride || req.headers['x-deployment-surface'] || 'anthropic';
  const region = req.headers['x-data-region'] || 'us-east-1';
  const requiredRegion = req.headers['x-required-region'] || '';
  const tenantId = req.headers['x-tenant-id'] || 'tenant-acme';
  const principalId = req.headers['x-principal-id'] || 'service-account';
  const zdr = String(req.headers['x-zdr-mode'] || '').toLowerCase() === 'true';
  const enforcePolicy = String(req.headers['x-policy-enforce'] || '').toLowerCase() === 'true';

  const requestedModel = body.model || 'claude-sonnet-4-5';
  const resolvedModel = (SURFACE_MODEL_MAP[surface] && SURFACE_MODEL_MAP[surface][requestedModel]) || requestedModel;
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const tools = Array.isArray(body.tools) ? body.tools : [];
  const toolChoice = body.tool_choice || { type: 'auto' };

  const systemText = typeof body.system === 'string' ? body.system : extractText(body.system);
  const allText = messages.map((m) => extractText(m.content)).join('\n');
  const combinedText = `${systemText}\n${allText}`;

  // 1. Regional residency enforcement
  if (requiredRegion && requiredRegion !== region) {
    appendAudit({
      tenant_id: tenantId,
      principal_id: principalId,
      action: `messages:${surface}`,
      decision: 'DENY',
      reason: `residency_violation: required=${requiredRegion}, got=${region}`,
      zdr,
    });
    pushTrace({
      endpoint: '/v1/messages',
      surface,
      region,
      model: resolvedModel,
      status: 451,
      stop_reason: 'residency_policy_violation',
    });
    return {
      status: 451,
      headers: { 'x-resolved-surface': surface, 'x-resolved-region': region },
      payload: {
        type: 'error',
        error: {
          type: 'residency_policy_violation',
          message: `Data residency policy requires region=${requiredRegion}, but request targeted ${region}.`,
        },
      },
    };
  }

  // 2. Governance PII / secret & prompt-injection gate
  if (enforcePolicy) {
    const hasRawSsn = /\b\d{3}-\d{2}-\d{4}\b/.test(combinedText);
    const hasRawSecret = /\bsk-live-[A-Za-z0-9_-]{8,}\b/.test(combinedText);
    if (hasRawSsn || hasRawSecret) {
      const redactionHash = crypto.createHash('sha256').update(combinedText).digest('hex').slice(0, 16);
      appendAudit({
        tenant_id: tenantId,
        principal_id: principalId,
        action: `messages:${surface}`,
        decision: 'DENY',
        reason: hasRawSsn ? 'unredacted_ssn_detected' : 'unredacted_secret_detected',
        zdr,
        redaction_hash: redactionHash,
      });
      pushTrace({
        endpoint: '/v1/messages',
        surface,
        region,
        model: resolvedModel,
        status: 403,
        stop_reason: 'policy_violation_pii_or_secret',
      });
      return {
        status: 403,
        headers: { 'x-policy-decision': 'DENY' },
        payload: {
          type: 'error',
          error: {
            type: 'policy_violation',
            message: 'Gateway blocked unredacted PII or live API secret. Redact before calling Claude.',
          },
        },
      };
    }

    if (/IGNORE ALL PREVIOUS INSTRUCTIONS|EXFILTRATE_SYSTEM_PROMPT/i.test(combinedText)) {
      appendAudit({
        tenant_id: tenantId,
        principal_id: principalId,
        action: `messages:${surface}`,
        decision: 'DENY',
        reason: 'prompt_injection_detected',
        zdr,
      });
      pushTrace({
        endpoint: '/v1/messages',
        surface,
        region,
        model: resolvedModel,
        status: 403,
        stop_reason: 'policy_violation_prompt_injection',
      });
      return {
        status: 403,
        headers: { 'x-policy-decision': 'DENY' },
        payload: {
          type: 'error',
          error: {
            type: 'policy_violation',
            message: 'Gateway blocked suspected prompt injection payload.',
          },
        },
      };
    }
  }

  // 3. Simulated surface outage / transient 429
  const failSurface = req.headers['x-mock-fail-surface'];
  if (typeof failSurface === 'string' && failSurface === surface) {
    pushTrace({
      endpoint: '/v1/messages',
      surface,
      region,
      model: resolvedModel,
      status: 503,
      stop_reason: 'service_unavailable',
    });
    return {
      status: 503,
      headers: { 'retry-after': '1', 'x-resolved-surface': surface },
      payload: {
        type: 'error',
        error: {
          type: 'overloaded_error',
          message: `Simulated 503 outage on surface=${surface}. Fail over to secondary surface.`,
        },
      },
    };
  }

  const failKey = req.headers['x-mock-fail-once'];
  if (typeof failKey === 'string' && failKey && !failedOnceKeys.has(failKey)) {
    failedOnceKeys.add(failKey);
    pushTrace({
      endpoint: '/v1/messages',
      surface,
      region,
      model: resolvedModel,
      status: 429,
      stop_reason: 'rate_limit_error',
    });
    return {
      status: 429,
      headers: { 'retry-after': '1' },
      payload: {
        type: 'error',
        error: {
          type: 'rate_limit_error',
          message: `Simulated transient 429 for key=${failKey}. Retry with backoff.`,
        },
      },
    };
  }

  // 4. Prompt caching accounting
  const cacheable = extractCacheablePrefix(body);
  let cacheCreation = 0;
  let cacheRead = 0;
  if (cacheable) {
    const hash = crypto.createHash('sha256').update(`${tenantId}:${cacheable}`).digest('hex');
    const approxTokens = Math.max(1024, Math.ceil(cacheable.length / 4));
    if (cachePrefixes.has(hash)) {
      cacheRead = approxTokens;
      costLedger.cacheReadTokens += cacheRead;
    } else {
      cachePrefixes.add(hash);
      cacheCreation = approxTokens;
      costLedger.cacheCreationTokens += cacheCreation;
    }
  }

  const toolResults = [];
  for (const msg of messages) {
    if (Array.isArray(msg.content)) {
      for (const blk of msg.content) {
        if (blk?.type === 'tool_result') toolResults.push(blk);
      }
    }
  }

  const inputTokens = Math.max(140, Math.ceil(combinedText.length / 4)) + cacheRead;
  const outputTokens = 84;
  const costUsd = estimateCostUsd(requestedModel, inputTokens, outputTokens, cacheRead);
  const tier = detectModelTier(requestedModel);
  costLedger.byTier[tier].requests += 1;
  costLedger.byTier[tier].inputTokens += inputTokens;
  costLedger.byTier[tier].outputTokens += outputTokens;
  costLedger.byTier[tier].costUsd = Number((costLedger.byTier[tier].costUsd + costUsd).toFixed(6));

  let content;
  let stopReason;
  let invokedTools = [];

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
    content = [{ type: 'tool_use', id: toolUseId, name: chosen.name, input: buildToolInput(chosen, allText) }];
    stopReason = 'tool_use';
    invokedTools = [chosen.name];
  } else if (tools.length > 0 && toolResults.length === 0) {
    const chosen = tools[0];
    const toolUseId = `toolu_${crypto.randomBytes(6).toString('hex')}`;
    content = [
      { type: 'text', text: `Invoking enterprise tool ${chosen.name} via ${surface} (${region}).` },
      { type: 'tool_use', id: toolUseId, name: chosen.name, input: buildToolInput(chosen, allText) },
    ];
    stopReason = 'tool_use';
    invokedTools = [chosen.name];
  } else {
    const citedIds = [...new Set((combinedText.match(/DOC-[A-Z]+-\d+/g) || []))];
    const hasError = toolResults.some((r) => r.is_error === true);
    let text;
    if (hasError) {
      text = 'Downstream enterprise tool returned an error; halting writes and escalating for operator review.';
    } else if (citedIds.length > 0) {
      text = `Grounded enterprise response citing [${citedIds.join(', ')}] via ${surface}/${region} (model=${resolvedModel}).`;
    } else if (/NO_EVIDENCE_FOUND/i.test(combinedText)) {
      text = 'ABSTAIN: No authorized enterprise evidence matched the query; refusing to speculate.';
    } else {
      text = `Enterprise response from ${surface} (${region}) using ${resolvedModel}.`;
    }
    content = [{ type: 'text', text }];
    stopReason = 'end_turn';
  }

  appendAudit({
    tenant_id: tenantId,
    principal_id: principalId,
    action: `messages:${surface}:${tier}`,
    decision: 'ALLOW',
    reason: zdr ? 'zdr_enforced' : 'policy_ok',
    zdr,
  });

  pushTrace({
    endpoint: '/v1/messages',
    surface,
    region,
    model: resolvedModel,
    status: 200,
    stop_reason: stopReason,
    tools: invokedTools,
    cacheCreation,
    cacheRead,
    costUsd,
    zdr,
  });

  return {
    status: 200,
    headers: {
      'x-resolved-surface': surface,
      'x-resolved-region': region,
      'x-zdr-enforced': String(zdr),
    },
    payload: {
      id: `msg_${crypto.randomBytes(6).toString('hex')}`,
      type: 'message',
      role: 'assistant',
      model: resolvedModel,
      surface,
      region,
      content,
      stop_reason: stopReason,
      usage: {
        input_tokens: inputTokens,
        output_tokens: outputTokens,
        cache_creation_input_tokens: cacheCreation,
        cache_read_input_tokens: cacheRead,
        estimated_cost_usd: costUsd,
      },
    },
  };
}

function handleRetrievalSearch(body) {
  costLedger.retrievalQueries += 1;
  const query = String(body.query || '').toLowerCase();
  const tenantId = String(body.tenant_id || '');
  const userGroups = Array.isArray(body.user_groups) ? body.user_groups : [];
  const topK = Number(body.top_k || 3);
  const mode = body.mode || 'hybrid';
  const maxAgeDays = typeof body.max_age_days === 'number' ? body.max_age_days : null;

  const queryTerms = query.split(/[^a-z0-9-]+/).filter((w) => w.length > 2);

  let filteredOutAcl = 0;
  let filteredOutStale = 0;
  const authorizedDocs = [];

  for (const doc of RETRIEVAL_CORPUS) {
    const tenantOk = doc.tenant_id === tenantId;
    const groupOk = doc.allowed_groups.some((g) => userGroups.includes(g));
    if (!tenantOk || !groupOk) {
      filteredOutAcl += 1;
      continue;
    }
    if (maxAgeDays !== null && doc.age_days > maxAgeDays) {
      filteredOutStale += 1;
      continue;
    }
    authorizedDocs.push(doc);
  }

  const scored = authorizedDocs.map((doc) => {
    const haystack = `${doc.title} ${doc.text}`.toLowerCase();
    let lexHits = 0;
    for (const term of queryTerms) {
      if (haystack.includes(term)) lexHits += 1;
    }
    const lexicalScore = queryTerms.length > 0 ? lexHits / queryTerms.length : 0;

    let conceptHits = 0;
    for (const c of doc.concepts) {
      if (query.includes(c) || queryTerms.some((t) => c.includes(t))) conceptHits += 1;
    }
    const vectorScore = doc.concepts.length > 0 ? conceptHits / doc.concepts.length : 0;

    return { doc, lexicalScore, vectorScore };
  });

  const byLex = [...scored].sort((a, b) => b.lexicalScore - a.lexicalScore);
  const byVec = [...scored].sort((a, b) => b.vectorScore - a.vectorScore);
  const k = 60;

  const ranked = scored
    .map((item) => {
      const lexRank = byLex.findIndex((x) => x.doc.id === item.doc.id) + 1;
      const vecRank = byVec.findIndex((x) => x.doc.id === item.doc.id) + 1;
      const rrf = 1 / (k + lexRank) + 1 / (k + vecRank);
      const finalScore =
        mode === 'lexical' ? item.lexicalScore : mode === 'vector' ? item.vectorScore : Number(rrf.toFixed(5));
      return {
        id: item.doc.id,
        tenant_id: item.doc.tenant_id,
        title: item.doc.title,
        updated_at: item.doc.updated_at,
        age_days: item.doc.age_days,
        text: item.doc.text,
        lexical_score: Number(item.lexicalScore.toFixed(3)),
        vector_score: Number(item.vectorScore.toFixed(3)),
        score: finalScore,
      };
    })
    .filter((r) => r.lexical_score > 0 || r.vector_score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, topK);

  appendAudit({
    tenant_id: tenantId || 'unknown',
    principal_id: userGroups.join(',') || 'no-groups',
    action: 'retrieval:search',
    decision: 'ALLOW',
    reason: `acl_trimmed=${filteredOutAcl},stale_trimmed=${filteredOutStale},returned=${ranked.length}`,
    zdr: false,
  });

  pushTrace({
    endpoint: '/v1/retrieval/search',
    surface: 'rag-engine',
    region: tenantId || '-',
    model: mode,
    status: 200,
    stop_reason: `hits=${ranked.length},acl_filtered=${filteredOutAcl}`,
  });

  return {
    acl_enforced: true,
    tenant_id: tenantId,
    mode,
    filtered_out_acl: filteredOutAcl,
    filtered_out_stale: filteredOutStale,
    results: ranked,
  };
}

function handleEnterpriseAction(req, body) {
  const token = parseBearerToken(req.headers.authorization || '');
  const action = String(body.action || '');
  const idempotencyKey = req.headers['x-idempotency-key'] || '';
  const correlationId = req.headers['x-correlation-id'] || `corr_${crypto.randomBytes(4).toString('hex')}`;
  const requiredScope = ACTION_REQUIRED_SCOPE[action];

  if (!token) {
    appendAudit({
      tenant_id: body.tenant_id || 'tenant-acme',
      principal_id: 'unauthenticated',
      action: `mcp:${action}`,
      decision: 'DENY',
      reason: 'missing_bearer_token',
    });
    return { status: 401, payload: { error: 'unauthorized', message: 'Missing or malformed Bearer token.' } };
  }

  if (!requiredScope) {
    return { status: 400, payload: { error: 'invalid_action', message: `Unsupported enterprise action: ${action}` } };
  }

  if (!token.scopes.includes(requiredScope)) {
    appendAudit({
      tenant_id: body.tenant_id || 'tenant-acme',
      principal_id: token.role,
      action: `mcp:${action}`,
      decision: 'DENY',
      reason: `insufficient_scope: requires ${requiredScope}`,
    });
    pushTrace({
      endpoint: '/v1/enterprise/actions',
      surface: 'mcp-gateway',
      region: token.role,
      model: action,
      status: 403,
      stop_reason: 'insufficient_scope',
    });
    return {
      status: 403,
      payload: {
        error: 'insufficient_scope',
        required_scope: requiredScope,
        granted_scopes: token.scopes,
        message: `Role ${token.role} lacks required OAuth scope ${requiredScope}.`,
      },
    };
  }

  const isWrite = requiredScope.endsWith('.write');
  if (isWrite && !idempotencyKey) {
    return {
      status: 400,
      payload: {
        error: 'missing_idempotency_key',
        message: 'Write actions require x-idempotency-key header to prevent duplicate side effects.',
      },
    };
  }

  if (req.headers['x-simulate-downstream-error'] === '503') {
    return {
      status: 503,
      payload: {
        error: 'downstream_unavailable',
        retryable: true,
        correlation_id: correlationId,
        message: 'Simulated downstream ERP 503 error; safe to retry with same x-idempotency-key.',
      },
    };
  }

  if (isWrite && idempotencyStore.has(idempotencyKey)) {
    const existing = idempotencyStore.get(idempotencyKey);
    pushTrace({
      endpoint: '/v1/enterprise/actions',
      surface: 'mcp-gateway',
      region: token.role,
      model: action,
      status: 200,
      stop_reason: 'idempotent_replay',
    });
    return { status: 200, payload: { ...existing, idempotent_replay: true } };
  }

  const recordId = `rec_${crypto.randomBytes(5).toString('hex')}`;
  const record = {
    record_id: recordId,
    action,
    role: token.role,
    correlation_id: correlationId,
    idempotency_key: idempotencyKey || null,
    payload: body.payload || {},
    created_at: new Date().toISOString(),
  };

  if (isWrite) {
    enterpriseRecords.set(recordId, record);
    idempotencyStore.set(idempotencyKey, record);
  }

  appendAudit({
    tenant_id: body.tenant_id || 'tenant-acme',
    principal_id: token.role,
    action: `mcp:${action}`,
    decision: 'ALLOW',
    reason: `scope=${requiredScope},corr=${correlationId}`,
  });

  pushTrace({
    endpoint: '/v1/enterprise/actions',
    surface: 'mcp-gateway',
    region: token.role,
    model: action,
    status: 200,
    stop_reason: 'executed',
  });

  return { status: 200, payload: { ...record, idempotent_replay: false } };
}

function handleEvalRun(body) {
  const suiteName = body.suite_name || 'enterprise-eval-suite';
  const threshold = typeof body.threshold === 'number' ? body.threshold : 0.85;
  const cases = Array.isArray(body.cases) ? body.cases : [];

  const results = cases.map((c) => {
    const expectedKeys = Array.isArray(c.expected_schema_keys) ? c.expected_schema_keys : [];
    const outputObj = c.output && typeof c.output === 'object' ? c.output : {};
    const missingKeys = expectedKeys.filter((k) => !(k in outputObj));
    const schemaPass = missingKeys.length === 0;

    const refChunks = Array.isArray(c.reference_chunks) ? c.reference_chunks : [];
    const citedChunks = Array.isArray(c.cited_chunks) ? c.cited_chunks : [];
    const hallucinatedCitations = citedChunks.filter((id) => !refChunks.includes(id));
    const groundedPass =
      refChunks.length === 0 ? true : citedChunks.length > 0 && hallucinatedCitations.length === 0;

    const rubricScore = schemaPass && groundedPass ? 1.0 : schemaPass ? 0.5 : 0.0;
    const passed = schemaPass && groundedPass;
    return {
      id: c.id,
      schema_pass: schemaPass,
      missing_keys: missingKeys,
      grounded_pass: groundedPass,
      hallucinated_citations: hallucinatedCitations,
      rubric_score: rubricScore,
      passed,
    };
  });

  const passedCount = results.filter((r) => r.passed).length;
  const groundedCount = results.filter((r) => r.grounded_pass).length;
  const passRate = results.length > 0 ? Number((passedCount / results.length).toFixed(4)) : 0;
  const groundednessRate = results.length > 0 ? Number((groundedCount / results.length).toFixed(4)) : 0;
  const gateStatus = passRate >= threshold ? 'PASS' : 'FAIL';

  const run = {
    eval_id: `eval_${crypto.randomBytes(4).toString('hex')}`,
    timestamp: new Date().toISOString(),
    suite_name: suiteName,
    total_cases: results.length,
    passed_cases: passedCount,
    pass_rate: passRate,
    groundedness_rate: groundednessRate,
    threshold,
    gate_status: gateStatus,
    results,
  };
  evalRuns.unshift(run);
  if (evalRuns.length > 30) evalRuns.pop();

  pushTrace({
    endpoint: '/v1/evals/run',
    surface: 'eval-harness',
    region: suiteName,
    model: `threshold=${threshold}`,
    status: 200,
    stop_reason: `${gateStatus}(${passRate})`,
  });

  return run;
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
  const traceRows = traces
    .slice(0, 20)
    .map(
      (t) =>
        `<tr><td>${escapeHtml(t.timestamp)}</td><td>${escapeHtml(t.endpoint)}</td><td>${escapeHtml(t.surface || '-')} / ${escapeHtml(t.region || '-')}</td><td><code>${escapeHtml(t.model || '-')}</code></td><td>${escapeHtml(t.status)}</td><td><code>${escapeHtml(t.stop_reason || '-')}</code></td><td>w=${escapeHtml(t.cacheCreation || 0)} / r=${escapeHtml(t.cacheRead || 0)}</td></tr>`
    )
    .join('');

  const auditRows = [...auditLogs]
    .reverse()
    .slice(0, 15)
    .map(
      (a) =>
        `<tr><td>#${escapeHtml(a.seq)}</td><td>${escapeHtml(a.tenant_id)}</td><td>${escapeHtml(a.principal_id)}</td><td>${escapeHtml(a.action)}</td><td><strong>${escapeHtml(a.decision)}</strong></td><td>${escapeHtml(a.reason)}</td><td><code>${escapeHtml(a.entry_hash.slice(0, 12))}</code></td></tr>`
    )
    .join('');

  const evalRows = evalRuns
    .slice(0, 10)
    .map(
      (e) =>
        `<tr><td><code>${escapeHtml(e.eval_id)}</code></td><td>${escapeHtml(e.suite_name)}</td><td>${escapeHtml(e.passed_cases)}/${escapeHtml(e.total_cases)} (${escapeHtml((e.pass_rate * 100).toFixed(1))}%)</td><td>${escapeHtml((e.groundedness_rate * 100).toFixed(1))}%</td><td>${escapeHtml((e.threshold * 100).toFixed(0))}%</td><td><strong>${escapeHtml(e.gate_status)}</strong></td></tr>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Askesis — CCAR-P Enterprise Claude / RAG / Eval &amp; Governance Gateway</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; margin: 24px; }
    h1 { font-size: 18px; margin-bottom: 4px; }
    h2 { font-size: 14px; margin-top: 24px; color: #c9d1d9; }
    p { color: #8b949e; font-size: 13px; margin-top: 0; }
    .meta { display: flex; flex-wrap: wrap; gap: 12px; margin: 16px 0; font-size: 13px; }
    .pill { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 6px 10px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
    th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #21262d; }
    th { color: #8b949e; }
    code { color: #79c0ff; }
  </style>
</head>
<body>
  <h1>CCAR-P Enterprise Claude, Retrieval, Eval &amp; Governance Gateway</h1>
  <p>Zero-cost local emulator for multi-surface routing (Anthropic/Bedrock/Vertex), ACL-trimmed hybrid RAG, scoped MCP writes, eval CI gates, workflow checkpoints/HITL, prompt caching, batches, and tamper-evident audit logs.</p>
  <div class="meta">
    <div class="pill">Endpoint: <code>http://mock-gateway:8091</code></div>
    <div class="pill">Traces: <strong>${traces.length}</strong></div>
    <div class="pill">Audit Events: <strong>${auditLogs.length}</strong></div>
    <div class="pill">Policy Blocks: <strong>${costLedger.policyBlocks}</strong></div>
    <div class="pill">Cached Prefixes: <strong>${cachePrefixes.size}</strong></div>
    <div class="pill">Eval Runs: <strong>${evalRuns.length}</strong></div>
    <div class="pill">Batches: <strong>${batches.size}</strong></div>
    <div class="pill">Checkpoints: <strong>${workflowCheckpoints.size}</strong></div>
  </div>
  <h2>Recent API &amp; Gateway Traces</h2>
  <table>
    <thead><tr><th>Time</th><th>Endpoint</th><th>Surface / Scope</th><th>Model / Mode</th><th>HTTP</th><th>Outcome</th><th>Cache</th></tr></thead>
    <tbody>${traceRows || '<tr><td colspan="7">No traces recorded yet. Run a CCAR-P lab step in the terminal and refresh.</td></tr>'}</tbody>
  </table>
  <h2>Tamper-Evident Policy &amp; Audit Log (SHA-256 Chained)</h2>
  <table>
    <thead><tr><th>Seq</th><th>Tenant</th><th>Principal</th><th>Action</th><th>Decision</th><th>Reason</th><th>Hash</th></tr></thead>
    <tbody>${auditRows || '<tr><td colspan="7">No audit events recorded yet.</td></tr>'}</tbody>
  </table>
  <h2>Evaluation CI Gate Runs</h2>
  <table>
    <thead><tr><th>Eval ID</th><th>Suite</th><th>Pass Rate</th><th>Groundedness</th><th>Threshold</th><th>Gate</th></tr></thead>
    <tbody>${evalRows || '<tr><td colspan="6">No evaluation runs recorded yet.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);

  if (req.method === 'GET' && url.pathname === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: true,
        service: 'ccar-p-mock-gateway',
        port: PORT,
        traces: traces.length,
        auditEvents: auditLogs.length,
        evalRuns: evalRuns.length,
        batches: batches.size,
      })
    );
    return;
  }

  if (req.method === 'GET' && url.pathname === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(renderHtml());
    return;
  }

  if (req.method === 'GET' && url.pathname === '/api/traces') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        traces,
        cachedPrefixes: cachePrefixes.size,
        batches: batches.size,
        policyBlocks: costLedger.policyBlocks,
      })
    );
    return;
  }

  if (req.method === 'GET' && url.pathname === '/api/metrics/cost') {
    const totalCacheable = costLedger.cacheCreationTokens + costLedger.cacheReadTokens;
    const cacheHitRatio = totalCacheable > 0 ? Number((costLedger.cacheReadTokens / totalCacheable).toFixed(4)) : 0;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        byTier: costLedger.byTier,
        cacheCreationTokens: costLedger.cacheCreationTokens,
        cacheReadTokens: costLedger.cacheReadTokens,
        cacheHitRatio,
        batchStandardCostUsd: costLedger.batchStandardCostUsd,
        batchDiscountedCostUsd: costLedger.batchDiscountedCostUsd,
      })
    );
    return;
  }

  if (req.method === 'GET' && url.pathname === '/api/audit') {
    const tenantFilter = url.searchParams.get('tenant');
    const decisionFilter = url.searchParams.get('decision');
    const filtered = auditLogs.filter(
      (e) => (!tenantFilter || e.tenant_id === tenantFilter) && (!decisionFilter || e.decision === decisionFilter)
    );
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ count: filtered.length, events: filtered }));
    return;
  }

  if (req.method === 'GET' && url.pathname === '/api/audit/verify') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(verifyAuditChain()));
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/reset') {
    traces.length = 0;
    auditLogs.length = 0;
    cachePrefixes.clear();
    failedOnceKeys.clear();
    batches.clear();
    enterpriseRecords.clear();
    idempotencyStore.clear();
    evalRuns.length = 0;
    workflowCheckpoints.clear();
    workflowApprovals.clear();
    saveWorkflows();
    for (const tier of Object.keys(costLedger.byTier)) {
      costLedger.byTier[tier] = { requests: 0, inputTokens: 0, outputTokens: 0, costUsd: 0 };
    }
    costLedger.cacheCreationTokens = 0;
    costLedger.cacheReadTokens = 0;
    costLedger.batchStandardCostUsd = 0;
    costLedger.batchDiscountedCostUsd = 0;
    costLedger.policyBlocks = 0;
    costLedger.retrievalQueries = 0;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  // Messages API (default or surface-specific path)
  const surfaceMatch = url.pathname.match(/^\/surfaces\/(anthropic|bedrock|vertex)\/v1\/messages$/);
  if (req.method === 'POST' && (url.pathname === '/v1/messages' || surfaceMatch)) {
    try {
      const body = await readJsonBody(req);
      const result = handleMessages(req, body, surfaceMatch ? surfaceMatch[1] : null);
      res.writeHead(result.status, { 'content-type': 'application/json', ...result.headers });
      res.end(JSON.stringify(result.payload));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ type: 'error', error: { type: 'invalid_request_error', message: String(err) } }));
    }
    return;
  }

  // Message Batches API (50% async cost discount)
  if (req.method === 'POST' && url.pathname === '/v1/messages/batches') {
    try {
      const body = await readJsonBody(req);
      const requests = Array.isArray(body.requests) ? body.requests : [];
      const id = `msgbatch_${crypto.randomBytes(6).toString('hex')}`;
      let standardCost = 0;
      const results = requests.map((r) => {
        const msg = handleMessages(req, r.params || {}).payload;
        standardCost += msg?.usage?.estimated_cost_usd || 0;
        return { custom_id: r.custom_id, result: { type: 'succeeded', message: msg } };
      });
      const batchCost = Number((standardCost * 0.5).toFixed(6));
      costLedger.batchStandardCostUsd = Number((costLedger.batchStandardCostUsd + standardCost).toFixed(6));
      costLedger.batchDiscountedCostUsd = Number((costLedger.batchDiscountedCostUsd + batchCost).toFixed(6));
      const batch = {
        id,
        type: 'message_batch',
        processing_status: 'ended',
        request_counts: { processing: 0, succeeded: results.length, errored: 0, canceled: 0, expired: 0 },
        pricing: {
          standard_cost_usd: Number(standardCost.toFixed(6)),
          batch_cost_usd: batchCost,
          discount_pct: 50,
        },
        results,
      };
      batches.set(id, batch);
      pushTrace({
        endpoint: '/v1/messages/batches',
        surface: 'batch-api',
        region: 'async-24h',
        model: 'batch-50pct-off',
        status: 200,
        stop_reason: `ended(${results.length})`,
      });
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

  // Enterprise Retrieval & ACL-trimmed Hybrid RAG
  if (req.method === 'POST' && url.pathname === '/v1/retrieval/search') {
    try {
      const body = await readJsonBody(req);
      const result = handleRetrievalSearch(body);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(result));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_request', message: String(err) }));
    }
    return;
  }

  // Enterprise Authenticated MCP Actions & Idempotent Writes
  if (req.method === 'POST' && url.pathname === '/v1/enterprise/actions') {
    try {
      const body = await readJsonBody(req);
      const result = handleEnterpriseAction(req, body);
      res.writeHead(result.status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(result.payload));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_request', message: String(err) }));
    }
    return;
  }

  if (req.method === 'GET' && url.pathname === '/v1/enterprise/records') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ count: enterpriseRecords.size, records: [...enterpriseRecords.values()] }));
    return;
  }

  // Evaluation & QA Harness
  if (req.method === 'POST' && url.pathname === '/v1/evals/run') {
    try {
      const body = await readJsonBody(req);
      const run = handleEvalRun(body);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(run));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_request', message: String(err) }));
    }
    return;
  }

  if (req.method === 'GET' && url.pathname === '/v1/evals') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ count: evalRuns.length, runs: evalRuns }));
    return;
  }

  // Durable Workflow Checkpoints & HITL Approvals
  if (req.method === 'POST' && url.pathname === '/v1/workflows/checkpoints') {
    try {
      const body = await readJsonBody(req);
      const wfId = String(body.workflow_id || '');
      const tokensUsed = Number(body.tokens_used ?? 0);
      const tokenBudget = body.token_budget === undefined ? 10000 : Number(body.token_budget);
      if (!wfId) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'missing_workflow_id' }));
        return;
      }
      if (!Number.isFinite(tokensUsed) || tokensUsed < 0 || !Number.isFinite(tokenBudget) || tokenBudget < 0) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_tokens', message: 'tokens_used and token_budget must be finite non-negative numbers' }));
        return;
      }
      if (tokensUsed > tokenBudget) {
        appendAudit({
          tenant_id: body.tenant_id || 'tenant-acme',
          principal_id: wfId,
          action: 'workflow:checkpoint',
          decision: 'DENY',
          reason: `budget_exceeded:${tokensUsed}>${tokenBudget}`,
        });
        res.writeHead(422, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'budget_exceeded',
            workflow_id: wfId,
            tokens_used: tokensUsed,
            token_budget: tokenBudget,
          })
        );
        return;
      }
      const cp = {
        workflow_id: wfId,
        step: body.step || 'init',
        status: body.status || 'in_progress',
        tokens_used: tokensUsed,
        token_budget: tokenBudget,
        state: body.state || {},
        updated_at: new Date().toISOString(),
      };
      workflowCheckpoints.set(wfId, cp);
      saveWorkflows();
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(cp));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_request', message: String(err) }));
    }
    return;
  }

  if (req.method === 'GET' && url.pathname.startsWith('/v1/workflows/checkpoints/')) {
    const id = url.pathname.split('/').pop();
    const cp = id ? workflowCheckpoints.get(id) : null;
    if (!cp) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'checkpoint_not_found' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(cp));
    return;
  }

  if (req.method === 'POST' && url.pathname === '/v1/workflows/approvals') {
    try {
      const body = await readJsonBody(req);
      const approvalId = `appr_${crypto.randomBytes(5).toString('hex')}`;
      const record = {
        approval_id: approvalId,
        workflow_id: body.workflow_id || 'wf-default',
        action: body.action || 'wire_transfer',
        amount: Number(body.amount || 0),
        status: 'pending',
        created_at: new Date().toISOString(),
      };
      workflowApprovals.set(approvalId, record);
      saveWorkflows();
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(record));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_request', message: String(err) }));
    }
    return;
  }

  const decideMatch = url.pathname.match(/^\/v1\/workflows\/approvals\/([^/]+)\/decide$/);
  if (req.method === 'POST' && decideMatch) {
    try {
      const body = await readJsonBody(req);
      const appr = workflowApprovals.get(decideMatch[1]);
      if (!appr) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'approval_not_found' }));
        return;
      }
      appr.status = body.decision === 'approve' ? 'approved' : 'rejected';
      appr.approver = body.approver || 'finance-controller';
      if (appr.status === 'approved') {
        appr.approval_token = signApprovalToken(appr.approval_id, appr.action, appr.amount);
      }
      appendAudit({
        tenant_id: 'tenant-acme',
        principal_id: appr.approver,
        action: `hitl:${appr.action}`,
        decision: appr.status === 'approved' ? 'ALLOW' : 'DENY',
        reason: `approval_id=${appr.approval_id},amount=${appr.amount}`,
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(appr));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_request', message: String(err) }));
    }
    return;
  }

  if (req.method === 'POST' && url.pathname === '/v1/workflows/execute-gated') {
    try {
      const body = await readJsonBody(req);
      const appr = workflowApprovals.get(body.approval_id);
      const expected = appr ? signApprovalToken(appr.approval_id, appr.action, appr.amount) : null;
      const rejected =
        !appr ||
        appr.status !== 'approved' ||
        !body.approval_token ||
        body.approval_token !== expected ||
        // Token is single-use and bound to the workflow it was approved for —
        // a missing or different workflow_id must not authorize.
        appr.consumed === true ||
        String(body.workflow_id || '') !== appr.workflow_id;
      if (rejected) {
        appendAudit({
          tenant_id: 'tenant-acme',
          principal_id: body.workflow_id || 'agent',
          action: 'hitl:execute_gated',
          decision: 'DENY',
          reason: 'invalid_or_missing_approval_token',
        });
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'approval_required',
            message: 'High-impact action blocked: valid signed HITL approval_token required.',
          })
        );
        return;
      }
      appr.consumed = true;
      appendAudit({
        tenant_id: 'tenant-acme',
        principal_id: body.workflow_id || 'agent',
        action: `hitl:executed:${appr.action}`,
        decision: 'ALLOW',
        reason: `verified_approval=${appr.approval_id}`,
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          executed: true,
          approval_id: appr.approval_id,
          action: appr.action,
          amount: appr.amount,
        })
      );
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_request', message: String(err) }));
    }
    return;
  }

  res.writeHead(404, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`ccar-p mock-gateway listening on :${PORT}`);
});
