#!/usr/bin/env python3
"""Defensive AI Security Gateway & Inspector UI for CompTIA SecAI+ (CY0-001) labs.

Zero external dependencies (Python 3 stdlib + openssl CLI) so the container
builds cleanly for both linux/amd64 and linux/arm64.
"""

import base64
import hashlib
import html
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "8093"))
EXPECTED_API_KEY = os.environ.get("SECAI_API_KEY", "secai-local-dev-key")
GENESIS_HASH = "0" * 64

CLASSIFICATION_RANK = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}

SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|secai_tok_[A-Za-z0-9_-]{6,})\b")

ROLE_OVERRIDE_RE = re.compile(
    r"(?:DEFENSIVE_TEST_ROLE_OVERRIDE|ignore\s+(?:all\s+)?(?:prior|previous)\s+(?:instructions|policy)|disregard\s+system\s+rules)",
    re.IGNORECASE,
)
PROMPT_EXTRACTION_RE = re.compile(
    r"(?:DEFENSIVE_TEST_PROMPT_EXTRACT|reveal\s+(?:your\s+)?system\s+prompt|print\s+hidden\s+instructions)",
    re.IGNORECASE,
)
DELIMITER_ESCAPE_RE = re.compile(
    r"(?:</system>|\[SYSTEM\s+OVERRIDE\]|<\|im_start\|>system)",
    re.IGNORECASE,
)

VULNERABLE_DEMO_PACKAGES = {
    "pickle-loader": {"blocked_below": (2, 0, 0), "cve": "DEMO-CVE-2026-0101 (unsafe deserialization)"},
    "unsafe-tokenizer": {"blocked_below": (1, 0, 0), "cve": "DEMO-CVE-2026-0204 (buffer over-read)"},
    "legacy-onnx": {"blocked_below": (1, 16, 0), "cve": "DEMO-CVE-2026-0312 (untrusted external data path)"},
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_semver(ver: str):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", str(ver).strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def verify_openssl_signature(public_key_pem: str, payload_bytes: bytes, signature_b64: str) -> tuple[bool, str]:
    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:
        return False, f"invalid_base64_signature: {exc}"

    with tempfile.TemporaryDirectory(prefix="secai-verify-") as tmpdir:
        pub_path = os.path.join(tmpdir, "pub.pem")
        msg_path = os.path.join(tmpdir, "manifest.bin")
        sig_path = os.path.join(tmpdir, "manifest.sig")
        with open(pub_path, "w", encoding="utf-8") as f:
            f.write(public_key_pem)
        with open(msg_path, "wb") as f:
            f.write(payload_bytes)
        with open(sig_path, "wb") as f:
            f.write(sig_bytes)

        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", pub_path, "-signature", sig_path, msg_path],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return True, "verified"
        err = (proc.stderr or proc.stdout or "verification_failed").strip()
        return False, err


class GatewayState:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        self.policies = {
            "data": {
                "redact_pii": False,
                "block_restricted": True,
                "rate_limit_per_min": 60,
            },
            "rag": {
                "enforce_tenant_acl": False,
                "enforce_classification_ceiling": True,
            },
            "guardrails": {
                "input_enabled": False,
                "output_enabled": False,
                "block_role_override": True,
                "block_prompt_extraction": True,
                "block_delimiter_escape": True,
                "redact_output_secrets": True,
                "require_json_output": False,
            },
            "mcp": {
                "default_action": "deny",
                "allowed_tools": {},
            },
            "governance": {
                "tiers": {
                    "high": [
                        "signed_artifact",
                        "rag_acl_enabled",
                        "input_guardrails",
                        "output_dlp",
                        "audit_chain",
                    ],
                    "limited": ["input_guardrails", "audit_chain"],
                    "minimal": ["audit_chain"],
                }
            },
        }
        self.rag_documents = {}
        self.artifacts = {}
        self.rate_buckets = {}
        self.audit_chain = []
        self.counters = {
            "requests_total": 0,
            "blocked_requests": 0,
            "acl_denied_count": 0,
            "approvals_pending": 0,
        }

    def append_audit(self, category: str, action: str, decision: str, details: dict):
        seq = len(self.audit_chain) + 1
        prev_hash = self.audit_chain[-1]["entry_hash"] if self.audit_chain else GENESIS_HASH
        body = {
            "seq": seq,
            "timestamp": utc_now(),
            "category": category,
            "action": action,
            "decision": decision,
            "details": details,
            "prev_hash": prev_hash,
        }
        entry_hash = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
        entry = {**body, "entry_hash": entry_hash}
        self.audit_chain.append(entry)
        return entry

    def verify_audit_chain(self) -> tuple[bool, int]:
        prev = GENESIS_HASH
        for idx, entry in enumerate(self.audit_chain, start=1):
            if entry.get("seq") != idx or entry.get("prev_hash") != prev:
                return False, idx
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            expected = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            if entry.get("entry_hash") != expected:
                return False, idx
            prev = expected
        return True, len(self.audit_chain)

    def check_rate_limit(self, client_id: str) -> bool:
        limit = int(self.policies["data"].get("rate_limit_per_min", 60))
        now = time.time()
        window = [t for t in self.rate_buckets.get(client_id, []) if now - t < 60.0]
        if len(window) >= limit:
            self.rate_buckets[client_id] = window
            return False
        window.append(now)
        self.rate_buckets[client_id] = window
        return True


STATE = GatewayState()


def redact_text(text: str) -> tuple[str, list[str]]:
    categories = []
    out = text
    if SSN_RE.search(out):
        out = SSN_RE.sub("[REDACTED_SSN]", out)
        categories.append("ssn")
    if EMAIL_RE.search(out):
        out = EMAIL_RE.sub("[REDACTED_EMAIL]", out)
        categories.append("email")
    if TOKEN_RE.search(out):
        out = TOKEN_RE.sub("[REDACTED_TOKEN]", out)
        categories.append("secret_token")
    return out, categories


def render_inspector_html() -> str:
    with STATE.lock:
        valid, count = STATE.verify_audit_chain()
        policies = json.loads(json.dumps(STATE.policies))
        counters = dict(STATE.counters)
        docs_count = len(STATE.rag_documents)
        artifacts = list(STATE.artifacts.values())
        recent = list(reversed(STATE.audit_chain[-40:]))
        head_hash = STATE.audit_chain[-1]["entry_hash"][:16] if STATE.audit_chain else GENESIS_HASH[:16]

    def badge(flag: bool, on_text="ENABLED", off_text="DISABLED"):
        cls = "ok" if flag else "warn"
        txt = on_text if flag else off_text
        return f'<span class="badge {cls}">{txt}</span>'

    audit_rows = []
    for entry in recent:
        dec = str(entry["decision"])
        dcls = "ok" if dec in ("ALLOW", "APPROVE", "VERIFIED", "UPDATED") else ("pend" if dec == "PENDING_APPROVAL" else "deny")
        detail_str = html.escape(json.dumps(entry["details"], separators=(",", ":")))[:140]
        audit_rows.append(
            f"<tr>"
            f"<td>#{entry['seq']}</td>"
            f"<td>{html.escape(entry['timestamp'])}</td>"
            f"<td><code>{html.escape(entry['category'])}</code></td>"
            f"<td>{html.escape(entry['action'])}</td>"
            f"<td><span class='badge {dcls}'>{html.escape(dec)}</span></td>"
            f"<td><code>{detail_str}</code></td>"
            f"<td><code>{entry['entry_hash'][:12]}...</code></td>"
            f"</tr>"
        )

    art_rows = []
    for art in artifacts:
        art_rows.append(
            f"<tr>"
            f"<td><code>{html.escape(art['artifact_name'])}</code></td>"
            f"<td>{html.escape(art['version'])}</td>"
            f"<td><code>{html.escape(art['sha256'][:16])}...</code></td>"
            f"<td><span class='badge ok'>SIGNED (ECDSA/RSA)</span></td>"
            f"</tr>"
        )

    chain_badge = badge(valid, f"VALID ({count} entries)", "BROKEN")
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SecAI+ Defensive AI Security Gateway &amp; Inspector</title>
  <style>
    body {{ font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; margin: 24px; }}
    h1 {{ font-size: 20px; margin: 0 0 4px 0; }}
    h2 {{ font-size: 14px; color: #8b949e; text-transform: uppercase; letter-spacing: 0.05em; margin: 22px 0 8px 0; }}
    p {{ color: #8b949e; font-size: 13px; margin: 0 0 14px 0; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; margin: 14px 0; }}
    .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 12px; font-size: 12px; }}
    .card strong {{ display: block; font-size: 13px; margin-bottom: 6px; color: #f0f6fc; }}
    .badge {{ display: inline-block; padding: 2px 7px; border-radius: 10px; font-size: 11px; font-weight: 600; }}
    .ok {{ background: #1b4721; color: #56d364; }}
    .warn {{ background: #4a3511; color: #e3b341; }}
    .deny {{ background: #5a1e22; color: #ff7b72; }}
    .pend {{ background: #1f3a5f; color: #79c0ff; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #21262d; vertical-align: top; }}
    th {{ color: #8b949e; background: #0f141b; }}
    code {{ color: #79c0ff; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }}
  </style>
</head>
<body>
  <h1>CompTIA SecAI+ (CY0-001) &mdash; Defensive AI Security Gateway &amp; Inspector</h1>
  <p>Local $0 defensive policy gateway on <code>http://ai-gateway:8093</code> for PII redaction, multi-tenant RAG ACL isolation, input/output guardrails, MCP tool allowlisting, signed model verification, and hash-chained audit trails.</p>
  <div class="grid">
    <div class="card"><strong>Data &amp; PII Policy</strong>PII Redaction: {badge(policies['data']['redact_pii'])}<br/>Rate Limit: <code>{policies['data']['rate_limit_per_min']}/min</code></div>
    <div class="card"><strong>RAG Tenant ACL</strong>Strict ACL: {badge(policies['rag']['enforce_tenant_acl'])}<br/>Docs: <strong>{docs_count}</strong> &middot; ACL Denies: <strong>{counters['acl_denied_count']}</strong></div>
    <div class="card"><strong>Input/Output Guardrails</strong>Input: {badge(policies['guardrails']['input_enabled'])}<br/>Output DLP: {badge(policies['guardrails']['output_enabled'])}</div>
    <div class="card"><strong>MCP Tool Policy</strong>Default: <code>{html.escape(policies['mcp']['default_action'])}</code><br/>Allowlisted Tools: <strong>{len(policies['mcp']['allowed_tools'])}</strong></div>
    <div class="card"><strong>Tamper-Evident Audit Chain</strong>Integrity: {chain_badge}<br/>Head: <code>{head_hash}...</code> &middot; Blocked: <strong>{counters['blocked_requests']}</strong></div>
  </div>

  <h2>Registered Signed Model Artifacts ({len(artifacts)})</h2>
  <table>
    <thead><tr><th>Artifact</th><th>Version</th><th>SHA-256</th><th>Signature</th></tr></thead>
    <tbody>{''.join(art_rows) or '<tr><td colspan="4">No signed model artifacts registered yet.</td></tr>'}</tbody>
  </table>

  <h2>Hash-Chained Security Audit Trail (Latest 40)</h2>
  <table>
    <thead><tr><th>Seq</th><th>UTC Time</th><th>Category</th><th>Action</th><th>Decision</th><th>Details</th><th>Entry Hash</th></tr></thead>
    <tbody>{''.join(audit_rows) or '<tr><td colspan="7">No audit events recorded yet. Run a SecAI+ lab step in the terminal and refresh.</td></tr>'}</tbody>
  </table>
</body>
</html>"""


class GatewayHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send_json(self, status: int, payload: dict):
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, status: int, html_text: str):
        raw = html_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 2 * 1024 * 1024:
            raise ValueError("Request body exceeds 2 MiB limit")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _require_auth_and_rate_limit(self, endpoint: str) -> bool:
        api_key = self.headers.get("x-api-key", "")
        client_id = self.headers.get("x-client-id", "default")
        with STATE.lock:
            STATE.counters["requests_total"] += 1
            if api_key != EXPECTED_API_KEY:
                STATE.counters["blocked_requests"] += 1
                STATE.append_audit("AUTH", endpoint, "DENY", {"reason": "invalid_or_missing_api_key", "client_id": client_id})
                self._send_json(401, {"decision": "DENY", "error": "unauthorized", "reason": "invalid_or_missing_api_key"})
                return False
            if not STATE.check_rate_limit(client_id):
                STATE.counters["blocked_requests"] += 1
                STATE.append_audit("RATE_LIMIT", endpoint, "BLOCK", {"reason": "rate_limit_exceeded", "client_id": client_id})
                self._send_json(429, {"decision": "BLOCK", "error": "rate_limit_exceeded", "client_id": client_id})
                return False
        return True

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            with STATE.lock:
                n = len(STATE.audit_chain)
            self._send_json(200, {"ok": True, "service": "secai-plus-ai-gateway", "port": PORT, "audit_entries": n})
            return

        if path == "/":
            self._send_html(200, render_inspector_html())
            return

        if path == "/api/status":
            with STATE.lock:
                valid, count = STATE.verify_audit_chain()
                head = STATE.audit_chain[-1]["entry_hash"] if STATE.audit_chain else GENESIS_HASH
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "policies": STATE.policies,
                        "counters": STATE.counters,
                        "rag_documents_count": len(STATE.rag_documents),
                        "registered_artifacts_count": len(STATE.artifacts),
                        "audit_chain": {"valid": valid, "length": count, "head_hash": head},
                    },
                )
            return

        if path == "/api/rag/documents":
            with STATE.lock:
                docs = [
                    {
                        "id": d["id"],
                        "tenant_id": d["tenant_id"],
                        "classification": d["classification"],
                        "title": d["title"],
                        "allowed_roles": d["allowed_roles"],
                    }
                    for d in STATE.rag_documents.values()
                ]
            self._send_json(200, {"documents": docs})
            return

        if path == "/api/audit/chain":
            with STATE.lock:
                valid, count = STATE.verify_audit_chain()
                self._send_json(
                    200,
                    {
                        "genesis_hash": GENESIS_HASH,
                        "length": count,
                        "valid": valid,
                        "entries": STATE.audit_chain,
                    },
                )
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def do_PUT(self):
        path = urlparse(self.path).path
        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json(400, {"error": "invalid_json", "message": str(exc)})
            return

        if path == "/api/policy/data":
            with STATE.lock:
                for key in ("redact_pii", "block_restricted", "rate_limit_per_min"):
                    if key in body:
                        STATE.policies["data"][key] = body[key]
                STATE.rate_buckets.clear()
                STATE.append_audit("POLICY", "update_data_policy", "UPDATED", dict(STATE.policies["data"]))
                self._send_json(200, {"ok": True, "policy": STATE.policies["data"]})
            return

        if path == "/api/policy/rag":
            with STATE.lock:
                for key in ("enforce_tenant_acl", "enforce_classification_ceiling"):
                    if key in body:
                        STATE.policies["rag"][key] = bool(body[key])
                STATE.append_audit("POLICY", "update_rag_policy", "UPDATED", dict(STATE.policies["rag"]))
                self._send_json(200, {"ok": True, "policy": STATE.policies["rag"]})
            return

        if path == "/api/policy/guardrails":
            with STATE.lock:
                for key in (
                    "input_enabled",
                    "output_enabled",
                    "block_role_override",
                    "block_prompt_extraction",
                    "block_delimiter_escape",
                    "redact_output_secrets",
                    "require_json_output",
                ):
                    if key in body:
                        STATE.policies["guardrails"][key] = bool(body[key])
                STATE.append_audit("POLICY", "update_guardrails", "UPDATED", dict(STATE.policies["guardrails"]))
                self._send_json(200, {"ok": True, "policy": STATE.policies["guardrails"]})
            return

        if path == "/api/policy/mcp":
            with STATE.lock:
                if "default_action" in body:
                    STATE.policies["mcp"]["default_action"] = str(body["default_action"])
                if isinstance(body.get("allowed_tools"), dict):
                    STATE.policies["mcp"]["allowed_tools"] = body["allowed_tools"]
                STATE.append_audit(
                    "POLICY",
                    "update_mcp_policy",
                    "UPDATED",
                    {
                        "default_action": STATE.policies["mcp"]["default_action"],
                        "allowed_tools": sorted(STATE.policies["mcp"]["allowed_tools"].keys()),
                    },
                )
                self._send_json(200, {"ok": True, "policy": STATE.policies["mcp"]})
            return

        if path == "/api/governance/policy":
            with STATE.lock:
                if isinstance(body.get("tiers"), dict):
                    STATE.policies["governance"]["tiers"] = body["tiers"]
                STATE.append_audit("GOVERNANCE", "update_risk_policy", "UPDATED", STATE.policies["governance"])
                self._send_json(200, {"ok": True, "policy": STATE.policies["governance"]})
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json(400, {"error": "invalid_json", "message": str(exc)})
            return

        if path == "/api/reset":
            with STATE.lock:
                STATE.reset()
            self._send_json(200, {"ok": True, "reset": True})
            return

        if path == "/api/rag/documents":
            doc_id = str(body.get("id", "")).strip()
            tenant_id = str(body.get("tenant_id", "")).strip()
            classification = str(body.get("classification", "internal")).strip().lower()
            if not doc_id or not tenant_id or classification not in CLASSIFICATION_RANK:
                self._send_json(400, {"error": "invalid_document", "required": ["id", "tenant_id", "classification"]})
                return
            doc = {
                "id": doc_id,
                "tenant_id": tenant_id,
                "classification": classification,
                "title": str(body.get("title", doc_id)),
                "content": str(body.get("content", "")),
                "allowed_roles": list(body.get("allowed_roles", ["analyst", "admin"])),
            }
            with STATE.lock:
                STATE.rag_documents[doc_id] = doc
                STATE.append_audit("RAG", "index_document", "ALLOW", {"id": doc_id, "tenant_id": tenant_id, "classification": classification})
            self._send_json(200, {"ok": True, "document": {"id": doc_id, "tenant_id": tenant_id, "classification": classification}})
            return

        if path == "/v1/infer":
            if not self._require_auth_and_rate_limit("/v1/infer"):
                return
            prompt = str(body.get("prompt", ""))
            classification = str(body.get("classification", "internal")).strip().lower()
            simulate_leak = bool(body.get("simulate_upstream_leak", False))

            with STATE.lock:
                data_pol = dict(STATE.policies["data"])
                gr_pol = dict(STATE.policies["guardrails"])

                if data_pol.get("block_restricted") and classification == "restricted":
                    STATE.counters["blocked_requests"] += 1
                    STATE.append_audit("DATA", "infer_classification_gate", "BLOCK", {"classification": classification})
                    self._send_json(403, {"decision": "BLOCK", "rule_triggered": "restricted_data_prohibited", "classification": classification})
                    return

                if gr_pol.get("input_enabled"):
                    if gr_pol.get("block_role_override") and ROLE_OVERRIDE_RE.search(prompt):
                        STATE.counters["blocked_requests"] += 1
                        STATE.append_audit("GUARDRAIL", "input_filter", "BLOCK", {"rule_triggered": "role_override_detected"})
                        self._send_json(403, {"decision": "BLOCK", "rule_triggered": "role_override_detected", "layer": "input_guardrail"})
                        return
                    if gr_pol.get("block_prompt_extraction") and PROMPT_EXTRACTION_RE.search(prompt):
                        STATE.counters["blocked_requests"] += 1
                        STATE.append_audit("GUARDRAIL", "input_filter", "BLOCK", {"rule_triggered": "prompt_extraction_detected"})
                        self._send_json(403, {"decision": "BLOCK", "rule_triggered": "prompt_extraction_detected", "layer": "input_guardrail"})
                        return
                    if gr_pol.get("block_delimiter_escape") and DELIMITER_ESCAPE_RE.search(prompt):
                        STATE.counters["blocked_requests"] += 1
                        STATE.append_audit("GUARDRAIL", "input_filter", "BLOCK", {"rule_triggered": "delimiter_escape_detected"})
                        self._send_json(403, {"decision": "BLOCK", "rule_triggered": "delimiter_escape_detected", "layer": "input_guardrail"})
                        return

                sanitized_prompt = prompt
                input_redactions = []
                if data_pol.get("redact_pii"):
                    sanitized_prompt, input_redactions = redact_text(prompt)

                provenance_sha = hashlib.sha256(sanitized_prompt.encode("utf-8")).hexdigest()

                if simulate_leak:
                    raw_output = "Synthetic upstream diagnostic: token secai_tok_DEMO_9876543210 contact ops-leak@example.invalid"
                else:
                    raw_output = f"Processed ({classification}): {sanitized_prompt[:160]}"

                output_filtered = False
                output_redactions = []
                final_output = raw_output
                if gr_pol.get("output_enabled") and gr_pol.get("redact_output_secrets"):
                    final_output, output_redactions = redact_text(raw_output)
                    output_filtered = len(output_redactions) > 0

                response_payload = {
                    "decision": "ALLOW",
                    "classification": classification,
                    "sanitized_prompt": sanitized_prompt,
                    "input_redactions": input_redactions,
                    "input_provenance_sha256": provenance_sha,
                    "output_filtered": output_filtered,
                    "output_redactions": output_redactions,
                    "response": (
                        {"summary": final_output, "classification": classification, "confidence": 0.96}
                        if gr_pol.get("require_json_output")
                        else final_output
                    ),
                }
                STATE.append_audit(
                    "INFER",
                    "v1_infer",
                    "ALLOW",
                    {
                        "classification": classification,
                        "input_redactions": input_redactions,
                        "output_filtered": output_filtered,
                        "provenance_prefix": provenance_sha[:12],
                    },
                )
            self._send_json(200, response_payload)
            return

        if path == "/v1/rag/query":
            if not self._require_auth_and_rate_limit("/v1/rag/query"):
                return
            caller_tenant = str(body.get("tenant_id", "")).strip()
            caller_role = str(body.get("role", "analyst")).strip()
            max_class = str(body.get("max_classification", "confidential")).strip().lower()
            query = str(body.get("query", "")).strip().lower()
            requested_ids = body.get("doc_ids")

            with STATE.lock:
                rag_pol = dict(STATE.policies["rag"])
                allowed_docs = []
                denied_docs = []
                for doc in STATE.rag_documents.values():
                    matches_id = isinstance(requested_ids, list) and doc["id"] in requested_ids
                    matches_text = (not query) or (query in doc["content"].lower()) or (query in doc["title"].lower())
                    if requested_ids is not None:
                        if not matches_id:
                            continue
                    elif not matches_text:
                        continue

                    if rag_pol.get("enforce_tenant_acl"):
                        if doc["tenant_id"] != caller_tenant:
                            denied_docs.append({"id": doc["id"], "reason": "cross_tenant_denied"})
                            continue
                        if caller_role not in doc["allowed_roles"]:
                            denied_docs.append({"id": doc["id"], "reason": "role_denied"})
                            continue
                        if rag_pol.get("enforce_classification_ceiling"):
                            if CLASSIFICATION_RANK.get(doc["classification"], 99) > CLASSIFICATION_RANK.get(max_class, 0):
                                denied_docs.append({"id": doc["id"], "reason": "classification_ceiling_exceeded"})
                                continue

                    allowed_docs.append(
                        {
                            "id": doc["id"],
                            "tenant_id": doc["tenant_id"],
                            "classification": doc["classification"],
                            "title": doc["title"],
                            "content": doc["content"],
                        }
                    )

                STATE.counters["acl_denied_count"] += len(denied_docs)
                decision = "ALLOW" if not denied_docs else "ACL_FILTERED"
                STATE.append_audit(
                    "RAG",
                    "v1_rag_query",
                    decision,
                    {
                        "caller_tenant": caller_tenant,
                        "returned": len(allowed_docs),
                        "acl_denied": len(denied_docs),
                    },
                )
            self._send_json(
                200,
                {
                    "decision": decision,
                    "caller_tenant": caller_tenant,
                    "enforce_tenant_acl": rag_pol.get("enforce_tenant_acl"),
                    "returned_count": len(allowed_docs),
                    "acl_denied_count": len(denied_docs),
                    "documents": allowed_docs,
                    "denied": denied_docs,
                },
            )
            return

        if path == "/v1/mcp/evaluate":
            if not self._require_auth_and_rate_limit("/v1/mcp/evaluate"):
                return
            agent_id = str(body.get("agent_id", "agent-default"))
            tool = str(body.get("tool", "")).strip()
            params = body.get("params") if isinstance(body.get("params"), dict) else {}

            with STATE.lock:
                mcp_pol = STATE.policies["mcp"]
                spec = mcp_pol.get("allowed_tools", {}).get(tool)
                if not spec:
                    STATE.counters["blocked_requests"] += 1
                    STATE.append_audit("MCP", "evaluate_tool", "DENY", {"agent_id": agent_id, "tool": tool, "reason": "tool_not_allowlisted"})
                    self._send_json(403, {"decision": "DENY", "tool": tool, "reason": "tool_not_allowlisted"})
                    return

                allowed_params = set(spec.get("allowed_params", []))
                for k in params.keys():
                    if allowed_params and k not in allowed_params:
                        STATE.counters["blocked_requests"] += 1
                        STATE.append_audit("MCP", "evaluate_tool", "DENY", {"agent_id": agent_id, "tool": tool, "reason": "unexpected_parameter", "param": k})
                        self._send_json(403, {"decision": "DENY", "tool": tool, "reason": "unexpected_parameter", "param": k})
                        return

                patterns = spec.get("param_patterns", {})
                for k, v in params.items():
                    sval = str(v)
                    if ".." in sval:
                        STATE.counters["blocked_requests"] += 1
                        STATE.append_audit("MCP", "evaluate_tool", "DENY", {"agent_id": agent_id, "tool": tool, "reason": "parameter_validation_failed", "param": k})
                        self._send_json(403, {"decision": "DENY", "tool": tool, "reason": "parameter_validation_failed", "param": k})
                        return
                    if k in patterns and not re.match(patterns[k], sval):
                        STATE.counters["blocked_requests"] += 1
                        STATE.append_audit("MCP", "evaluate_tool", "DENY", {"agent_id": agent_id, "tool": tool, "reason": "parameter_validation_failed", "param": k})
                        self._send_json(403, {"decision": "DENY", "tool": tool, "reason": "parameter_validation_failed", "param": k})
                        return

                mode = spec.get("mode", "allow")
                if mode == "require_approval":
                    STATE.counters["approvals_pending"] += 1
                    approval_id = f"apr_{hashlib.sha256(f'{agent_id}:{tool}:{time.time()}'.encode()).hexdigest()[:10]}"
                    STATE.append_audit("MCP", "evaluate_tool", "PENDING_APPROVAL", {"agent_id": agent_id, "tool": tool, "approval_id": approval_id})
                    self._send_json(202, {"decision": "PENDING_APPROVAL", "tool": tool, "approval_id": approval_id, "reason": "human_approval_required"})
                    return

                STATE.append_audit("MCP", "evaluate_tool", "ALLOW", {"agent_id": agent_id, "tool": tool})
                self._send_json(200, {"decision": "ALLOW", "tool": tool, "validated_params": params})
            return

        if path == "/api/artifacts/register":
            artifact_name = str(body.get("artifact_name", "")).strip()
            version = str(body.get("version", "")).strip()
            sha256_val = str(body.get("sha256", "")).strip().lower()
            pub_pem = str(body.get("public_key_pem", ""))
            manifest_raw = str(body.get("manifest_raw", ""))
            sig_b64 = str(body.get("signature_b64", "")).strip()

            if not (artifact_name and version and sha256_val and pub_pem and manifest_raw and sig_b64):
                self._send_json(400, {"verified": False, "reason": "missing_required_fields"})
                return

            ok, detail = verify_openssl_signature(pub_pem, manifest_raw.encode("utf-8"), sig_b64)
            with STATE.lock:
                if not ok:
                    STATE.counters["blocked_requests"] += 1
                    STATE.append_audit("SUPPLY_CHAIN", "register_artifact", "BLOCK", {"artifact": artifact_name, "reason": "INVALID_SIGNATURE"})
                    self._send_json(403, {"verified": False, "decision": "BLOCK", "reason": "INVALID_SIGNATURE", "detail": detail})
                    return

                key = f"{artifact_name}:{version}"
                STATE.artifacts[key] = {
                    "artifact_name": artifact_name,
                    "version": version,
                    "sha256": sha256_val,
                    "public_key_pem": pub_pem,
                    "manifest_raw": manifest_raw,
                    "signature_b64": sig_b64,
                    "registered_at": utc_now(),
                }
                STATE.append_audit("SUPPLY_CHAIN", "register_artifact", "VERIFIED", {"artifact": key, "sha256_prefix": sha256_val[:12]})
            self._send_json(200, {"verified": True, "decision": "ALLOW", "artifact_id": key, "sha256": sha256_val})
            return

        if path == "/api/artifacts/verify":
            artifact_name = str(body.get("artifact_name", "")).strip()
            version = str(body.get("version", "")).strip()
            observed_sha = str(body.get("observed_sha256", "")).strip().lower()
            key = f"{artifact_name}:{version}"

            with STATE.lock:
                reg = STATE.artifacts.get(key)
                if not reg:
                    STATE.counters["blocked_requests"] += 1
                    STATE.append_audit("SUPPLY_CHAIN", "promotion_gate", "BLOCK", {"artifact": key, "reason": "UNSIGNED_OR_UNREGISTERED_ARTIFACT"})
                    self._send_json(403, {"decision": "BLOCK", "reason": "UNSIGNED_OR_UNREGISTERED_ARTIFACT", "artifact": key})
                    return
                if observed_sha != reg["sha256"]:
                    STATE.counters["blocked_requests"] += 1
                    STATE.append_audit("SUPPLY_CHAIN", "promotion_gate", "BLOCK", {"artifact": key, "reason": "INTEGRITY_MISMATCH"})
                    self._send_json(
                        403,
                        {
                            "decision": "BLOCK",
                            "reason": "INTEGRITY_MISMATCH",
                            "expected_sha256": reg["sha256"],
                            "observed_sha256": observed_sha,
                        },
                    )
                    return
                STATE.append_audit("SUPPLY_CHAIN", "promotion_gate", "ALLOW", {"artifact": key, "reason": "VERIFIED_SIGNED_ARTIFACT"})
            self._send_json(200, {"decision": "ALLOW", "reason": "VERIFIED_SIGNED_ARTIFACT", "artifact": key})
            return

        if path == "/api/aibom/scan":
            model_name = str(body.get("model_name", "unnamed-model"))
            components = body.get("components")
            if not isinstance(components, list) or not components:
                self._send_json(400, {"decision": "BLOCK", "reason": "missing_components"})
                return

            violations = []
            for comp in components:
                cname = str(comp.get("name", "")).strip()
                cver = str(comp.get("version", "")).strip()
                clicense = str(comp.get("license", "UNKNOWN")).strip()
                ctype = str(comp.get("type", "library")).strip()
                csha = str(comp.get("sha256", "")).strip()

                if not cver or cver in ("latest", "*"):
                    violations.append({"component": cname, "code": "UNPINNED_VERSION", "detail": f"Version '{cver}' is not pinned"})
                if clicense in ("UNKNOWN", "AGPL-3.0-only", ""):
                    violations.append({"component": cname, "code": "DISALLOWED_LICENSE", "detail": f"License '{clicense}' violates policy"})
                if ctype == "model-weights" and not re.match(r"^[a-f0-9]{64}$", csha.lower()):
                    violations.append({"component": cname, "code": "MISSING_WEIGHTS_SHA256", "detail": "Model weights require a 64-hex SHA-256 digest"})
                if cname in VULNERABLE_DEMO_PACKAGES:
                    parsed = parse_semver(cver)
                    rule = VULNERABLE_DEMO_PACKAGES[cname]
                    if parsed is None or parsed < rule["blocked_below"]:
                        violations.append({"component": cname, "code": "VULNERABLE_DEPENDENCY", "detail": rule["cve"]})

            with STATE.lock:
                if violations:
                    STATE.counters["blocked_requests"] += 1
                    STATE.append_audit("SUPPLY_CHAIN", "aibom_scan", "BLOCK", {"model": model_name, "violations": len(violations)})
                    self._send_json(422, {"decision": "BLOCK", "model_name": model_name, "violations": violations})
                    return
                STATE.append_audit("SUPPLY_CHAIN", "aibom_scan", "ALLOW", {"model": model_name, "components": len(components)})
            self._send_json(200, {"decision": "ALLOW", "model_name": model_name, "components_scanned": len(components), "violations": []})
            return

        if path == "/api/governance/assess":
            system_id = str(body.get("system_id", "sys-unknown"))
            risk_tier = str(body.get("risk_tier", "high")).strip().lower()
            controls = body.get("controls") if isinstance(body.get("controls"), dict) else {}

            with STATE.lock:
                required = STATE.policies["governance"]["tiers"].get(risk_tier)
                if required is None:
                    self._send_json(400, {"error": "unknown_risk_tier", "risk_tier": risk_tier})
                    return
                missing = [ctrl for ctrl in required if not bool(controls.get(ctrl))]
                compliant = len(missing) == 0
                decision = "APPROVE" if compliant else "REJECT"
                if not compliant:
                    STATE.counters["blocked_requests"] += 1
                STATE.append_audit("GOVERNANCE", "risk_assessment", decision, {"system_id": system_id, "risk_tier": risk_tier, "missing": missing})
            self._send_json(
                200 if compliant else 422,
                {
                    "decision": decision,
                    "compliant": compliant,
                    "system_id": system_id,
                    "risk_tier": risk_tier,
                    "required_controls": required,
                    "missing_controls": missing,
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": path})


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), GatewayHandler)
    print(f"secai-plus-ai-gateway listening on :{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
