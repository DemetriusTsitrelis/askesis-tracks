#!/usr/bin/env python3
"""Local GitLab CI/CD Pipeline Simulator & DevSecOps Security Report UI."""

from __future__ import annotations

import copy
import datetime
import fnmatch
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

PORT = int(os.environ.get("PORT", "8095"))
WORKSPACE_DIR = os.environ.get("WORKSPACE_DIR", "/workspace")

RESERVED_TOP_KEYS = {
    "stages",
    "variables",
    "default",
    "workflow",
    "include",
    "image",
    "services",
    "before_script",
    "after_script",
    "cache",
    "pages",
    "spec",
}

BUILTIN_TEMPLATES: dict[str, dict[str, Any]] = {
    "Security/SAST.gitlab-ci.yml": {
        "sast": {
            "stage": "test",
            "variables": {"SAST_EXCLUDED_PATHS": "spec, test, tests, tmp"},
            "script": ["echo 'Running GitLab SAST template scan'"],
            "artifacts": {"reports": {"sast": "gl-sast-report.json"}},
        }
    },
    "Security/Secret-Detection.gitlab-ci.yml": {
        "secret_detection": {
            "stage": "test",
            "script": ["echo 'Running GitLab Secret Detection template scan'"],
            "artifacts": {"reports": {"secret_detection": "gl-secret-detection-report.json"}},
        }
    },
    "Security/Dependency-Scanning.gitlab-ci.yml": {
        "dependency_scanning": {
            "stage": "test",
            "script": ["echo 'Running GitLab Dependency Scanning & CycloneDX SBOM'"],
            "artifacts": {
                "reports": {
                    "dependency_scanning": "gl-dependency-scanning-report.json",
                    "cyclonedx": "gl-sbom-report.cdx.json",
                }
            },
        }
    },
    "Security/Container-Scanning.gitlab-ci.yml": {
        "container_scanning": {
            "stage": "test",
            "script": ["echo 'Running GitLab Container Scanning template'"],
            "artifacts": {"reports": {"container_scanning": "gl-container-scanning-report.json"}},
        }
    },
}

DEFAULT_RUNNERS = [
    {
        "id": "runner-shared-docker",
        "description": "Shared Instance Docker Runner",
        "scope": "instance",
        "executor": "docker",
        "tags": ["docker", "linux"],
        "protected": False,
        "run_untagged": True,
        "status": "online",
    },
    {
        "id": "runner-group-build",
        "description": "Group BuildKit Runner",
        "scope": "group",
        "executor": "kubernetes",
        "tags": ["docker", "linux", "buildkit"],
        "protected": False,
        "run_untagged": False,
        "status": "online",
    },
    {
        "id": "runner-prod-protected",
        "description": "Protected Production Deploy Runner",
        "scope": "project",
        "executor": "docker",
        "tags": ["prod-deploy", "linux"],
        "protected": True,
        "run_untagged": False,
        "status": "online",
    },
]

KNOWN_CVES: dict[str, dict[str, dict[str, str]]] = {
    "pyyaml": {
        "5.3.1": {
            "cve": "CVE-2020-14343",
            "severity": "Critical",
            "fixed_in": "5.4",
            "description": "Arbitrary code execution via unsafe FullLoader in PyYAML < 5.4",
        },
        "5.3": {
            "cve": "CVE-2020-14343",
            "severity": "Critical",
            "fixed_in": "5.4",
            "description": "Arbitrary code execution via unsafe FullLoader in PyYAML < 5.4",
        },
    },
    "urllib3": {
        "1.25.8": {
            "cve": "CVE-2021-33503",
            "severity": "High",
            "fixed_in": "1.26.5",
            "description": "Catastrophic backtracking DoS in URL authority parsing",
        }
    },
    "flask": {
        "1.1.1": {
            "cve": "CVE-2023-30861",
            "severity": "High",
            "fixed_in": "2.3.2",
            "description": "Session cookie disclosure via missing Vary: Cookie header",
        }
    },
    "lodash": {
        "4.17.15": {
            "cve": "CVE-2020-8203",
            "severity": "High",
            "fixed_in": "4.17.21",
            "description": "Prototype pollution in lodash zipObjectDeep",
        }
    },
    "requests": {
        "2.22.0": {
            "cve": "CVE-2023-32681",
            "severity": "Medium",
            "fixed_in": "2.31.0",
            "description": "Unintended leak of Proxy-Authorization header on redirect",
        }
    },
}

STATE: dict[str, Any] = {
    "pipelines": [],
    "security_reports": [],
    "environments": {},
    "runners": copy.deepcopy(DEFAULT_RUNNERS),
}


class GitLabYamlLoader(yaml.SafeLoader):
    """YAML SafeLoader extended with GitLab CI !reference tag support."""


def _reference_constructor(loader: yaml.SafeLoader, node: yaml.Node) -> dict[str, Any]:
    seq = loader.construct_sequence(node, deep=True)
    return {"__gitlab_reference__": seq}


GitLabYamlLoader.add_constructor("!reference", _reference_constructor)


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def deep_merge(base: Any, override: Any) -> Any:
    if isinstance(base, dict) and isinstance(override, dict):
        merged = copy.deepcopy(base)
        for k, v in override.items():
            if k in merged and isinstance(merged[k], dict) and isinstance(v, dict):
                merged[k] = deep_merge(merged[k], v)
            else:
                merged[k] = copy.deepcopy(v)
        return merged
    return copy.deepcopy(override)


def load_gitlab_yaml(raw_yaml: str) -> dict[str, Any]:
    parsed = yaml.load(raw_yaml, Loader=GitLabYamlLoader)
    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise ValueError(".gitlab-ci.yml top-level document must be a YAML mapping")
    return parsed


def resolve_includes(
    config: dict[str, Any],
    project_dir: str | None,
    errors: list[str],
    warnings: list[str],
    seen: set[str] | None = None,
) -> dict[str, Any]:
    seen = seen or set()
    includes = config.get("include")
    if not includes:
        return copy.deepcopy(config)
    if isinstance(includes, (str, dict)):
        includes = [includes]
    if not isinstance(includes, list):
        errors.append("include must be a string, mapping, or list")
        return copy.deepcopy(config)

    merged: dict[str, Any] = {}
    for entry in includes:
        inc_doc: dict[str, Any] = {}
        if isinstance(entry, str):
            entry = {"local": entry}
        if not isinstance(entry, dict):
            errors.append(f"Invalid include entry: {entry!r}")
            continue
        if "local" in entry:
            rel = str(entry["local"]).lstrip("/")
            if not project_dir:
                errors.append(f"Cannot resolve local include '{rel}' without project_dir")
                continue
            target = os.path.normpath(os.path.join(project_dir, rel))
            if target in seen:
                errors.append(f"Cyclic include detected for '{rel}'")
                continue
            if not os.path.isfile(target):
                errors.append(f"Included local file not found: {rel}")
                continue
            seen.add(target)
            try:
                with open(target, "r", encoding="utf-8") as fh:
                    inc_doc = load_gitlab_yaml(fh.read())
                inc_doc = resolve_includes(inc_doc, project_dir, errors, warnings, seen)
            except Exception as exc:
                errors.append(f"Failed parsing include '{rel}': {exc}")
                continue
        elif "template" in entry:
            tpl = str(entry["template"])
            if tpl in BUILTIN_TEMPLATES:
                inc_doc = copy.deepcopy(BUILTIN_TEMPLATES[tpl])
            else:
                warnings.append(f"Built-in template '{tpl}' stubbed in local simulator")
        elif "component" in entry:
            comp = str(entry["component"])
            if "@" not in comp or comp.endswith("@~latest") or comp.endswith("@main"):
                warnings.append(f"CI/CD component '{comp}' is not pinned to an immutable semver/SHA tag")
        elif "project" in entry:
            if not entry.get("ref"):
                warnings.append(f"Project include '{entry['project']}' omits 'ref' pinning")
        else:
            warnings.append(f"Unsupported include directive: {entry!r}")
        merged = deep_merge(merged, inc_doc)

    # Local config overrides included definitions (GitLab precedence)
    top_copy = copy.deepcopy(config)
    top_copy.pop("include", None)
    return deep_merge(merged, top_copy)


def resolve_references(obj: Any, root: dict[str, Any], errors: list[str], depth: int = 0) -> Any:
    if depth > 12:
        errors.append("Exceeded maximum !reference nesting depth")
        return obj
    if isinstance(obj, dict):
        if "__gitlab_reference__" in obj:
            ref = obj["__gitlab_reference__"]
            if not isinstance(ref, list) or len(ref) != 2:
                errors.append(f"Invalid !reference tag: {ref!r} (expected [job_name, section])")
                return []
            target_job, section = str(ref[0]), str(ref[1])
            job_def = root.get(target_job)
            if not isinstance(job_def, dict) or section not in job_def:
                errors.append(f"!reference [{target_job}, {section}] not found")
                return []
            return resolve_references(copy.deepcopy(job_def[section]), root, errors, depth + 1)
        return {k: resolve_references(v, root, errors, depth + 1) for k, v in obj.items()}
    if isinstance(obj, list):
        out: list[Any] = []
        for item in obj:
            resolved = resolve_references(item, root, errors, depth + 1)
            if isinstance(item, dict) and "__gitlab_reference__" in item and isinstance(resolved, list):
                out.extend(resolved)
            else:
                out.append(resolved)
        return out
    return obj


def resolve_extends(config: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    resolved = copy.deepcopy(config)

    def _expand(name: str, stack: list[str]) -> dict[str, Any]:
        if name in stack:
            errors.append(f"Cyclic extends detected: {' -> '.join(stack + [name])}")
            return {}
        job = resolved.get(name)
        if not isinstance(job, dict):
            return {}
        parents = job.get("extends")
        if not parents:
            return copy.deepcopy(job)
        if isinstance(parents, str):
            parents = [parents]
        base: dict[str, Any] = {}
        for parent in parents:
            if parent not in resolved or not isinstance(resolved[parent], dict):
                errors.append(f"Job '{name}' extends unknown template '{parent}'")
                continue
            base = deep_merge(base, _expand(parent, stack + [name]))
        own = copy.deepcopy(job)
        own.pop("extends", None)
        return deep_merge(base, own)

    for key, val in list(resolved.items()):
        if key in RESERVED_TOP_KEYS or not isinstance(val, dict):
            continue
        if "extends" in val:
            resolved[key] = _expand(key, [])
    return resolved


def parse_and_validate_ci(
    raw_yaml: str | None = None,
    project_dir: str | None = None,
    ci_file: str = ".gitlab-ci.yml",
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []

    if raw_yaml is None:
        if not project_dir:
            return {"valid": False, "errors": ["Either 'yaml' or 'project_dir' is required"], "warnings": []}
        path = os.path.join(project_dir, ci_file)
        if not os.path.isfile(path):
            return {"valid": False, "errors": [f"CI file not found: {path}"], "warnings": []}
        with open(path, "r", encoding="utf-8") as fh:
            raw_yaml = fh.read()

    try:
        raw_cfg = load_gitlab_yaml(raw_yaml)
    except Exception as exc:
        return {"valid": False, "errors": [f"YAML syntax error: {exc}"], "warnings": []}

    cfg = resolve_includes(raw_cfg, project_dir, errors, warnings)
    cfg = resolve_extends(cfg, errors)
    cfg = resolve_references(cfg, cfg, errors)

    stages = cfg.get("stages", ["build", "test", "deploy"])
    if not isinstance(stages, list) or not all(isinstance(s, str) for s in stages):
        errors.append("'stages' must be a list of stage names")
        stages = ["build", "test", "deploy"]

    defaults = cfg.get("default", {})
    if not isinstance(defaults, dict):
        errors.append("'default' must be a mapping")
        defaults = {}

    jobs: dict[str, dict[str, Any]] = {}
    for key, val in cfg.items():
        if key in RESERVED_TOP_KEYS or key.startswith("."):
            continue
        if not isinstance(val, dict):
            errors.append(f"Job '{key}' must be a mapping")
            continue
        job = deep_merge(defaults, val)
        stage = job.get("stage", "test")
        if stage not in stages:
            errors.append(f"Job '{key}' references undefined stage '{stage}' (defined: {stages})")
        if "script" not in job and "trigger" not in job:
            errors.append(f"Job '{key}' must define 'script' or 'trigger'")
        if "rules" in job and ("only" in job or "except" in job):
            errors.append(f"Job '{key}' cannot combine 'rules' with deprecated 'only'/'except'")
        if "only" in job or "except" in job:
            warnings.append(f"Job '{key}' uses legacy 'only'/'except'; prefer 'rules'")
        job["stage"] = stage
        jobs[key] = job

    if not jobs:
        errors.append("Pipeline defines no runnable (non-hidden) jobs")

    # Validate needs: and build DAG
    dag_edges: dict[str, list[str]] = {name: [] for name in jobs}
    stage_idx = {s: i for i, s in enumerate(stages)}
    for name, job in jobs.items():
        needs = job.get("needs")
        if needs is None:
            continue
        if not isinstance(needs, list):
            errors.append(f"Job '{name}' 'needs' must be a list")
            continue
        for item in needs:
            dep_name = item["job"] if isinstance(item, dict) and "job" in item else item
            if not isinstance(dep_name, str):
                errors.append(f"Job '{name}' has invalid 'needs' entry: {item!r}")
                continue
            if dep_name not in jobs:
                errors.append(f"Job '{name}' needs unknown job '{dep_name}'")
                continue
            if dep_name == name:
                errors.append(f"DAG cycle detected: job '{name}' cannot need itself")
                continue
            dag_edges[name].append(dep_name)

    # Detect DAG cycles using DFS 3-color marking
    color: dict[str, int] = {name: 0 for name in jobs}

    def _dfs(node: str, path: list[str]) -> None:
        color[node] = 1
        for dep in dag_edges.get(node, []):
            if color.get(dep) == 1:
                cycle = " -> ".join(path[path.index(dep):] + [dep]) if dep in path else f"{node} -> {dep}"
                errors.append(f"DAG cycle detected involving: {cycle}")
            elif color.get(dep) == 0:
                _dfs(dep, path + [dep])
        color[node] = 2

    for jname in jobs:
        if color[jname] == 0:
            _dfs(jname, [jname])

    # Compute effective DAG waves (topological layers)
    dag_layers: list[list[str]] = []
    if not any("DAG cycle" in e for e in errors):
        # Jobs with explicit needs: [] have no predecessors; jobs without needs depend on prior stage jobs
        effective_deps: dict[str, set[str]] = {}
        for jname, job in jobs.items():
            if "needs" in job and isinstance(job["needs"], list):
                effective_deps[jname] = set(dag_edges[jname])
            else:
                my_idx = stage_idx.get(job["stage"], 0)
                prior = {
                    other
                    for other, ojob in jobs.items()
                    if stage_idx.get(ojob["stage"], 0) < my_idx
                }
                effective_deps[jname] = prior

        remaining = set(jobs.keys())
        completed: set[str] = set()
        while remaining:
            wave = sorted([j for j in remaining if effective_deps[j].issubset(completed)])
            if not wave:
                errors.append(f"DAG cycle detected among jobs: {sorted(remaining)}")
                break
            dag_layers.append(wave)
            completed.update(wave)
            remaining -= set(wave)

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "stages": stages,
        "jobs": {
            k: {
                "stage": v["stage"],
                "needs": v.get("needs"),
                "tags": v.get("tags", []),
                "allow_failure": bool(v.get("allow_failure", False)),
                "environment": v.get("environment"),
                "resource_group": v.get("resource_group"),
                "has_cache": "cache" in v,
                "has_artifacts": "artifacts" in v,
                "has_rules": "rules" in v,
            }
            for k, v in jobs.items()
        },
        "dag_layers": dag_layers,
        "resolved_config": cfg,
        "resolved_jobs": jobs,
    }


def _eval_atom(expr: str, env: dict[str, str]) -> bool:
    expr = expr.strip()
    if not expr:
        return True
    if expr.startswith("!"):
        return not _eval_atom(expr[1:].strip(), env)

    # Regex match: $VAR =~ /pattern/ or $VAR !~ /pattern/
    m = re.match(r"^\$([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!~)\s*/(.*)/([imsx]*)$", expr)
    if m:
        var_name, op, pattern, flags_str = m.groups()
        val = env.get(var_name, "")
        flags = re.IGNORECASE if "i" in flags_str else 0
        matched = re.search(pattern, val, flags) is not None
        return matched if op == "=~" else not matched

    # Equality: $VAR == "val" or $VAR == $OTHER or $VAR != "val"
    m = re.match(r"^\$([A-Za-z_][A-Za-z0-9_]*)\s*(==|!=)\s*(.+)$", expr)
    if m:
        var_name, op, rhs = m.groups()
        lhs_val = env.get(var_name, "")
        rhs = rhs.strip()
        if rhs == "null":
            rhs_val = ""
        elif (rhs.startswith('"') and rhs.endswith('"')) or (rhs.startswith("'") and rhs.endswith("'")):
            rhs_val = rhs[1:-1]
        elif rhs.startswith("$"):
            rhs_val = env.get(rhs[1:], "")
        else:
            rhs_val = rhs
        return (lhs_val == rhs_val) if op == "==" else (lhs_val != rhs_val)

    # Truthiness: $VAR
    m = re.match(r"^\$([A-Za-z_][A-Za-z0-9_]*)$", expr)
    if m:
        return bool(env.get(m.group(1), ""))

    return expr.lower() in ("true", "1", "yes")


def eval_gitlab_if(expr: str, env: dict[str, str]) -> bool:
    or_parts = [p.strip() for p in expr.split("||")]
    for or_part in or_parts:
        and_parts = [a.strip() for a in or_part.split("&&")]
        if all(_eval_atom(a, env) for a in and_parts):
            return True
    return False


def eval_rules_list(
    rules: list[dict[str, Any]],
    env: dict[str, str],
    changed_files: list[str],
    project_dir: str | None,
    default_when: str = "on_success",
) -> dict[str, Any]:
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        matched = True
        if "if" in rule and rule["if"] is not None:
            if not eval_gitlab_if(str(rule["if"]), env):
                matched = False
        if matched and "changes" in rule:
            patterns = rule["changes"]
            if isinstance(patterns, dict):
                patterns = patterns.get("paths", [])
            if isinstance(patterns, str):
                patterns = [patterns]
            if not any(
                fnmatch.fnmatch(f, pat) or (pat.endswith("/**") and f.startswith(pat[:-3]))
                for f in changed_files
                for pat in patterns
            ):
                matched = False
        if matched and "exists" in rule:
            patterns = rule["exists"]
            if isinstance(patterns, str):
                patterns = [patterns]
            found = False
            if project_dir and os.path.isdir(project_dir):
                for root_d, _, files in os.walk(project_dir):
                    for fn in files:
                        rel = os.path.relpath(os.path.join(root_d, fn), project_dir)
                        if any(fnmatch.fnmatch(rel, pat) for pat in patterns):
                            found = True
                            break
                    if found:
                        break
            if not found:
                matched = False
        if matched:
            return {
                "matched": True,
                "when": rule.get("when", default_when),
                "allow_failure": rule.get("allow_failure"),
                "variables": rule.get("variables", {}),
                "rule": rule,
            }
    return {"matched": False, "when": "never", "allow_failure": None, "variables": {}, "rule": None}


def build_ci_env(context: dict[str, Any], global_vars: dict[str, Any]) -> dict[str, str]:
    branch = str(context.get("CI_COMMIT_BRANCH", ""))
    default_branch = str(context.get("CI_DEFAULT_BRANCH", "main"))
    tag = str(context.get("CI_COMMIT_TAG", ""))
    source = str(context.get("CI_PIPELINE_SOURCE", "push"))
    mr_iid = str(context.get("CI_MERGE_REQUEST_IID", ""))
    open_mr = str(context.get("CI_OPEN_MERGE_REQUESTS", ""))
    ref_name = tag or branch or str(context.get("CI_COMMIT_REF_NAME", default_branch))
    ref_slug = re.sub(r"[^a-z0-9]+", "-", ref_name.lower()).strip("-")[:63]
    protected = str(
        context.get(
            "CI_COMMIT_REF_PROTECTED",
            "true" if (branch == default_branch or bool(tag)) else "false",
        )
    ).lower()

    env: dict[str, str] = {
        "CI": "true",
        "GITLAB_CI": "true",
        "CI_SERVER_URL": f"http://simulator:{PORT}",
        "CI_PIPELINE_SOURCE": source,
        "CI_DEFAULT_BRANCH": default_branch,
        "CI_COMMIT_BRANCH": branch,
        "CI_COMMIT_TAG": tag,
        "CI_COMMIT_REF_NAME": ref_name,
        "CI_COMMIT_REF_SLUG": ref_slug,
        "CI_COMMIT_REF_PROTECTED": protected,
        "CI_COMMIT_SHORT_SHA": str(context.get("CI_COMMIT_SHORT_SHA", "a1b2c3d4")),
        "CI_MERGE_REQUEST_IID": mr_iid,
        "CI_OPEN_MERGE_REQUESTS": open_mr,
        "CI_PROJECT_NAME": str(context.get("CI_PROJECT_NAME", "local-app")),
    }
    for k, v in (global_vars or {}).items():
        if isinstance(v, dict) and "value" in v:
            env[str(k)] = str(v["value"])
        else:
            env[str(k)] = str(v)
    for k, v in (context.get("variables") or {}).items():
        env[str(k)] = str(v)
    return env


def evaluate_pipeline_rules(
    parsed: dict[str, Any],
    context: dict[str, Any],
    project_dir: str | None = None,
) -> dict[str, Any]:
    cfg = parsed["resolved_config"]
    jobs = parsed["resolved_jobs"]
    global_vars = cfg.get("variables") or {}
    env = build_ci_env(context, global_vars)
    changed_files = list(context.get("changed_files") or [])

    workflow = cfg.get("workflow") or {}
    workflow_rules = workflow.get("rules")
    workflow_allowed = True
    workflow_reason = "no workflow:rules defined (default allow)"
    if isinstance(workflow_rules, list) and workflow_rules:
        wf_res = eval_rules_list(workflow_rules, env, changed_files, project_dir, default_when="always")
        workflow_allowed = wf_res["when"] != "never"
        workflow_reason = f"matched rule {wf_res['rule']}" if wf_res["matched"] else "no workflow:rules matched (default never)"
        for k, v in (wf_res.get("variables") or {}).items():
            env[str(k)] = str(v)

    job_decisions: dict[str, dict[str, Any]] = {}
    for jname, job in jobs.items():
        if not workflow_allowed:
            job_decisions[jname] = {"run": False, "when": "never", "reason": "skipped by workflow:rules"}
            continue
        if "rules" in job and isinstance(job["rules"], list):
            res = eval_rules_list(job["rules"], env, changed_files, project_dir, default_when=job.get("when", "on_success"))
            job_decisions[jname] = {
                "run": res["when"] != "never",
                "when": res["when"],
                "allow_failure": res["allow_failure"] if res["allow_failure"] is not None else bool(job.get("allow_failure", False)),
                "variables": res.get("variables", {}),
                "matched": res["matched"],
            }
        else:
            when = job.get("when", "on_success")
            job_decisions[jname] = {
                "run": when != "never",
                "when": when,
                "allow_failure": bool(job.get("allow_failure", False)),
                "variables": {},
                "matched": True,
            }

    return {
        "workflow_allowed": workflow_allowed,
        "workflow_reason": workflow_reason,
        "env": env,
        "jobs": job_decisions,
    }


def match_runner(job_tags: list[str], is_protected_ref: bool) -> tuple[dict[str, Any] | None, str | None]:
    req_tags = set(job_tags or [])
    candidates = []
    for r in STATE["runners"]:
        if r.get("status") != "online":
            continue
        if req_tags:
            if req_tags.issubset(set(r.get("tags", []))):
                candidates.append(r)
        elif r.get("run_untagged", False):
            candidates.append(r)

    if not candidates:
        return None, f"NO_MATCHING_RUNNER: no online runner matches tags {sorted(req_tags)}"

    # Prefer unprotected runner on unprotected refs; block if only protected runners match
    for r in candidates:
        if not r.get("protected", False) or is_protected_ref:
            return r, None
    return None, (
        f"PROTECTED_RUNNER_DENIED: tags {sorted(req_tags)} only match protected runner(s) "
        f"{[r['id'] for r in candidates]}, which cannot run on unprotected ref"
    )


def compute_cache_key(cache_cfg: dict[str, Any], project_dir: str, env: dict[str, str]) -> str:
    key = cache_cfg.get("key", "default")
    if isinstance(key, dict) and "files" in key:
        h = hashlib.sha256()
        files = key["files"] if isinstance(key["files"], list) else [key["files"]]
        for rel in files:
            fpath = os.path.join(project_dir, str(rel))
            h.update(str(rel).encode("utf-8"))
            if os.path.isfile(fpath):
                with open(fpath, "rb") as fh:
                    h.update(fh.read())
        prefix = key.get("prefix", "")
        digest = h.hexdigest()[:12]
        return f"{prefix}-{digest}" if prefix else digest
    key_str = str(key)
    for k, v in env.items():
        key_str = key_str.replace(f"${k}", v).replace(f"${{{k}}}", v)
    return re.sub(r"[^A-Za-z0-9._-]+", "-", key_str)


def copy_glob_paths(src_root: str, dst_root: str, patterns: list[str]) -> list[str]:
    copied: list[str] = []
    os.makedirs(dst_root, exist_ok=True)
    for pat in patterns:
        src_path = os.path.join(src_root, pat)
        if os.path.isdir(src_path):
            target = os.path.join(dst_root, pat)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if os.path.exists(target):
                shutil.rmtree(target)
            shutil.copytree(src_path, target)
            copied.append(pat)
        elif os.path.isfile(src_path):
            target = os.path.join(dst_root, pat)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(src_path, target)
            copied.append(pat)
        else:
            for root_d, _, files in os.walk(src_root):
                if ".gitlab-sim-" in root_d or "/.git" in root_d:
                    continue
                for fn in files:
                    full = os.path.join(root_d, fn)
                    rel = os.path.relpath(full, src_root)
                    if fnmatch.fnmatch(rel, pat):
                        target = os.path.join(dst_root, rel)
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        shutil.copy2(full, target)
                        copied.append(rel)
    return sorted(set(copied))


def restore_tree(src_root: str, dst_root: str) -> list[str]:
    restored: list[str] = []
    if not os.path.isdir(src_root):
        return restored
    for root_d, _, files in os.walk(src_root):
        for fn in files:
            src = os.path.join(root_d, fn)
            rel = os.path.relpath(src, src_root)
            dst = os.path.join(dst_root, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            restored.append(rel)
    return sorted(restored)


def run_pipeline(payload: dict[str, Any]) -> dict[str, Any]:
    project_dir = payload.get("project_dir")
    raw_yaml = payload.get("yaml")
    ci_file = payload.get("ci_file", ".gitlab-ci.yml")
    context = payload.get("context") or {}
    trigger_manual = bool(payload.get("trigger_manual", False))

    parsed = parse_and_validate_ci(raw_yaml=raw_yaml, project_dir=project_dir, ci_file=ci_file)
    if not parsed["valid"]:
        return {
            "status": "invalid",
            "valid": False,
            "errors": parsed["errors"],
            "warnings": parsed["warnings"],
        }

    eval_res = evaluate_pipeline_rules(parsed, context, project_dir)
    pipeline_id = f"pl-{uuid.uuid4().hex[:8]}"
    started_at = now_iso()

    if not eval_res["workflow_allowed"]:
        record = {
            "id": pipeline_id,
            "status": "skipped",
            "started_at": started_at,
            "finished_at": now_iso(),
            "project_dir": project_dir,
            "workflow_allowed": False,
            "workflow_reason": eval_res["workflow_reason"],
            "stages": parsed["stages"],
            "dag_layers": parsed["dag_layers"],
            "jobs": [],
        }
        STATE["pipelines"].insert(0, record)
        STATE["pipelines"] = STATE["pipelines"][:30]
        return record

    work_dir = project_dir if (project_dir and os.path.isdir(project_dir)) else "/tmp/gitlab-sim-ephemeral"
    os.makedirs(work_dir, exist_ok=True)
    cache_root = os.path.join(work_dir, ".gitlab-sim-cache")
    artifacts_root = os.path.join(work_dir, ".gitlab-sim-artifacts", pipeline_id)
    os.makedirs(cache_root, exist_ok=True)
    os.makedirs(artifacts_root, exist_ok=True)

    base_env = eval_res["env"]
    is_protected = base_env.get("CI_COMMIT_REF_PROTECTED", "false") == "true"
    resolved_jobs = parsed["resolved_jobs"]

    job_results: dict[str, dict[str, Any]] = {}
    job_dotenv_vars: dict[str, dict[str, str]] = {}
    job_order: list[dict[str, Any]] = []
    pipeline_failed = False

    for wave_idx, wave in enumerate(parsed["dag_layers"]):
        for jname in wave:
            job = resolved_jobs[jname]
            decision = eval_res["jobs"][jname]
            if not decision["run"]:
                rec = {
                    "name": jname,
                    "stage": job["stage"],
                    "wave": wave_idx,
                    "status": "skipped",
                    "reason": "rules evaluated to when: never",
                }
                job_results[jname] = rec
                job_order.append(rec)
                continue

            # Check dependencies / failure conditions
            when = decision["when"]
            if when == "manual" and not trigger_manual:
                rec = {
                    "name": jname,
                    "stage": job["stage"],
                    "wave": wave_idx,
                    "status": "manual",
                    "environment": job.get("environment"),
                    "resource_group": job.get("resource_group"),
                    "reason": "awaiting manual approval gate",
                }
                job_results[jname] = rec
                job_order.append(rec)
                continue

            if pipeline_failed and when not in ("on_failure", "always"):
                rec = {
                    "name": jname,
                    "stage": job["stage"],
                    "wave": wave_idx,
                    "status": "skipped",
                    "reason": "upstream job failed",
                }
                job_results[jname] = rec
                job_order.append(rec)
                continue

            if not pipeline_failed and when == "on_failure":
                rec = {
                    "name": jname,
                    "stage": job["stage"],
                    "wave": wave_idx,
                    "status": "skipped",
                    "reason": "when: on_failure not triggered",
                }
                job_results[jname] = rec
                job_order.append(rec)
                continue

            # Match runner
            runner, runner_err = match_runner(job.get("tags", []), is_protected)
            if runner_err:
                allow_fail = bool(decision.get("allow_failure", False))
                rec = {
                    "name": jname,
                    "stage": job["stage"],
                    "wave": wave_idx,
                    "status": "allowed_failure" if allow_fail else "failed",
                    "error": runner_err,
                    "runner": None,
                }
                if not allow_fail:
                    pipeline_failed = True
                job_results[jname] = rec
                job_order.append(rec)
                continue

            # Build job environment (global < workflow < job variables < dotenv from upstream)
            job_env = os.environ.copy()
            job_env.update(base_env)
            job_env["CI_PIPELINE_ID"] = pipeline_id
            job_env["CI_JOB_NAME"] = jname
            job_env["CI_JOB_STAGE"] = job["stage"]
            job_env["CI_RUNNER_ID"] = runner["id"]

            # Determine which upstream jobs supply artifacts & dotenv
            artifact_sources: list[str] = []
            if "needs" in job and isinstance(job["needs"], list):
                for item in job["needs"]:
                    if isinstance(item, dict):
                        if item.get("artifacts", True):
                            artifact_sources.append(item["job"])
                    elif isinstance(item, str):
                        artifact_sources.append(item)
            elif "dependencies" in job and isinstance(job["dependencies"], list):
                artifact_sources = [str(d) for d in job["dependencies"]]
            else:
                stage_i = parsed["stages"].index(job["stage"])
                artifact_sources = [
                    prev
                    for prev, prev_rec in job_results.items()
                    if prev_rec.get("status") in ("success", "allowed_failure")
                    and parsed["stages"].index(resolved_jobs[prev]["stage"]) < stage_i
                ]

            downloaded_artifacts: list[str] = []
            for src_job in artifact_sources:
                src_dir = os.path.join(artifacts_root, src_job)
                if os.path.isdir(src_dir):
                    downloaded_artifacts.extend(restore_tree(src_dir, work_dir))
                for dk, dv in job_dotenv_vars.get(src_job, {}).items():
                    job_env[dk] = dv

            for k, v in (job.get("variables") or {}).items():
                job_env[str(k)] = str(v["value"] if isinstance(v, dict) and "value" in v else v)
            for k, v in (decision.get("variables") or {}).items():
                job_env[str(k)] = str(v)

            # Restore cache
            cache_info: dict[str, Any] = {"status": "none"}
            cache_cfg = job.get("cache")
            if isinstance(cache_cfg, list) and cache_cfg:
                cache_cfg = cache_cfg[0]
            if isinstance(cache_cfg, dict):
                ckey = compute_cache_key(cache_cfg, work_dir, job_env)
                policy = str(cache_cfg.get("policy", "pull-push"))
                cdir = os.path.join(cache_root, ckey)
                cstatus = "miss"
                if policy in ("pull-push", "pull"):
                    if os.path.isdir(cdir):
                        restore_tree(cdir, work_dir)
                        cstatus = "hit"
                    else:
                        for fb in cache_cfg.get("fallback_keys", []):
                            fb_dir = os.path.join(cache_root, str(fb))
                            if os.path.isdir(fb_dir):
                                restore_tree(fb_dir, work_dir)
                                cstatus = f"fallback_hit:{fb}"
                                break
                else:
                    cstatus = "push_only"
                cache_info = {"key": ckey, "policy": policy, "status": cstatus}

            # Execute before_script + script + after_script
            cmds: list[str] = []
            for section in ("before_script", "script"):
                sec_val = job.get(section)
                if isinstance(sec_val, str):
                    cmds.append(sec_val)
                elif isinstance(sec_val, list):
                    cmds.extend(str(c) for c in sec_val)

            t0 = time.monotonic()
            proc = subprocess.run(
                ["/bin/bash", "-euo", "pipefail", "-c", "\n".join(cmds)],
                cwd=work_dir,
                env=job_env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            after_out = ""
            if job.get("after_script"):
                after_val = job["after_script"]
                after_cmds = [after_val] if isinstance(after_val, str) else [str(c) for c in after_val]
                aproc = subprocess.run(
                    ["/bin/bash", "-c", "\n".join(after_cmds)],
                    cwd=work_dir,
                    env=job_env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                after_out = aproc.stdout + aproc.stderr
            duration_ms = int((time.monotonic() - t0) * 1000)

            succeeded = proc.returncode == 0
            allow_fail = bool(decision.get("allow_failure", False))
            status = "success" if succeeded else ("allowed_failure" if allow_fail else "failed")
            if status == "failed":
                pipeline_failed = True

            # Save cache if policy allows and job succeeded
            if isinstance(cache_cfg, dict) and succeeded and cache_info.get("policy") in ("pull-push", "push"):
                cpaths = cache_cfg.get("paths", [])
                if isinstance(cpaths, str):
                    cpaths = [cpaths]
                saved_cache = copy_glob_paths(work_dir, os.path.join(cache_root, cache_info["key"]), cpaths)
                cache_info["saved_paths"] = saved_cache

            # Save artifacts & parse dotenv report
            uploaded_artifacts: list[str] = []
            dotenv_exported: dict[str, str] = {}
            art_cfg = job.get("artifacts")
            if isinstance(art_cfg, dict):
                art_when = art_cfg.get("when", "on_success")
                should_upload = (
                    art_when == "always"
                    or (art_when == "on_success" and succeeded)
                    or (art_when == "on_failure" and not succeeded)
                )
                if should_upload:
                    apaths = list(art_cfg.get("paths", []) or [])
                    reports = art_cfg.get("reports") or {}
                    for rtype, rval in reports.items():
                        rlist = [rval] if isinstance(rval, str) else list(rval)
                        apaths.extend(rlist)
                        if rtype == "dotenv":
                            for df in rlist:
                                df_path = os.path.join(work_dir, df)
                                if os.path.isfile(df_path):
                                    with open(df_path, "r", encoding="utf-8") as fh:
                                        for line in fh:
                                            line = line.strip()
                                            if line and not line.startswith("#") and "=" in line:
                                                dk, dv = line.split("=", 1)
                                                dotenv_exported[dk.strip()] = dv.strip().strip('"').strip("'")
                    uploaded_artifacts = copy_glob_paths(work_dir, os.path.join(artifacts_root, jname), apaths)
                    if dotenv_exported:
                        job_dotenv_vars[jname] = dotenv_exported

            # Track environment deployment
            env_record = None
            env_cfg = job.get("environment")
            if env_cfg and succeeded:
                if isinstance(env_cfg, str):
                    env_name = env_cfg
                    env_action = "start"
                    env_tier = "other"
                    env_url = ""
                    on_stop = None
                else:
                    env_name = str(env_cfg.get("name", "default"))
                    env_action = str(env_cfg.get("action", "start"))
                    env_tier = str(env_cfg.get("deployment_tier", "production" if "prod" in env_name else "staging"))
                    env_url = str(env_cfg.get("url", ""))
                    on_stop = env_cfg.get("on_stop")
                for k, v in job_env.items():
                    if k.startswith("CI_"):
                        env_name = env_name.replace(f"${k}", v).replace(f"${{{k}}}", v)
                        env_url = env_url.replace(f"${k}", v).replace(f"${{{k}}}", v)
                env_record = {
                    "name": env_name,
                    "action": env_action,
                    "state": "stopped" if env_action == "stop" else "available",
                    "deployment_tier": env_tier,
                    "url": env_url,
                    "on_stop": on_stop,
                    "resource_group": job.get("resource_group"),
                    "last_job": jname,
                    "last_pipeline": pipeline_id,
                    "updated_at": now_iso(),
                }
                STATE["environments"][env_name] = env_record

            rec = {
                "name": jname,
                "stage": job["stage"],
                "wave": wave_idx,
                "status": status,
                "exit_code": proc.returncode,
                "duration_ms": duration_ms,
                "runner": runner["id"],
                "cache": cache_info,
                "downloaded_artifacts": sorted(set(downloaded_artifacts)),
                "uploaded_artifacts": uploaded_artifacts,
                "dotenv_exported": dotenv_exported,
                "environment": env_record,
                "resource_group": job.get("resource_group"),
                "output": (proc.stdout + proc.stderr + after_out)[-4000:],
            }
            job_results[jname] = rec
            job_order.append(rec)

    pipeline_status = "failed" if pipeline_failed else "success"
    record = {
        "id": pipeline_id,
        "status": pipeline_status,
        "valid": True,
        "started_at": started_at,
        "finished_at": now_iso(),
        "project_dir": project_dir,
        "workflow_allowed": True,
        "stages": parsed["stages"],
        "dag_layers": parsed["dag_layers"],
        "jobs": job_order,
    }
    STATE["pipelines"].insert(0, record)
    STATE["pipelines"] = STATE["pipelines"][:30]
    return record


def run_security_scan(payload: dict[str, Any]) -> dict[str, Any]:
    project_dir = payload.get("project_dir")
    if not project_dir or not os.path.isdir(project_dir):
        return {"ok": False, "error": f"project_dir not found: {project_dir}"}

    policy = payload.get("policy") or {"max_critical": 0, "max_high": 0}
    write_reports = payload.get("write_reports", True)

    sast_findings: list[dict[str, Any]] = []
    secret_findings: list[dict[str, Any]] = []
    dep_findings: list[dict[str, Any]] = []
    container_findings: list[dict[str, Any]] = []
    sbom_components: list[dict[str, Any]] = []

    sast_rules = [
        ("SAST-PY-EVAL", "High", r"\beval\s*\(", "Unsafe dynamic eval() call enables code injection"),
        ("SAST-PY-EXEC", "High", r"\bexec\s*\(", "Unsafe dynamic exec() call enables code injection"),
        ("SAST-PY-SHELL", "High", r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True", "subprocess with shell=True risks command injection"),
        ("SAST-PY-YAML", "Critical", r"yaml\.load\s*\([^)]*\)(?!.*SafeLoader)", "Unsafe yaml.load() without SafeLoader"),
        ("SAST-SQL-FMT", "High", r"execute\s*\(\s*f[\"'][^\"']*SELECT|execute\s*\([^)]*\+", "Potential SQL injection via string formatting in execute()"),
        ("SAST-WEAK-HASH", "Medium", r"hashlib\.(md5|sha1)\s*\(", "Weak cryptographic hash algorithm (MD5/SHA1)"),
    ]

    secret_rules = [
        ("SECRET-GITLAB-PAT", "Critical", r"glpat-[A-Za-z0-9_-]{8,}", "Hardcoded GitLab Personal Access Token detected"),
        ("SECRET-AWS-KEY", "Critical", r"AKIA[0-9A-Z]{16}", "Hardcoded AWS Access Key ID detected"),
        ("SECRET-PRIVATE-KEY", "Critical", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "Private key material committed to repository"),
        ("SECRET-GENERIC", "High", r"(?i)(api_key|secret_key|password)\s*=\s*[\"'][^\"']{8,}[\"']", "Hardcoded credential literal detected"),
    ]

    for root_d, dirs, files in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in (".git", ".gitlab-sim-cache", ".gitlab-sim-artifacts", "__pycache__")]
        for fn in sorted(files):
            full = os.path.join(root_d, fn)
            rel = os.path.relpath(full, project_dir)
            if fn.startswith("gl-") and fn.endswith(".json"):
                continue
            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                    lines = fh.readlines()
            except OSError:
                continue

            # SAST on source files
            if fn.endswith((".py", ".js", ".mjs", ".ts", ".sh")):
                for idx, line in enumerate(lines, start=1):
                    for rid, sev, pat, msg in sast_rules:
                        if re.search(pat, line):
                            sast_findings.append({
                                "id": rid,
                                "severity": sev,
                                "message": msg,
                                "location": {"file": rel, "start_line": idx},
                            })

            # Secret detection across text files
            for idx, line in enumerate(lines, start=1):
                for rid, sev, pat, msg in secret_rules:
                    if re.search(pat, line):
                        secret_findings.append({
                            "id": rid,
                            "severity": sev,
                            "message": msg,
                            "location": {"file": rel, "start_line": idx},
                        })

            # Dependency scanning + SBOM (requirements.txt)
            if fn == "requirements.txt":
                for idx, line in enumerate(lines, start=1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    m = re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)$", stripped)
                    if m:
                        pkg, ver = m.group(1).lower(), m.group(2)
                        sbom_components.append({
                            "type": "library",
                            "name": pkg,
                            "version": ver,
                            "purl": f"pkg:pypi/{pkg}@{ver}",
                        })
                        advisory = KNOWN_CVES.get(pkg, {}).get(ver)
                        if advisory:
                            dep_findings.append({
                                "id": advisory["cve"],
                                "severity": advisory["severity"],
                                "package": pkg,
                                "version": ver,
                                "fixed_in": advisory["fixed_in"],
                                "message": advisory["description"],
                                "location": {"file": rel, "start_line": idx},
                            })

            # Dependency scanning + SBOM (package.json)
            if fn == "package.json":
                try:
                    pkg_json = json.loads("".join(lines))
                    for dep_name, dep_ver in (pkg_json.get("dependencies") or {}).items():
                        clean_ver = str(dep_ver).lstrip("^~")
                        sbom_components.append({
                            "type": "library",
                            "name": dep_name,
                            "version": clean_ver,
                            "purl": f"pkg:npm/{dep_name}@{clean_ver}",
                        })
                        advisory = KNOWN_CVES.get(dep_name.lower(), {}).get(clean_ver)
                        if advisory:
                            dep_findings.append({
                                "id": advisory["cve"],
                                "severity": advisory["severity"],
                                "package": dep_name,
                                "version": clean_ver,
                                "fixed_in": advisory["fixed_in"],
                                "message": advisory["description"],
                                "location": {"file": rel, "start_line": 1},
                            })
                except json.JSONDecodeError:
                    pass

            # Container scanning (Containerfile / Dockerfile)
            if fn in ("Containerfile", "Dockerfile") or fn.endswith(".Containerfile"):
                has_non_root_user = False
                for idx, line in enumerate(lines, start=1):
                    st = line.strip()
                    if re.match(r"^FROM\s+\S+:latest\b", st, re.IGNORECASE) or (
                        re.match(r"^FROM\s+[^\s:@]+(\s|$)", st, re.IGNORECASE) and "scratch" not in st.lower()
                    ):
                        container_findings.append({
                            "id": "CS-UNPINNED-BASE",
                            "severity": "High",
                            "message": "Base image uses unpinned or :latest tag; pin explicit version or digest",
                            "location": {"file": rel, "start_line": idx},
                        })
                    if re.match(r"^USER\s+(?!root\b|0\b)\S+", st, re.IGNORECASE):
                        has_non_root_user = True
                    if re.search(r"curl\s+.*\|\s*(sh|bash)", st):
                        container_findings.append({
                            "id": "CS-CURL-PIPE-SH",
                            "severity": "High",
                            "message": "Piping remote script directly into shell during image build",
                            "location": {"file": rel, "start_line": idx},
                        })
                if not has_non_root_user:
                    container_findings.append({
                        "id": "CS-ROOT-USER",
                        "severity": "High",
                        "message": "Container image runs as root; add a non-root USER instruction",
                        "location": {"file": rel, "start_line": 1},
                    })

    all_findings = sast_findings + secret_findings + dep_findings + container_findings
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in all_findings:
        sev = f.get("severity", "Low")
        counts[sev] = counts.get(sev, 0) + 1

    max_crit = int(policy.get("max_critical", 0))
    max_high = int(policy.get("max_high", 0))
    gate_passed = counts["Critical"] <= max_crit and counts["High"] <= max_high

    sbom_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": now_iso(),
            "tools": [{"vendor": "GitLab Simulator", "name": "gitlab-cicd-sbom", "version": "1.0.0"}],
        },
        "components": sbom_components,
    }

    written_files: list[str] = []
    if write_reports:
        reports_to_write = {
            "gl-sast-report.json": {"version": "15.0.0", "vulnerabilities": sast_findings},
            "gl-secret-detection-report.json": {"version": "15.0.0", "vulnerabilities": secret_findings},
            "gl-dependency-scanning-report.json": {"version": "15.0.0", "vulnerabilities": dep_findings},
            "gl-container-scanning-report.json": {"version": "15.0.0", "vulnerabilities": container_findings},
            "gl-sbom-report.cdx.json": sbom_doc,
        }
        for fname, doc in reports_to_write.items():
            fpath = os.path.join(project_dir, fname)
            with open(fpath, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, indent=2)
            written_files.append(fname)

    report = {
        "id": f"sec-{uuid.uuid4().hex[:8]}",
        "timestamp": now_iso(),
        "project_dir": project_dir,
        "gate_passed": gate_passed,
        "policy": {"max_critical": max_crit, "max_high": max_high},
        "summary": counts,
        "total_findings": len(all_findings),
        "scanners": {
            "sast": sast_findings,
            "secret_detection": secret_findings,
            "dependency_scanning": dep_findings,
            "container_scanning": container_findings,
        },
        "sbom": {"format": "CycloneDX", "specVersion": "1.5", "components_count": len(sbom_components)},
        "written_files": written_files,
    }
    STATE["security_reports"].insert(0, report)
    STATE["security_reports"] = STATE["security_reports"][:20]
    return report


def render_dashboard_html() -> str:
    pipelines_html = ""
    for pl in STATE["pipelines"][:10]:
        badge_cls = "ok" if pl["status"] == "success" else ("warn" if pl["status"] == "skipped" else "fail")
        jobs_rows = "".join(
            f"<tr><td><code>{html.escape(j['name'])}</code></td>"
            f"<td>{html.escape(j.get('stage', ''))}</td>"
            f"<td>W{j.get('wave', 0)}</td>"
            f"<td><span class='badge {('ok' if j['status']=='success' else 'warn' if j['status'] in ('manual','skipped','allowed_failure') else 'fail')}'>{html.escape(j['status'])}</span></td>"
            f"<td><code>{html.escape(str(j.get('runner') or '-'))}</code></td>"
            f"<td>{html.escape(str((j.get('cache') or {}).get('status', '-')))}</td></tr>"
            for j in pl.get("jobs", [])
        )
        dag_str = " &rarr; ".join(
            "[" + ", ".join(html.escape(x) for x in layer) + "]" for layer in pl.get("dag_layers", [])
        )
        pipelines_html += (
            f"<div class='card'><div class='row'><strong>Pipeline {html.escape(pl['id'])}</strong>"
            f"<span class='badge {badge_cls}'>{html.escape(pl['status'])}</span></div>"
            f"<div class='meta'>DAG Waves: <code>{dag_str or 'none'}</code></div>"
            f"<table><thead><tr><th>Job</th><th>Stage</th><th>Wave</th><th>Status</th><th>Runner</th><th>Cache</th></tr></thead>"
            f"<tbody>{jobs_rows or '<tr><td colspan=6>No jobs executed</td></tr>'}</tbody></table></div>"
        )
    if not pipelines_html:
        pipelines_html = "<div class='card meta'>No pipelines executed yet. Run a lab command to trigger POST /api/pipelines/run.</div>"

    sec_html = ""
    for rep in STATE["security_reports"][:6]:
        g_cls = "ok" if rep["gate_passed"] else "fail"
        g_txt = "GATE PASSED" if rep["gate_passed"] else "GATE BLOCKED"
        s = rep["summary"]
        sec_html += (
            f"<div class='card'><div class='row'><strong>Scan {html.escape(rep['id'])}</strong>"
            f"<span class='badge {g_cls}'>{g_txt}</span></div>"
            f"<div class='meta'>Project: <code>{html.escape(rep['project_dir'])}</code> | "
            f"Critical: <strong>{s['Critical']}</strong> | High: <strong>{s['High']}</strong> | "
            f"Medium: <strong>{s['Medium']}</strong> | SBOM Components: <strong>{rep['sbom']['components_count']}</strong></div></div>"
        )
    if not sec_html:
        sec_html = "<div class='card meta'>No security scans recorded yet. Run POST /api/security/scan in Domain 4.</div>"

    runner_rows = "".join(
        f"<tr><td><code>{html.escape(r['id'])}</code></td><td>{html.escape(r['scope'])}</td>"
        f"<td><code>{html.escape(', '.join(r['tags']))}</code></td>"
        f"<td>{'protected' if r['protected'] else 'unprotected'}</td>"
        f"<td><span class='badge ok'>{html.escape(r['status'])}</span></td></tr>"
        for r in STATE["runners"]
    )

    env_rows = "".join(
        f"<tr><td><code>{html.escape(e['name'])}</code></td><td>{html.escape(e['state'])}</td>"
        f"<td>{html.escape(e['deployment_tier'])}</td><td><code>{html.escape(str(e.get('resource_group') or '-'))}</code></td></tr>"
        for e in STATE["environments"].values()
    ) or "<tr><td colspan='4' class='meta'>No environments deployed yet.</td></tr>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>GitLab CI/CD Pipeline Simulator &amp; DevSecOps UI</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
  h1, h2 {{ margin: 0 0 12px 0; }}
  h1 {{ font-size: 22px; color: #fc6d26; }}
  h2 {{ font-size: 16px; color: #94a3b8; margin-top: 24px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; margin-bottom: 12px; }}
  .row {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }}
  .meta {{ font-size: 13px; color: #94a3b8; margin-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #334155; }}
  th {{ color: #94a3b8; font-weight: 600; }}
  code {{ background: #0f172a; padding: 2px 5px; border-radius: 4px; color: #38bdf8; }}
  .badge {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .ok {{ background: #14532d; color: #86efac; }}
  .warn {{ background: #713f12; color: #fde047; }}
  .fail {{ background: #7f1d1d; color: #fca5a5; }}
</style>
</head>
<body>
  <h1>GitLab CI/CD Pipeline Simulator &amp; DevSecOps Security UI (:8095)</h1>
  <div class="meta">Local $0 emulator for <code>.gitlab-ci.yml</code> lint, DAGs (<code>needs:</code>), caching/artifacts, rules/environments, runner routing, and defensive SAST/Secret/SBOM/Container scanning.</div>

  <h2>Pipelines &amp; DAG Execution</h2>
  {pipelines_html}

  <h2>DevSecOps Security &amp; Compliance Reports</h2>
  {sec_html}

  <h2>Registered Runners</h2>
  <div class="card">
    <table><thead><tr><th>Runner ID</th><th>Scope</th><th>Tags</th><th>Protection</th><th>Status</th></tr></thead>
    <tbody>{runner_rows}</tbody></table>
  </div>

  <h2>Tracked Environments</h2>
  <div class="card">
    <table><thead><tr><th>Environment</th><th>State</th><th>Tier</th><th>Resource Group</th></tr></thead>
    <tbody>{env_rows}</tbody></table>
  </div>
</body>
</html>"""


class SimulatorHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, code: int, body_str: str) -> None:
        body = body_str.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw) if raw.strip() else {}

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            self._send_html(200, render_dashboard_html())
        elif path == "/health":
            self._send_json(200, {"ok": True, "service": "gitlab-cicd-simulator", "port": PORT})
        elif path == "/api/pipelines":
            self._send_json(200, {"pipelines": STATE["pipelines"]})
        elif path == "/api/security/reports":
            self._send_json(200, {"reports": STATE["security_reports"]})
        elif path == "/api/runners":
            self._send_json(200, {"runners": STATE["runners"]})
        elif path == "/api/environments":
            self._send_json(200, {"environments": STATE["environments"]})
        else:
            self._send_json(404, {"error": f"Not found: {path}"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json(400, {"error": f"Invalid JSON body: {exc}"})
            return

        if path == "/api/lint":
            res = parse_and_validate_ci(
                raw_yaml=body.get("yaml"),
                project_dir=body.get("project_dir"),
                ci_file=body.get("ci_file", ".gitlab-ci.yml"),
            )
            res.pop("resolved_jobs", None)
            self._send_json(200, res)
        elif path == "/api/rules/evaluate":
            parsed = parse_and_validate_ci(
                raw_yaml=body.get("yaml"),
                project_dir=body.get("project_dir"),
                ci_file=body.get("ci_file", ".gitlab-ci.yml"),
            )
            if not parsed["valid"]:
                self._send_json(200, {"valid": False, "errors": parsed["errors"]})
                return
            ev = evaluate_pipeline_rules(parsed, body.get("context") or {}, body.get("project_dir"))
            self._send_json(200, {"valid": True, **ev})
        elif path == "/api/pipelines/run":
            res = run_pipeline(body)
            self._send_json(200, res)
        elif path == "/api/security/scan":
            res = run_security_scan(body)
            self._send_json(200, res)
        elif path == "/api/reset":
            STATE["pipelines"].clear()
            STATE["security_reports"].clear()
            STATE["environments"].clear()
            STATE["runners"] = copy.deepcopy(DEFAULT_RUNNERS)
            self._send_json(200, {"ok": True, "reset": True})
        else:
            self._send_json(404, {"error": f"Not found: {path}"})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), SimulatorHandler)
    print(f"GitLab CI/CD Simulator listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
