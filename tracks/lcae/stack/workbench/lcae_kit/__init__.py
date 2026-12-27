"""Lightweight offline LangGraph / LangSmith / Agent Server kit for LCAE labs."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, get_args, get_origin, get_type_hints

START = "__start__"
END = "__end__"

_ACTIVE_RESUME_QUEUE: List[Any] = []


@dataclass
class Command:
    resume: Any = None
    update: Optional[Dict[str, Any]] = None


class GraphInterrupt(Exception):
    def __init__(self, value: Any):
        super().__init__(f"GraphInterrupt: {value}")
        self.value = value


def interrupt(value: Any) -> Any:
    """Pause graph execution for human-in-the-loop input; returns resume value on replay."""
    if _ACTIVE_RESUME_QUEUE:
        return _ACTIVE_RESUME_QUEUE.pop(0)
    raise GraphInterrupt(value)


def _extract_reducers(schema: Any) -> Dict[str, Callable[[Any, Any], Any]]:
    reducers: Dict[str, Callable[[Any, Any], Any]] = {}
    if schema is None:
        return reducers
    try:
        hints = get_type_hints(schema, include_extras=True)
    except Exception:
        return reducers
    for field, hint in hints.items():
        if get_origin(hint) is not None and hasattr(hint, "__metadata__"):
            for meta in hint.__metadata__:
                if callable(meta):
                    reducers[field] = meta
                    break
        else:
            args = get_args(hint)
            if len(args) >= 2 and callable(args[1]):
                reducers[field] = args[1]
    return reducers


def _merge_state(
    current: Dict[str, Any],
    update: Optional[Dict[str, Any]],
    reducers: Dict[str, Callable[[Any, Any], Any]],
) -> Dict[str, Any]:
    merged = copy.deepcopy(current)
    if not update:
        return merged
    for key, val in update.items():
        if key in reducers and key in merged:
            merged[key] = reducers[key](merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


class SqliteSaver:
    """Durable SQLite checkpointer for LangGraph-style StateGraphs."""

    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS checkpoints (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                checkpoint_id TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                next_node TEXT,
                state_json TEXT NOT NULL,
                interrupt_json TEXT,
                created_at REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    def put(
        self,
        thread_id: str,
        state: Dict[str, Any],
        next_node: Optional[str],
        interrupt_payload: Any = None,
    ) -> str:
        cp_id = f"cp_{uuid.uuid4().hex[:10]}"
        self._conn.execute(
            """
            INSERT INTO checkpoints (checkpoint_id, thread_id, next_node, state_json, interrupt_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                cp_id,
                thread_id,
                next_node,
                json.dumps(state),
                json.dumps(interrupt_payload) if interrupt_payload is not None else None,
                time.time(),
            ),
        )
        self._conn.commit()
        return cp_id

    def get_latest(self, thread_id: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            """
            SELECT checkpoint_id, next_node, state_json, interrupt_json, created_at
            FROM checkpoints
            WHERE thread_id = ?
            ORDER BY seq DESC
            LIMIT 1
            """,
            (thread_id,),
        ).fetchone()
        if not row:
            return None
        return {
            "checkpoint_id": row[0],
            "next": [row[1]] if row[1] and row[1] != END else [],
            "values": json.loads(row[2]),
            "interrupts": [json.loads(row[3])] if row[3] is not None else [],
            "created_at": row[4],
        }

    def list_history(self, thread_id: str) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT checkpoint_id, next_node, state_json, interrupt_json, created_at
            FROM checkpoints
            WHERE thread_id = ?
            ORDER BY seq DESC
            """,
            (thread_id,),
        ).fetchall()
        return [
            {
                "checkpoint_id": r[0],
                "next": [r[1]] if r[1] and r[1] != END else [],
                "values": json.loads(r[2]),
                "interrupts": [json.loads(r[3])] if r[3] is not None else [],
                "created_at": r[4],
            }
            for r in rows
        ]

    def close(self) -> None:
        self._conn.close()


class CompiledGraph:
    def __init__(
        self,
        nodes: Dict[str, Callable[[Dict[str, Any]], Any]],
        edges: Dict[str, str],
        conditional_edges: Dict[str, tuple[Callable[[Dict[str, Any]], str], Optional[Dict[str, str]]]],
        reducers: Dict[str, Callable[[Any, Any], Any]],
        checkpointer: Optional[SqliteSaver] = None,
    ):
        self.nodes = nodes
        self.edges = edges
        self.conditional_edges = conditional_edges
        self.reducers = reducers
        self.checkpointer = checkpointer

    def _next_node(self, current: str, state: Dict[str, Any]) -> str:
        if current in self.conditional_edges:
            router, mapping = self.conditional_edges[current]
            route = router(state)
            if mapping is not None:
                return mapping[route]
            return route
        return self.edges.get(current, END)

    def get_state(self, config: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not self.checkpointer:
            return None
        thread_id = config["configurable"]["thread_id"]
        return self.checkpointer.get_latest(thread_id)

    def get_state_history(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        if not self.checkpointer:
            return []
        thread_id = config["configurable"]["thread_id"]
        return self.checkpointer.list_history(thread_id)

    def invoke(
        self,
        input_data: Any,
        config: Optional[Dict[str, Any]] = None,
        recursion_limit: int = 25,
    ) -> Dict[str, Any]:
        thread_id = None
        if config and "configurable" in config:
            thread_id = config["configurable"].get("thread_id")

        state: Dict[str, Any] = {}
        current_node: Optional[str] = None

        if self.checkpointer and thread_id:
            latest = self.checkpointer.get_latest(thread_id)
            if latest:
                state = copy.deepcopy(latest["values"])
                if isinstance(input_data, Command) and latest["next"]:
                    current_node = latest["next"][0]

        if isinstance(input_data, Command):
            if input_data.update:
                state = _merge_state(state, input_data.update, self.reducers)
            if input_data.resume is not None:
                _ACTIVE_RESUME_QUEUE.append(input_data.resume)
            if current_node is None:
                current_node = self._next_node(START, state)
        else:
            state = _merge_state(state, input_data or {}, self.reducers)
            current_node = self._next_node(START, state)

        steps = 0
        while current_node and current_node != END:
            steps += 1
            if steps > recursion_limit:
                raise RuntimeError(f"Graph exceeded recursion_limit={recursion_limit}")
            node_fn = self.nodes[current_node]
            try:
                if isinstance(node_fn, CompiledGraph):
                    update = node_fn.invoke(state)
                else:
                    update = node_fn(copy.deepcopy(state))
            except GraphInterrupt as intr:
                if self.checkpointer and thread_id:
                    self.checkpointer.put(
                        thread_id=thread_id,
                        state=state,
                        next_node=current_node,
                        interrupt_payload={"node": current_node, "value": intr.value},
                    )
                return {**state, "__interrupt__": [{"node": current_node, "value": intr.value}]}

            state = _merge_state(state, update, self.reducers)
            next_node = self._next_node(current_node, state)
            if self.checkpointer and thread_id:
                self.checkpointer.put(thread_id=thread_id, state=state, next_node=next_node)
            current_node = next_node

        return state


class StateGraph:
    """Minimal LangGraph-compatible StateGraph with typed reducers, conditional edges & HITL."""

    def __init__(self, state_schema: Any = None):
        self.state_schema = state_schema
        self.reducers = _extract_reducers(state_schema)
        self.nodes: Dict[str, Callable[[Dict[str, Any]], Any]] = {}
        self.edges: Dict[str, str] = {}
        self.conditional_edges: Dict[
            str, tuple[Callable[[Dict[str, Any]], str], Optional[Dict[str, str]]]
        ] = {}

    def add_node(self, name: str, fn: Callable[[Dict[str, Any]], Any]) -> "StateGraph":
        self.nodes[name] = fn
        return self

    def add_edge(self, src: str, dst: str) -> "StateGraph":
        self.edges[src] = dst
        return self

    def add_conditional_edges(
        self,
        src: str,
        router: Callable[[Dict[str, Any]], str],
        mapping: Optional[Dict[str, str]] = None,
    ) -> "StateGraph":
        self.conditional_edges[src] = (router, mapping)
        return self

    def compile(self, checkpointer: Optional[SqliteSaver] = None) -> CompiledGraph:
        return CompiledGraph(
            nodes=dict(self.nodes),
            edges=dict(self.edges),
            conditional_edges=dict(self.conditional_edges),
            reducers=dict(self.reducers),
            checkpointer=checkpointer,
        )


def _http_json(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"content-type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        try:
            parsed = json.loads(raw) if raw else {"error": raw}
        except Exception:
            parsed = {"error": raw}
        return err.code, parsed


class ChatOpenAICompat:
    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model: str = "gpt-4o-mini-local",
    ):
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL") or "http://agent-server:8092/v1").rstrip("/")
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY") or "lcae-local-mock-key"
        self.model = model

    def invoke(self, messages: List[Dict[str, Any]], tools: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"model": self.model, "messages": messages}
        if tools:
            body["tools"] = tools
        status, data = _http_json(
            "POST",
            f"{self.base_url}/chat/completions",
            body,
            {"authorization": f"Bearer {self.api_key}"},
        )
        if status >= 400:
            raise RuntimeError(f"Chat completion failed ({status}): {data}")
        return data


class LangSmithClient:
    def __init__(
        self,
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        project: Optional[str] = None,
    ):
        self.endpoint = (endpoint or os.environ.get("LANGSMITH_ENDPOINT") or "http://agent-server:8092").rstrip("/")
        self.api_key = api_key or os.environ.get("LANGSMITH_API_KEY") or "lcae-local-langsmith-key"
        self.project = project or os.environ.get("LANGSMITH_PROJECT") or "lcae-default"

    def _headers(self) -> Dict[str, str]:
        return {"x-api-key": self.api_key}

    def create_run(self, **kwargs: Any) -> Dict[str, Any]:
        payload = {"project_name": self.project, **kwargs}
        _, data = _http_json("POST", f"{self.endpoint}/runs", payload, self._headers())
        return data

    def create_feedback(self, run_id: str, key: str, score: float, comment: str = "", source: str = "online_eval") -> Dict[str, Any]:
        _, data = _http_json(
            "POST",
            f"{self.endpoint}/feedback",
            {"run_id": run_id, "key": key, "score": score, "comment": comment, "source": source},
            self._headers(),
        )
        return data

    def create_dataset(self, name: str, description: str = "", dataset_id: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"name": name, "description": description}
        if dataset_id:
            payload["id"] = dataset_id
        _, data = _http_json("POST", f"{self.endpoint}/datasets", payload, self._headers())
        return data

    def add_examples(self, dataset_id: str, examples: List[Dict[str, Any]]) -> Dict[str, Any]:
        _, data = _http_json(
            "POST",
            f"{self.endpoint}/datasets/{urllib.parse.quote(dataset_id)}/examples",
            {"examples": examples},
            self._headers(),
        )
        return data

    def promote_run_to_dataset(self, dataset_id: str, run_id: str, expected_outputs: Dict[str, Any], reason: str = "low_feedback") -> Dict[str, Any]:
        _, data = _http_json(
            "POST",
            f"{self.endpoint}/datasets/{urllib.parse.quote(dataset_id)}/examples/from-run",
            {"run_id": run_id, "expected_outputs": expected_outputs, "reason": reason},
            self._headers(),
        )
        return data

    def record_experiment(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        _, data = _http_json("POST", f"{self.endpoint}/experiments", payload, self._headers())
        return data

    def get_metrics(self) -> Dict[str, Any]:
        _, data = _http_json("GET", f"{self.endpoint}/api/metrics", None, self._headers())
        return data


class AgentServerClient:
    def __init__(self, base_url: Optional[str] = None):
        self.base_url = (base_url or os.environ.get("LANGGRAPH_API_URL") or "http://agent-server:8092").rstrip("/")

    def create_assistant(self, graph_id: str, name: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        _, data = _http_json("POST", f"{self.base_url}/assistants", {"graph_id": graph_id, "name": name, "config": config or {}})
        return data

    def update_assistant(self, assistant_id: str, config: Dict[str, Any]) -> Dict[str, Any]:
        _, data = _http_json("PATCH", f"{self.base_url}/assistants/{urllib.parse.quote(assistant_id)}", {"config": config})
        return data

    def create_thread(self, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        _, data = _http_json("POST", f"{self.base_url}/threads", {"metadata": metadata or {}})
        return data

    def create_run(
        self,
        thread_id: str,
        assistant_id: str,
        input_data: Dict[str, Any],
        multitask_strategy: str = "reject",
        simulate_busy_ms: int = 0,
    ) -> tuple[int, Dict[str, Any]]:
        return _http_json(
            "POST",
            f"{self.base_url}/threads/{urllib.parse.quote(thread_id)}/runs",
            {
                "assistant_id": assistant_id,
                "input": input_data,
                "multitask_strategy": multitask_strategy,
                "simulate_busy_ms": simulate_busy_ms,
            },
        )

    def get_thread_history(self, thread_id: str) -> List[Dict[str, Any]]:
        _, data = _http_json("GET", f"{self.base_url}/threads/{urllib.parse.quote(thread_id)}/history")
        return data
