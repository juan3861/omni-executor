"""Strict Native JSON Tool Schemas & Dynamic MCP Tool Mounting (v8.0).

Provides:
  - `TOOL_JSON_SCHEMAS`: Canonical OpenAI/Anthropic/Gemini-compatible JSON Schemas
    aligned 1:1 with `WorkspaceTools` and `AgentLoop` control tools.
  - `build_native_tool_schemas(...)`: Role-scoped and objective-ranked tool surface
    generator so native tool-calling stays minimal, cache-stable, and role-safe.
  - `discover_mcp_tool_schemas(...)`: Dynamically discovers external MCP server tools
    from `MCPFederationHub` and mounts them as first-class native `mcp__<srv>__<tool>`
    functions with an exact routing table.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from am_ua.execution.loop_prompts_and_scopes import ROLE_TOOL_SCOPES, rank_tools_for_objective
from am_ua.execution.mcp_federation import MCPFederationHub


def _fn(
    name: str,
    description: str,
    properties: Dict[str, Any],
    required: Sequence[str] = (),
    *,
    additional_properties: bool = False,
) -> Dict[str, Any]:
    schema: Dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": additional_properties,
    }
    if required:
        schema["required"] = list(required)
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": schema,
        },
    }


TOOL_JSON_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "list_dir": _fn(
        "list_dir",
        "List files and subdirectories inside a workspace directory.",
        {
            "path": {"type": "string", "description": "Relative directory path (default '.')."},
            "depth": {"type": "integer", "description": "Max traversal depth (1-4, default 2)."},
        },
    ),
    "read_file": _fn(
        "read_file",
        "Read a text file in the workspace with 1-based line numbers.",
        {
            "file": {"type": "string", "description": "Relative file path to read."},
            "start_line": {"type": "integer", "description": "1-based start line (default 1)."},
            "end_line": {"type": "integer", "description": "1-based inclusive end line."},
        },
        required=("file",),
    ),
    "search": _fn(
        "search",
        "Regex search across text files in the workspace.",
        {
            "pattern": {"type": "string", "description": "Regular expression pattern to search for."},
            "path": {"type": "string", "description": "Optional relative directory/file scope."},
        },
        required=("pattern",),
    ),
    "write_file": _fn(
        "write_file",
        "Create or overwrite a file in the workspace with exact content.",
        {
            "path": {"type": "string", "description": "Relative file path to write."},
            "content": {"type": "string", "description": "Complete file contents."},
        },
        required=("path", "content"),
    ),
    "replace_in_file": _fn(
        "replace_in_file",
        "Replace an existing text block or list of hunks in a workspace file (with 4-level fuzzy indentation fallback).",
        {
            "path": {"type": "string", "description": "Relative file path to edit."},
            "old": {"type": "string", "description": "Existing text block to match."},
            "new": {"type": "string", "description": "Replacement text block."},
            "hunks": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {"old": {"type": "string"}, "new": {"type": "string"}},
                },
            },
        },
        required=("path",),
    ),
    "run": _fn(
        "run",
        "Execute a shell command inside the workspace under constitutional and semantic policy guards.",
        {
            "command": {"type": "string", "description": "Shell command to run."},
            "timeout_s": {"type": "number", "description": "Timeout in seconds (default 120)."},
            "sandbox": {"type": "string", "enum": ["", "hermetic", "docker"]},
        },
        required=("command",),
    ),
    "task_tracker": _fn(
        "task_tracker",
        "Inspect or update structured mission subtasks (`view` or `plan`).",
        {
            "command": {"type": "string", "enum": ["view", "plan"]},
            "task_list": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "status": {"type": "string"},
                        "notes": {"type": "string"},
                    },
                },
            },
        },
    ),
    "repo_map": _fn(
        "repo_map",
        "Build a PageRank-ranked polyglot repository symbol map.",
        {"max_chars": {"type": "integer", "description": "Character budget (default 3000)."}},
    ),
    "cpg_impact": _fn(
        "cpg_impact",
        "Query Code Property Graph (AST/CFG/Dataflow taint slicing), SCIP index, goto_definition, find_references, and refactoring blast radius.",
        {
            "action": {"type": "string", "enum": ["summary", "goto_definition", "find_references", "impact", "taint", "scip_build"]},
            "symbol": {"type": "string", "description": "Symbol name to query."},
            "direction": {"type": "string", "enum": ["forward", "backward"]},
            "out_path": {"type": "string", "description": "Optional SCIP JSON output path inside workspace."},
        },
        required=("action",),
    ),
    "ast_grep_search": _fn(
        "ast_grep_search",
        "Run structural AST pattern search across code files (`ast-grep` with Python fallback).",
        {
            "pattern": {"type": "string", "description": "AST pattern with optional $VAR metavariables."},
            "lang": {"type": "string", "description": "Language name (default 'python')."},
            "path": {"type": "string", "description": "Optional relative directory/file scope."},
            "max_hits": {"type": "integer"},
        },
        required=("pattern",),
    ),
    "lsp_query": _fn(
        "lsp_query",
        "Run LSP diagnostics (including type/lint checks), goto_definition, find_references, or hover signature.",
        {
            "action": {"type": "string", "enum": ["diagnostics", "definition", "references", "hover"]},
            "file": {"type": "string", "description": "Target relative file path (for diagnostics/hover)."},
            "symbol": {"type": "string", "description": "Target symbol name (for definition/references)."},
            "line": {"type": "integer", "description": "1-based line number (for hover)."},
            "path": {"type": "string", "description": "Optional relative scope directory."},
            "language": {"type": "string", "description": "Language (default 'python')."},
            "include_typecheck": {"type": "boolean"},
        },
        required=("action",),
    ),
    "knowledge_query": _fn(
        "knowledge_query",
        "Query the workspace SQLite FTS5 / knowledge index.",
        {
            "question": {"type": "string", "description": "Search query string."},
            "top_k": {"type": "integer", "description": "Max hits to return (default 5)."},
        },
        required=("question",),
    ),
    "web_fetch": _fn(
        "web_fetch",
        "Fetch a public HTTP/HTTPS URL safely (with SSRF protection) and extract clean Markdown text.",
        {
            "url": {"type": "string", "description": "Public HTTP/HTTPS URL."},
            "max_chars": {"type": "integer", "description": "Max characters to return."},
        },
        required=("url",),
    ),
    "spill_query": _fn(
        "spill_query",
        "Query or slice a previously spilled large tool observation file on disk.",
        {
            "spill_path": {"type": "string", "description": "Path to spilled observation file."},
            "pattern": {"type": "string", "description": "Optional regex pattern to filter lines."},
            "start_line": {"type": "integer"},
            "max_lines": {"type": "integer"},
        },
        required=("spill_path",),
    ),
    "code_sandbox": _fn(
        "code_sandbox",
        "Run pure, isolated Python snippet inside an AST-validated sandbox for math/JSON checks.",
        {"code": {"type": "string", "description": "Python code snippet to evaluate."}},
        required=("code",),
    ),
    "deterministic_preflight": _fn(
        "deterministic_preflight",
        "Single-shot deterministic bundle: AST syntax sweep + AgentShield SAST + PageRank RepoMap.",
        {"max_chars": {"type": "integer", "description": "Character budget (default 3500)."}},
    ),
    "deterministic_exec": _fn(
        "deterministic_exec",
        "Execute one of the 220 deterministic zero-token rails directly on the workspace.",
        {
            "rail": {"type": "string", "description": "Exact deterministic rail name."},
            "action": {"type": "string", "description": "Alias for rail name."},
            "params": {"type": "object", "description": "Optional rail parameters."},
        },
        additional_properties=True,
    ),
    "run_playbook": _fn(
        "run_playbook",
        "List or execute a pre-fixed deterministic parametric playbook across Code, Windows, or Browser with runtime variables.",
        {
            "action": {"type": "string", "description": "Set 'list' to list playbooks or omit/'execute' to run."},
            "playbook": {"type": "string", "description": "Registered playbook name (e.g. 'code_patch_and_verify', 'win_ui_sequence', 'web_navigate_fill_extract')."},
            "domain": {"type": "string", "description": "Optional filter ('code'|'windows'|'browser') when action='list'."},
            "variables": {"type": "object", "description": "Runtime variable bindings for {{var}} placeholders."},
        },
    ),
    "checkpoint": _fn(
        "checkpoint",
        "Create a workspace state snapshot checkpoint before risky edits.",
        {"name": {"type": "string", "description": "Checkpoint name (default 'default')."}},
    ),
    "restore_checkpoint": _fn(
        "restore_checkpoint",
        "Restore workspace files to a previously created checkpoint.",
        {"name": {"type": "string", "description": "Checkpoint name to restore."}},
        required=("name",),
    ),
    "browser_observe": _fn(
        "browser_observe",
        "Open or inspect a web page in the CDP browser and return indexed DOM elements + screenshot.",
        {
            "url": {"type": "string", "description": "Optional URL to navigate to."},
            "headless": {"type": "boolean"},
            "wait_ms": {"type": "integer"},
            "force_reload": {"type": "boolean"},
        },
    ),
    "browser_act": _fn(
        "browser_act",
        "Perform a browser action (click, fill, fill_secret, type, press, scroll, navigate) on an indexed element.",
        {
            "action": {"type": "string", "description": "Action kind (click, fill, fill_secret, type, press, scroll, navigate)."},
            "idx": {"type": "integer", "description": "Indexed DOM element number."},
            "target": {"type": "string", "description": "Fallback element label/selector."},
            "text": {"type": "string", "description": "Text to enter or key to press."},
            "url": {"type": "string", "description": "URL for navigate action."},
            "vault_alias": {"type": "string", "description": "BlindSecretVault alias for blind password/card fill without exposing plaintext."},
            "headless": {"type": "boolean"},
        },
        required=("action",),
    ),
    "browser_extract": _fn(
        "browser_extract",
        "Extract structured text/tables/links from the active browser page.",
        {
            "selector": {"type": "string", "description": "Optional CSS selector (default 'body')."},
            "headless": {"type": "boolean"},
        },
    ),
    "pc_observe": _fn(
        "pc_observe",
        "Observe the desktop via screenshot, OCR, and UIA accessibility tree.",
        {
            "hwnd": {"type": "integer"},
            "window_title": {"type": "string"},
            "include_ocr": {"type": "boolean"},
            "max_elements": {"type": "integer"},
        },
    ),
    "pc_ground_vlm": _fn(
        "pc_ground_vlm",
        "Ground a visual target on the desktop using multimodal Set-of-Mark vision.",
        {
            "target": {"type": "string", "description": "Visual element description to locate."},
            "window_title": {"type": "string"},
            "refresh": {"type": "boolean"},
        },
        required=("target",),
    ),
    "pc_act": _fn(
        "pc_act",
        "Execute a verified desktop input action (click, type, hotkey, scroll).",
        {
            "action_type": {"type": "string", "description": "Action kind (click, double_click, type, hotkey, scroll)."},
            "tag_id": {"type": "integer"},
            "target": {"type": "string"},
            "x": {"type": "integer"},
            "y": {"type": "integer"},
            "text": {"type": "string"},
            "keys": {"type": "array", "items": {"type": "string"}},
            "scroll_clicks": {"type": "integer"},
            "button": {"type": "string"},
            "dry_run": {"type": "boolean"},
        },
        required=("action_type",),
        additional_properties=True,
    ),
    "pc_window": _fn(
        "pc_window",
        "List, inspect, launch, focus, resize, or close OS windows.",
        {
            "action": {"type": "string", "enum": ["list", "active", "find", "launch", "cleanup", "focus", "minimize", "maximize", "close"]},
            "locator": {"type": "string"},
            "title": {"type": "string"},
            "app_cmd": {"type": "string"},
        },
        required=("action",),
        additional_properties=True,
    ),
    "pc_clipboard": _fn(
        "pc_clipboard",
        "Get or set OS clipboard text.",
        {
            "action": {"type": "string", "enum": ["get", "set"]},
            "text": {"type": "string"},
        },
        required=("action",),
    ),
    "pc_process": _fn(
        "pc_process",
        "Inspect running OS processes or find the process owning a TCP port.",
        {
            "action": {"type": "string", "enum": ["list", "port_owner"]},
            "filter": {"type": "string"},
            "port": {"type": "integer"},
        },
    ),
    "skill_forge": _fn(
        "skill_forge",
        "Create and validate a reusable Python skill in the AdaptiveSkillForge.",
        {
            "name": {"type": "string"},
            "description": {"type": "string"},
            "code": {"type": "string"},
            "tags": {"type": "array", "items": {"type": "string"}},
            "test_kwargs": {"type": "object"},
        },
        required=("name", "code"),
    ),
    "skill_run": _fn(
        "skill_run",
        "List, search, view source/metadata, or execute a registered AdaptiveSkillForge skill.",
        {
            "action": {"type": "string", "enum": ["run", "list", "search", "view"]},
            "name": {"type": "string"},
            "query": {"type": "string"},
            "kwargs": {"type": "object"},
        },
    ),
    "glob_files": _fn(
        "glob_files",
        "Find workspace files matching a glob pattern (e.g. '**/*.py'), sorted by recency or name.",
        {
            "pattern": {"type": "string", "description": "Glob pattern (default '**/*')."},
            "path": {"type": "string", "description": "Relative base folder (default '.')."},
            "limit": {"type": "integer", "description": "Max files to return (1-500, default 200)."},
            "sort_by": {"type": "string", "enum": ["mtime", "name"]},
        },
    ),
    "apply_patch": _fn(
        "apply_patch",
        "Atomically add, update, or delete multiple workspace files from a structured operations list or '*** Begin Patch' block with automatic rollback.",
        {
            "patch": {"type": "string", "description": "Unified '*** Begin Patch' multi-file patch string."},
            "operations": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "op": {"type": "string", "enum": ["add", "update", "delete"]},
                        "path": {"type": "string"},
                        "content": {"type": "string"},
                        "hunks": {"type": "array", "items": {"type": "object"}},
                    },
                },
            },
        },
    ),
    "process_manage": _fn(
        "process_manage",
        "Manage background workspace subprocesses (`start`, `poll`, `log`, `write`, `kill`, `list`) without blocking on dev servers or daemons.",
        {
            "action": {"type": "string", "enum": ["start", "poll", "log", "write", "kill", "list"]},
            "command": {"type": "string"},
            "process_id": {"type": "string"},
            "input": {"type": "string"},
            "yield_ms": {"type": "integer"},
            "limit": {"type": "integer"},
            "newline": {"type": "boolean"},
            "eof": {"type": "boolean"},
        },
        required=("action",),
    ),
    "web_search": _fn(
        "web_search",
        "Search public web results (`UNTRUSTED_EXTERNAL` tagged) returning titles, URLs, and snippets.",
        {
            "query": {"type": "string"},
            "max_results": {"type": "integer"},
            "provider": {"type": "string", "enum": ["auto", "duckduckgo", "tavily"]},
        },
        required=("query",),
    ),
    "memory_ops": _fn(
        "memory_ops",
        "Search, read, or firewall-validated write to persistent TriadMemory & ReasoningBank (`search`, `get`, `store`, `sessions`).",
        {
            "action": {"type": "string", "enum": ["search", "get", "store", "sessions"]},
            "query": {"type": "string"},
            "content": {"type": "string"},
            "kind": {"type": "string", "enum": ["semantic", "procedural"]},
            "fact_key": {"type": "string"},
            "origin": {"type": "string"},
            "limit": {"type": "integer"},
        },
        required=("action",),
    ),
    "schedule_manage": _fn(
        "schedule_manage",
        "List, estimate, add, pause, resume, or check due recurring NL/cron schedules (`RecurringScheduleStore`).",
        {
            "action": {"type": "string", "enum": ["list", "add", "pause", "resume", "tick", "estimate"]},
            "name": {"type": "string"},
            "expression": {"type": "string"},
            "objective": {"type": "string"},
            "schedule_id": {"type": "string"},
            "provider": {"type": "string"},
            "workspace": {"type": "string"},
        },
        required=("action",),
    ),
    "inspect_document": _fn(
        "inspect_document",
        "Safely extract text and structured data from workspace PDF, DOCX, XLSX, CSV, or JSON files with prompt-injection taint detection.",
        {
            "file": {"type": "string"},
            "start_char": {"type": "integer"},
            "max_chars": {"type": "integer"},
        },
        required=("file",),
    ),
    "inspect_image": _fn(
        "inspect_image",
        "Inspect a local workspace image file (.png/.jpg/.webp/.gif/.bmp) for format, real pixel dimensions, and SHA-256 integrity.",
        {"file": {"type": "string"}},
        required=("file",),
    ),
    "ask_user": _fn(
        "ask_user",
        "Ask the user a structured clarification question with optional choices without aborting the mission.",
        {
            "question": {"type": "string"},
            "options": {"type": "array", "items": {"type": "string"}},
            "multi_select": {"type": "boolean"},
            "allow_custom": {"type": "boolean"},
        },
        required=("question",),
    ),
    "skill_catalog": _fn(
        "skill_catalog",
        "Search or lazily load SHA-256-verified SKILL.md workflows and /slash commands across thousands of trusted agent skills (`search`, `load`, `commands`, `stats`).",
        {
            "action": {"type": "string", "enum": ["search", "load", "commands", "stats"]},
            "query": {"type": "string"},
            "name": {"type": "string", "description": "Skill or command slug to load when action='load'."},
            "kind": {"type": "string", "enum": ["skill", "command"]},
            "category": {"type": "string"},
            "tier": {"type": "string", "enum": ["TIER_1_OFFICIAL", "TIER_2_VETTED_PACK"]},
            "limit": {"type": "integer"},
            "max_chars": {"type": "integer"},
        },
        required=("action",),
    ),
    "git_ops": _fn(
        "git_ops",
        "Run structured shell-free Git inspection or local checkpoint commits (`status`, `diff`, `log`, `blame`, `branches`, `show`, `checkpoint_commit`).",
        {
            "action": {"type": "string", "enum": ["status", "diff", "log", "blame", "branches", "show", "checkpoint_commit"]},
            "file": {"type": "string"},
            "rev": {"type": "string"},
            "staged": {"type": "boolean"},
            "stat_only": {"type": "boolean"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
            "limit": {"type": "integer"},
            "message": {"type": "string"},
            "files": {"type": "array", "items": {"type": "string"}},
        },
        required=("action",),
    ),
    "spawn_agent": _fn(
        "spawn_agent",
        "Spawn a specialized subagent session on the SubAgentSessionBus.",
        {
            "role": {"type": "string"},
            "objective": {"type": "string"},
            "wait": {"type": "boolean"},
        },
        required=("objective",),
    ),
    "spawn_team": _fn(
        "spawn_team",
        "Orchestrate a multi-wave hierarchical team of specialist subagents.",
        {
            "objective": {"type": "string"},
            "workspace_file_count": {"type": "integer"},
        },
        required=("objective",),
    ),
    "send_agent": _fn(
        "send_agent",
        "Send a message to an active subagent session.",
        {
            "recipient_id": {"type": "string"},
            "content": {"type": "string"},
            "sender_id": {"type": "string"},
        },
        required=("recipient_id", "content"),
    ),
    "await_agents": _fn(
        "await_agents",
        "Await results from spawned subagent sessions.",
        {
            "session_ids": {"type": "array", "items": {"type": "string"}},
            "timeout_s": {"type": "number"},
        },
    ),
    "mcp_call": _fn(
        "mcp_call",
        "List or invoke tools on a registered external MCP server.",
        {
            "action": {"type": "string", "enum": ["call", "list"]},
            "server": {"type": "string", "description": "Registered MCP server name."},
            "tool": {"type": "string", "description": "Tool name when action='call'."},
            "arguments": {"type": "object", "description": "Tool input arguments."},
        },
        required=("server",),
    ),
    "handoff_agent": _fn(
        "handoff_agent",
        "Transfer active control to another specialist persona role.",
        {
            "target_role": {"type": "string"},
            "reason": {"type": "string"},
            "context_note": {"type": "string"},
        },
        required=("target_role",),
    ),
    "request_human": _fn(
        "request_human",
        "Pause mission execution and request human intervention (Take the Wheel).",
        {
            "reason": {"type": "string"},
            "instructions": {"type": "string"},
        },
        required=("reason",),
    ),
    "request_tools": _fn(
        "request_tools",
        "Dynamically mount additional built-in workspace tools (e.g. lsp_query, cpg_impact, git_ops, ast_grep_search, checkpoint, web_fetch, browser_observe, spawn_agent) into your active tool surface mid-run.",
        {
            "tools": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Exact built-in tool names to unlock.",
            },
            "query": {
                "type": "string",
                "description": "Optional capability keywords to search and unlock matching built-in tools.",
            },
        },
    ),
    "finish": _fn(
        "finish",
        "Complete the mission after verification passes, reporting summary, confidence, and optional structured output.",
        {
            "summary": {"type": "string", "description": "Concise verified summary of changes and proof."},
            "confidence": {"type": "number", "description": "Calibrated probability 0.0-1.0."},
            "output": {"type": "object", "description": "Optional structured output matching output_schema."},
        },
        required=("summary",),
    ),
}


_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9_-]+")


def _sanitize_tool_slug(raw: str, max_len: int = 24) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", (raw or "").strip()).strip("_")
    return (cleaned or "tool")[:max_len]


def discover_mcp_tool_schemas(
    mcp_hub: Optional[MCPFederationHub],
    *,
    timeout_s: float = 5.0,
) -> Tuple[List[Dict[str, Any]], Dict[str, Tuple[str, str]]]:
    """Discover tools across all configured MCP servers and convert them into native function schemas.

    Returns:
      - `schemas`: List of OpenAI/Anthropic-compatible function tool definitions named `mcp__<srv>__<tool>`.
      - `routing`: Mapping `mounted_name -> (server_name, original_tool_name)`.
    """
    if mcp_hub is None:
        return [], {}
    servers = mcp_hub.list_servers()
    if not servers:
        return [], {}

    schemas: List[Dict[str, Any]] = []
    routing: Dict[str, Tuple[str, str]] = {}
    used_names: set[str] = set(TOOL_JSON_SCHEMAS.keys())

    for server_name in servers:
        res = mcp_hub.list_server_tools(server_name, timeout_s=timeout_s)
        if not res.get("ok"):
            continue
        srv_slug = _sanitize_tool_slug(server_name, max_len=20)
        for item in res.get("tools") or []:
            if not isinstance(item, dict):
                continue
            orig_name = str(item.get("name") or "").strip()
            if not orig_name:
                continue
            tool_slug = _sanitize_tool_slug(orig_name, max_len=32)
            mounted = f"mcp__{srv_slug}__{tool_slug}"[:64]
            idx = 2
            while mounted in used_names:
                suffix = f"_{idx}"
                mounted = f"{mounted[: 64 - len(suffix)]}{suffix}"
                idx += 1
            used_names.add(mounted)
            routing[mounted] = (server_name, orig_name)

            input_schema = item.get("inputSchema")
            if not isinstance(input_schema, dict) or input_schema.get("type") != "object":
                input_schema = {"type": "object", "properties": {}}
            desc = str(item.get("description") or f"MCP tool '{orig_name}' on server '{server_name}'.").strip()
            schemas.append(
                {
                    "type": "function",
                    "function": {
                        "name": mounted,
                        "description": f"[MCP:{server_name}] {desc}"[:512],
                        "parameters": input_schema,
                    },
                }
            )
    return schemas, routing


_PLAN_MUTATING_TOOLS: frozenset[str] = frozenset({
    "write_file",
    "replace_in_file",
    "apply_patch",
    "git_ops",
    "run",
    "process_manage",
    "schedule_manage",
    "pc_act",
    "pc_window",
    "browser_act",
    "skill_forge",
    "skill_run",
    "restore_checkpoint",
})


def resolve_dynamic_tools(
    *,
    tools: Optional[Sequence[str]] = None,
    query: str = "",
    role: str = "general_engineer",
    execution_mode: str = "act",
    existing_names: Optional[Iterable[str]] = None,
    max_add: int = 10,
) -> Dict[str, Any]:
    """Resolve and return native JSON tool schemas requested mid-run via `request_tools`."""
    role_scope = ROLE_TOOL_SCOPES.get(role)
    is_plan = execution_mode.strip().lower() == "plan"
    already = set(existing_names or ())

    candidates: List[str] = []
    for t in (tools or ()):
        name = str(t).strip()
        if name and name not in candidates:
            candidates.append(name)

    q = (query or "").strip().lower()
    if q:
        q_tokens = [tok for tok in re.split(r"[^a-z0-9_]+", q) if len(tok) >= 2]
        scored: List[Tuple[int, str]] = []
        for tname, schema in TOOL_JSON_SCHEMAS.items():
            if tname in ("finish", "handoff_agent", "request_human", "request_tools"):
                continue
            desc = str((schema.get("function") or {}).get("description") or "").lower()
            hay = f"{tname.lower()} {desc}"
            score = sum(3 if tok in tname.lower() else (1 if tok in hay else 0) for tok in q_tokens)
            if score > 0:
                scored.append((score, tname))
        scored.sort(key=lambda x: (-x[0], x[1]))
        for _, tname in scored[:max_add]:
            if tname not in candidates:
                candidates.append(tname)

    added_schemas: List[Dict[str, Any]] = []
    added_names: List[str] = []
    blocked: List[Dict[str, str]] = []
    unknown: List[str] = []

    for name in candidates:
        if len(added_names) >= max_add:
            break
        if name not in TOOL_JSON_SCHEMAS:
            unknown.append(name)
            continue
        if is_plan and name in _PLAN_MUTATING_TOOLS:
            blocked.append({"tool": name, "reason": "disallowed_in_plan_mode"})
            continue
        if role_scope is not None and name not in role_scope:
            blocked.append({"tool": name, "reason": f"outside_role_scope:{role}"})
            continue
        if name in already:
            continue
        already.add(name)
        added_names.append(name)
        added_schemas.append(TOOL_JSON_SCHEMAS[name])

    return {
        "ok": True,
        "added_tools": added_names,
        "schemas": added_schemas,
        "blocked": blocked,
        "unknown": unknown,
        "available_catalog_count": len(TOOL_JSON_SCHEMAS),
    }


def build_native_tool_schemas(
    *,
    objective: str = "",
    role: str = "general_engineer",
    execution_mode: str = "act",
    allowed_tools: Optional[Iterable[str]] = None,
    mcp_schemas: Optional[Sequence[Dict[str, Any]]] = None,
    max_builtin_tools: int = 22,
) -> List[Dict[str, Any]]:
    """Build a minimal, role-scoped, cache-stable list of native tool schemas for one mission."""
    if allowed_tools is not None:
        pool = [t for t in allowed_tools if t in TOOL_JSON_SCHEMAS]
    else:
        ranked = rank_tools_for_objective(objective, role=role)
        pool = list(ranked.get("selected_tools") or [])
        role_scope = ROLE_TOOL_SCOPES.get(role)
        # Ensure core workspace tools remain available whenever permitted by role
        for core_t in (
            "list_dir",
            "glob_files",
            "read_file",
            "search",
            "replace_in_file",
            "apply_patch",
            "write_file",
            "run",
            "deterministic_exec",
            "run_playbook",
        ):
            if core_t not in pool and (role_scope is None or core_t in role_scope):
                pool.append(core_t)

    if execution_mode.strip().lower() == "plan":
        pool = [t for t in pool if t not in _PLAN_MUTATING_TOOLS]

    # Deduplicate preserving stable order, always include finish, handoff_agent & request_tools
    selected: List[str] = []
    seen: set[str] = set()
    for t in pool:
        if t in TOOL_JSON_SCHEMAS and t not in seen:
            selected.append(t)
            seen.add(t)
        if len(selected) >= max_builtin_tools:
            break
    for ctrl in ("finish", "handoff_agent", "request_tools"):
        if ctrl in TOOL_JSON_SCHEMAS and ctrl not in seen:
            selected.append(ctrl)
            seen.add(ctrl)

    out = [TOOL_JSON_SCHEMAS[t] for t in selected]
    if mcp_schemas:
        out.extend(mcp_schemas)
    return out
