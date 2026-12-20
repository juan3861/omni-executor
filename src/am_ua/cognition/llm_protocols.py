"""LLM Provider Protocol Builders, Response Parsers & JSON Repair (`am_ua.cognition.llm_protocols`).

Extracted from ``llm_client.py`` to isolate OpenAI-compat, Anthropic Messages, and Gemini Native
request payload formatting, schema sanitization, and response parsing.
OMNI_TOPOLOGY_V2 compliant (``cognition`` organ): imports stdlib + intra-``cognition`` only.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple
import uuid

from am_ua.cognition.llm_pricing_and_specs import (
    ProviderSpec,
    ToolCall,
    _THINKING_BUDGETS,
    extract_json_object,
)


def _repair_truncated_json_dict(raw_str: str) -> Optional[Dict[str, Any]]:
    """Repair common LLM tool-argument JSON faults: trailing commas, unclosed quotes, and missing closing braces."""
    cleaned = re.sub(r",\s*([}\]])", r"\1", raw_str.strip())
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass

    start = cleaned.find("{")
    if start == -1:
        return None
    frag = cleaned[start:]
    stack: List[str] = []
    in_str = False
    esc = False
    for ch in frag:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            stack.append("}")
        elif ch == "[":
            stack.append("]")
        elif ch in ("}", "]") and stack and stack[-1] == ch:
            stack.pop()

    repaired = frag
    if in_str:
        if esc:
            repaired = repaired[:-1]
        repaired += '"'
    repaired = re.sub(r",\s*$", "", repaired)
    repaired += "".join(reversed(stack))
    repaired = re.sub(r",\s*([}\]])", r"\1", repaired)
    try:
        obj = json.loads(repaired)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    return None


def _safe_parse_tool_args(raw: Any) -> Tuple[Dict[str, Any], str]:
    """Parse tool arguments safely from dict or JSON string, repairing truncated/trailing-comma JSON."""
    if isinstance(raw, dict):
        return raw, json.dumps(raw, ensure_ascii=False)
    s = str(raw or "").strip()
    if not s:
        return {}, ""
    try:
        parsed = json.loads(s)
        if isinstance(parsed, dict):
            return parsed, s
    except json.JSONDecodeError:
        try:
            parsed = extract_json_object(s)
            return parsed, s
        except ValueError:
            repaired = _repair_truncated_json_dict(s)
            if repaired is not None:
                return repaired, s
    return {"_raw": s}, s


def _parse_data_uri(uri: str) -> Optional[Tuple[str, str]]:
    """Extract (mime_type, base64_data) from a `data:<mime>;base64,<data>` URI."""
    if not isinstance(uri, str) or not uri.startswith("data:") or ";base64," not in uri:
        return None
    header, b64 = uri.split(";base64,", 1)
    mime = header[5:].strip() or "image/png"
    return mime, b64


def _sanitize_gemini_schema(schema: Any) -> Any:
    """Recursively strip JSON Schema keys unsupported by Gemini functionDeclarations."""
    if isinstance(schema, list):
        return [_sanitize_gemini_schema(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    drop = {"additionalProperties", "$schema", "default", "title"}
    return {k: _sanitize_gemini_schema(v) for k, v in schema.items() if k not in drop}


def build_payload_openai(
    spec: ProviderSpec,
    messages: Sequence[Dict[str, Any]],
    max_tokens: int,
    temperature: Optional[float],
    json_mode: bool,
    *,
    tools: Optional[Sequence[Dict[str, Any]]] = None,
    tool_choice: Optional[Any] = None,
    reasoning_effort: Optional[str] = None,
) -> Dict[str, Any]:
    body: Dict[str, Any] = {"model": spec.model, "messages": list(messages)}
    reasoning_family = spec.name == "openai" and (
        spec.model.startswith("gpt-5") or spec.model.startswith("o")
    )
    if reasoning_family:
        body["max_completion_tokens"] = max_tokens
        if reasoning_effort in _THINKING_BUDGETS:
            body["reasoning_effort"] = reasoning_effort
    else:
        body["max_tokens"] = max_tokens
        if temperature is not None:
            body["temperature"] = temperature
    if tools:
        body["tools"] = list(tools)
        body["tool_choice"] = tool_choice if tool_choice is not None else "auto"
    elif json_mode:
        body["response_format"] = {"type": "json_object"}
    return body


def build_payload_anthropic(
    spec: ProviderSpec,
    messages: Sequence[Dict[str, Any]],
    max_tokens: int,
    temperature: Optional[float],
    *,
    tools: Optional[Sequence[Dict[str, Any]]] = None,
    tool_choice: Optional[Any] = None,
    enable_prompt_cache: bool = True,
    reasoning_effort: Optional[str] = None,
) -> Dict[str, Any]:
    system_blocks: List[Dict[str, Any]] = []
    anth_messages: List[Dict[str, Any]] = []

    for msg in messages:
        role = str(msg.get("role", "user"))
        content = msg.get("content", "")
        if role == "system":
            txt = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
            if txt:
                blk: Dict[str, Any] = {"type": "text", "text": txt}
                if enable_prompt_cache:
                    blk["cache_control"] = {"type": "ephemeral"}
                system_blocks.append(blk)
            continue

        if role == "tool":
            tool_blk = {
                "type": "tool_result",
                "tool_use_id": str(msg.get("tool_call_id") or "call_0"),
                "content": content if isinstance(content, str) else json.dumps(content, ensure_ascii=False),
            }
            if anth_messages and anth_messages[-1]["role"] == "user" and isinstance(anth_messages[-1]["content"], list):
                anth_messages[-1]["content"].append(tool_blk)
            else:
                anth_messages.append({"role": "user", "content": [tool_blk]})
            continue

        blocks: List[Dict[str, Any]] = []
        if isinstance(content, str):
            if content:
                blocks.append({"type": "text", "text": content})
        elif isinstance(content, list):
            for part in content:
                if not isinstance(part, dict):
                    continue
                ptype = part.get("type")
                if ptype == "text" and part.get("text"):
                    blocks.append({"type": "text", "text": str(part["text"])})
                elif ptype == "image_url":
                    url = (part.get("image_url") or {}).get("url", "")
                    parsed = _parse_data_uri(url)
                    if parsed:
                        mime, b64 = parsed
                        blocks.append(
                            {
                                "type": "image",
                                "source": {"type": "base64", "media_type": mime, "data": b64},
                            }
                        )

        if role == "assistant" and isinstance(msg.get("tool_calls"), list):
            for tc in msg["tool_calls"]:
                fn = tc.get("function") or {}
                targs, _ = _safe_parse_tool_args(fn.get("arguments"))
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": str(tc.get("id") or f"toolu_{uuid.uuid4().hex[:10]}"),
                        "name": str(fn.get("name", "")),
                        "input": targs,
                    }
                )

        if not blocks:
            blocks.append({"type": "text", "text": " "})
        anth_role = "assistant" if role == "assistant" else "user"
        if anth_messages and anth_messages[-1]["role"] == anth_role:
            anth_messages[-1]["content"].extend(blocks)
        else:
            anth_messages.append({"role": anth_role, "content": blocks})

    if enable_prompt_cache and len(anth_messages) >= 2:
        target_idx = len(anth_messages) - 1
        if anth_messages[target_idx]["content"]:
            last_blk = dict(anth_messages[target_idx]["content"][-1])
            last_blk["cache_control"] = {"type": "ephemeral"}
            anth_messages[target_idx]["content"][-1] = last_blk

    body: Dict[str, Any] = {
        "model": spec.model,
        "max_tokens": max_tokens,
        "messages": anth_messages,
    }
    if system_blocks:
        body["system"] = system_blocks

    if reasoning_effort in _THINKING_BUDGETS:
        budget = _THINKING_BUDGETS[reasoning_effort]
        body["thinking"] = {"type": "enabled", "budget_tokens": budget}
        if body["max_tokens"] <= budget:
            body["max_tokens"] = budget + 2048
    elif temperature is not None:
        body["temperature"] = temperature

    if tools:
        anth_tools: List[Dict[str, Any]] = []
        for t in tools:
            fn = t.get("function") if t.get("type") == "function" else t
            if not isinstance(fn, dict) or not fn.get("name"):
                continue
            anth_tools.append(
                {
                    "name": str(fn["name"]),
                    "description": str(fn.get("description", "")),
                    "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
                }
            )
        if anth_tools:
            if enable_prompt_cache:
                anth_tools[-1]["cache_control"] = {"type": "ephemeral"}
            body["tools"] = anth_tools
            if tool_choice == "required":
                body["tool_choice"] = {"type": "any"}
            elif tool_choice == "auto" or tool_choice is None:
                body["tool_choice"] = {"type": "auto"}
            elif isinstance(tool_choice, dict) and tool_choice.get("function", {}).get("name"):
                body["tool_choice"] = {"type": "tool", "name": str(tool_choice["function"]["name"])}
    return body


def build_payload_gemini(
    spec: ProviderSpec,
    messages: Sequence[Dict[str, Any]],
    max_tokens: int,
    temperature: Optional[float],
    json_mode: bool,
    *,
    tools: Optional[Sequence[Dict[str, Any]]] = None,
    tool_choice: Optional[Any] = None,
    reasoning_effort: Optional[str] = None,
) -> Dict[str, Any]:
    sys_parts: List[Dict[str, Any]] = []
    contents: List[Dict[str, Any]] = []

    for msg in messages:
        role = str(msg.get("role", "user"))
        content = msg.get("content", "")
        if role == "system":
            txt = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
            if txt:
                sys_parts.append({"text": txt})
            continue
        if role == "tool":
            resp_data, _ = _safe_parse_tool_args(content)
            contents.append(
                {
                    "role": "user",
                    "parts": [{"functionResponse": {"name": str(msg.get("name") or "tool"), "response": resp_data}}],
                }
            )
            continue

        parts: List[Dict[str, Any]] = []
        if isinstance(content, str):
            if content:
                parts.append({"text": content})
        elif isinstance(content, list):
            for part in content:
                if not isinstance(part, dict):
                    continue
                if part.get("type") == "text" and part.get("text"):
                    parts.append({"text": str(part["text"])})
                elif part.get("type") == "image_url":
                    parsed = _parse_data_uri((part.get("image_url") or {}).get("url", ""))
                    if parsed:
                        mime, b64 = parsed
                        parts.append({"inlineData": {"mimeType": mime, "data": b64}})

        if role == "assistant" and isinstance(msg.get("tool_calls"), list):
            for tc in msg["tool_calls"]:
                fn = tc.get("function") or {}
                targs, _ = _safe_parse_tool_args(fn.get("arguments"))
                parts.append({"functionCall": {"name": str(fn.get("name", "")), "args": targs}})

        if not parts:
            parts.append({"text": " "})
        contents.append({"role": "model" if role == "assistant" else "user", "parts": parts})

    gen_cfg: Dict[str, Any] = {"maxOutputTokens": max_tokens}
    if temperature is not None:
        gen_cfg["temperature"] = temperature
    if json_mode and not tools:
        gen_cfg["responseMimeType"] = "application/json"
    if reasoning_effort in _THINKING_BUDGETS:
        gen_cfg["thinkingConfig"] = {"thinkingBudget": _THINKING_BUDGETS[reasoning_effort]}

    body: Dict[str, Any] = {"contents": contents, "generationConfig": gen_cfg}
    if sys_parts:
        body["systemInstruction"] = {"parts": sys_parts}

    if tools:
        decls: List[Dict[str, Any]] = []
        for t in tools:
            fn = t.get("function") if t.get("type") == "function" else t
            if not isinstance(fn, dict) or not fn.get("name"):
                continue
            decls.append(
                {
                    "name": str(fn["name"]),
                    "description": str(fn.get("description", "")),
                    "parameters": _sanitize_gemini_schema(
                        fn.get("parameters") or {"type": "object", "properties": {}}
                    ),
                }
            )
        if decls:
            body["tools"] = [{"functionDeclarations": decls}]
            mode = "ANY" if tool_choice == "required" else ("NONE" if tool_choice == "none" else "AUTO")
            body["toolConfig"] = {"functionCallingConfig": {"mode": mode}}
    return body


def build_payload(
    spec: ProviderSpec,
    messages: Sequence[Dict[str, Any]],
    max_tokens: int,
    temperature: Optional[float],
    json_mode: bool,
    *,
    tools: Optional[Sequence[Dict[str, Any]]] = None,
    tool_choice: Optional[Any] = None,
    enable_prompt_cache: bool = True,
    reasoning_effort: Optional[str] = None,
) -> Dict[str, Any]:
    """Dispatch payload builder by provider protocol."""
    proto = (spec.protocol or "openai_compat").lower()
    if proto == "anthropic":
        return build_payload_anthropic(
            spec, messages, max_tokens, temperature,
            tools=tools, tool_choice=tool_choice,
            enable_prompt_cache=enable_prompt_cache, reasoning_effort=reasoning_effort,
        )
    if proto == "gemini_native":
        return build_payload_gemini(
            spec, messages, max_tokens, temperature, json_mode,
            tools=tools, tool_choice=tool_choice, reasoning_effort=reasoning_effort,
        )
    return build_payload_openai(
        spec, messages, max_tokens, temperature, json_mode,
        tools=tools, tool_choice=tool_choice, reasoning_effort=reasoning_effort,
    )


def parse_response(
    spec: ProviderSpec,
    data: Dict[str, Any],
    cand_model: str,
) -> Tuple[str, str, int, int, int, int, List[ToolCall], str]:
    """Parse provider response into (text, actual_model, pt, ct, cache_r, cache_w, tool_calls, thinking)."""
    proto = (spec.protocol or "openai_compat").lower()
    if proto == "anthropic":
        text_parts: List[str] = []
        think_parts: List[str] = []
        tcalls: List[ToolCall] = []
        for blk in data.get("content") or []:
            if not isinstance(blk, dict):
                continue
            btype = blk.get("type")
            if btype == "text":
                text_parts.append(str(blk.get("text") or ""))
            elif btype == "thinking":
                think_parts.append(str(blk.get("thinking") or ""))
            elif btype == "tool_use":
                args_dict, raw_args = _safe_parse_tool_args(blk.get("input"))
                tcalls.append(
                    ToolCall(
                        id=str(blk.get("id") or f"toolu_{uuid.uuid4().hex[:8]}"),
                        name=str(blk.get("name") or ""),
                        arguments=args_dict,
                        raw_arguments=raw_args,
                    )
                )
        usage = data.get("usage") or {}
        base_in = int(usage.get("input_tokens") or 0)
        cache_r = int(usage.get("cache_read_input_tokens") or 0)
        cache_w = int(usage.get("cache_creation_input_tokens") or 0)
        pt = base_in + cache_r + cache_w
        ct = int(usage.get("output_tokens") or 0)
        actual_model = str(data.get("model") or cand_model)
        return "".join(text_parts), actual_model, pt, ct, cache_r, cache_w, tcalls, "".join(think_parts)

    if proto == "gemini_native":
        text_parts = []
        think_parts = []
        tcalls = []
        cand = (data.get("candidates") or [{}])[0]
        for part in (cand.get("content") or {}).get("parts") or []:
            if not isinstance(part, dict):
                continue
            if part.get("thought") and isinstance(part.get("text"), str):
                think_parts.append(part["text"])
            elif isinstance(part.get("text"), str):
                text_parts.append(part["text"])
            elif isinstance(part.get("functionCall"), dict):
                fc = part["functionCall"]
                args_dict, raw_args = _safe_parse_tool_args(fc.get("args"))
                tcalls.append(
                    ToolCall(
                        id=f"gem_{uuid.uuid4().hex[:8]}",
                        name=str(fc.get("name") or ""),
                        arguments=args_dict,
                        raw_arguments=raw_args,
                    )
                )
        um = data.get("usageMetadata") or {}
        pt = int(um.get("promptTokenCount") or 0)
        ct = int(um.get("candidatesTokenCount") or 0)
        cache_r = int(um.get("cachedContentTokenCount") or 0)
        actual_model = str(data.get("modelVersion") or cand_model)
        return "".join(text_parts), actual_model, pt, ct, cache_r, 0, tcalls, "".join(think_parts)

    choice = (data.get("choices") or [{}])[0]
    msg = choice.get("message") or {}
    text = msg.get("content") or ""
    thinking = msg.get("reasoning_content") or msg.get("reasoning") or ""
    tcalls = []
    for idx, tc in enumerate(msg.get("tool_calls") or []):
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") or {}
        name = str(fn.get("name") or "").strip()
        if not name:
            continue
        args_dict, raw_args = _safe_parse_tool_args(fn.get("arguments"))
        tcalls.append(
            ToolCall(
                id=str(tc.get("id") or f"call_{idx}_{uuid.uuid4().hex[:6]}"),
                name=name,
                arguments=args_dict,
                raw_arguments=raw_args,
            )
        )
    usage = data.get("usage") or {}
    pt = int(usage.get("prompt_tokens") or 0)
    ct = int(usage.get("completion_tokens") or 0)
    pt_details = usage.get("prompt_tokens_details") or {}
    cache_r = int(pt_details.get("cached_tokens") or usage.get("cache_read_input_tokens") or 0)
    cache_w = int(usage.get("cache_creation_input_tokens") or 0)
    actual_model = str(data.get("model") or cand_model)
    return text, actual_model, pt, ct, cache_r, cache_w, tcalls, str(thinking)


__all__ = [
    "_parse_data_uri",
    "_repair_truncated_json_dict",
    "_safe_parse_tool_args",
    "_sanitize_gemini_schema",
    "build_payload",
    "build_payload_anthropic",
    "build_payload_gemini",
    "build_payload_openai",
    "parse_response",
]
