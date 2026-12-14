from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ParsedRequest:
    provider: str
    model: str
    kind: str
    signal_text: str
    estimated_input_tokens: int
    stream: bool


@dataclass(frozen=True)
class ParsedUsage:
    tokens_in: int
    tokens_out: int
    usage_known: bool


def _strip_volatile_tool_ids(obj: Any) -> Any:
    if isinstance(obj, list):
        return [_strip_volatile_tool_ids(item) for item in obj]
    if isinstance(obj, dict):
        return {
            k: _strip_volatile_tool_ids(v)
            for k, v in obj.items()
            if k not in ("id", "tool_use_id", "call_id")
        }
    return obj


class ProviderAdapter:
    name: str = "generic"

    def matches(self, path: str) -> bool:
        return False

    def parse_request(self, path: str, raw_body: bytes) -> ParsedRequest:
        decoded = raw_body.decode("utf-8", errors="replace")
        est_tokens = max(1, len(decoded) // 4) if decoded else 0
        return ParsedRequest(
            provider=self.name,
            model="",
            kind="llm_request",
            signal_text=decoded,
            estimated_input_tokens=est_tokens,
            stream=False,
        )

    def parse_usage_json(self, raw_body: bytes) -> ParsedUsage:
        return ParsedUsage(0, 0, False)

    def parse_usage_sse_line(self, line: str, current: ParsedUsage) -> ParsedUsage:
        return current


class OpenAIAdapter(ProviderAdapter):
    name = "openai"

    def matches(self, path: str) -> bool:
        return path.startswith("/v1/chat/completions") or path.startswith("/v1/responses")

    def parse_request(self, path: str, raw_body: bytes) -> ParsedRequest:
        decoded = raw_body.decode("utf-8", errors="replace")
        est_tokens = max(1, len(decoded) // 4) if decoded else 0
        try:
            payload = json.loads(decoded)
        except json.JSONDecodeError:
            return ParsedRequest(self.name, "", "llm_request", decoded, est_tokens, False)
        if not isinstance(payload, dict):
            return ParsedRequest(self.name, "", "llm_request", decoded, est_tokens, False)

        model = str(payload.get("model", ""))
        stream = bool(payload.get("stream", False))
        messages = payload.get("messages")
        kind = "llm_request"
        parts: list[str] = []

        if isinstance(messages, list) and messages:
            for msg in messages[-2:]:
                if not isinstance(msg, dict):
                    parts.append(str(msg))
                    continue
                role = str(msg.get("role", ""))
                content = msg.get("content", "")
                tool_calls = msg.get("tool_calls")
                if role == "tool" or tool_calls:
                    kind = "tool"
                parts.append(
                    json.dumps(
                        {
                            "role": role,
                            "content": _strip_volatile_tool_ids(content),
                            "tool_calls": _strip_volatile_tool_ids(tool_calls),
                        },
                        sort_keys=True,
                    )
                )
        else:
            parts.append(decoded)

        signal_text = "\n".join(parts)
        if len(decoded) > len(signal_text) and len(decoded) >= 100_000:
            signal_text = decoded

        return ParsedRequest(self.name, model, kind, signal_text, est_tokens, stream)

    def parse_usage_json(self, raw_body: bytes) -> ParsedUsage:
        try:
            data = json.loads(raw_body.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return ParsedUsage(0, 0, False)
        if not isinstance(data, dict) or not isinstance(data.get("usage"), dict):
            return ParsedUsage(0, 0, False)
        usage = data["usage"]
        t_in = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
        t_out = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
        return ParsedUsage(t_in, t_out, True)

    def parse_usage_sse_line(self, line: str, current: ParsedUsage) -> ParsedUsage:
        if not line.startswith("data:"):
            return current
        chunk_str = line[5:].strip()
        if not chunk_str or chunk_str == "[DONE]":
            return current
        try:
            chunk = json.loads(chunk_str)
        except json.JSONDecodeError:
            return current
        if not isinstance(chunk, dict):
            return current
        usage = chunk.get("usage")
        if isinstance(usage, dict):
            t_in = max(current.tokens_in, int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0))
            t_out = max(current.tokens_out, int(usage.get("completion_tokens") or usage.get("output_tokens") or 0))
            return ParsedUsage(t_in, t_out, True)
        return current


class AnthropicAdapter(ProviderAdapter):
    name = "anthropic"

    def matches(self, path: str) -> bool:
        return path.startswith("/v1/messages")

    def parse_request(self, path: str, raw_body: bytes) -> ParsedRequest:
        decoded = raw_body.decode("utf-8", errors="replace")
        est_tokens = max(1, len(decoded) // 4) if decoded else 0
        try:
            payload = json.loads(decoded)
        except json.JSONDecodeError:
            return ParsedRequest(self.name, "", "llm_request", decoded, est_tokens, False)
        if not isinstance(payload, dict):
            return ParsedRequest(self.name, "", "llm_request", decoded, est_tokens, False)

        model = str(payload.get("model", ""))
        stream = bool(payload.get("stream", False))
        messages = payload.get("messages")
        kind = "llm_request"
        parts: list[str] = []

        if payload.get("system"):
            parts.append(f"system:{json.dumps(payload['system'], sort_keys=True)}")

        if isinstance(messages, list) and messages:
            for msg in messages[-2:]:
                if not isinstance(msg, dict):
                    parts.append(str(msg))
                    continue
                role = str(msg.get("role", ""))
                content = msg.get("content", "")
                if isinstance(content, list):
                    for block in content:
                        if isinstance(block, dict) and block.get("type") in ("tool_use", "tool_result"):
                            kind = "tool"
                parts.append(
                    json.dumps(
                        {"role": role, "content": _strip_volatile_tool_ids(content)},
                        sort_keys=True,
                    )
                )
        else:
            parts.append(decoded)

        signal_text = "\n".join(parts)
        if len(decoded) > len(signal_text) and len(decoded) >= 100_000:
            signal_text = decoded

        return ParsedRequest(self.name, model, kind, signal_text, est_tokens, stream)

    def parse_usage_json(self, raw_body: bytes) -> ParsedUsage:
        try:
            data = json.loads(raw_body.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return ParsedUsage(0, 0, False)
        if not isinstance(data, dict) or not isinstance(data.get("usage"), dict):
            return ParsedUsage(0, 0, False)
        usage = data["usage"]
        t_in = int(usage.get("input_tokens") or 0)
        t_out = int(usage.get("output_tokens") or 0)
        return ParsedUsage(t_in, t_out, True)

    def parse_usage_sse_line(self, line: str, current: ParsedUsage) -> ParsedUsage:
        if not line.startswith("data:"):
            return current
        chunk_str = line[5:].strip()
        if not chunk_str or chunk_str == "[DONE]":
            return current
        try:
            chunk = json.loads(chunk_str)
        except json.JSONDecodeError:
            return current
        if not isinstance(chunk, dict):
            return current
        t_in = current.tokens_in
        t_out = current.tokens_out
        known = current.usage_known
        msg = chunk.get("message")
        if isinstance(msg, dict) and isinstance(msg.get("usage"), dict):
            mu = msg["usage"]
            t_in = max(t_in, int(mu.get("input_tokens") or 0))
            t_out = max(t_out, int(mu.get("output_tokens") or 0))
            known = True
        usage = chunk.get("usage")
        if isinstance(usage, dict):
            t_in = max(t_in, int(usage.get("input_tokens") or 0))
            t_out = max(t_out, int(usage.get("output_tokens") or 0))
            known = True
        return ParsedUsage(t_in, t_out, known)


_ADAPTERS: tuple[ProviderAdapter, ...] = (OpenAIAdapter(), AnthropicAdapter())
_GENERIC = ProviderAdapter()


def get_adapter(path: str) -> ProviderAdapter:
    for adapter in _ADAPTERS:
        if adapter.matches(path):
            return adapter
    return _GENERIC
