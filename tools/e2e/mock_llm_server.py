#!/usr/bin/env python3
"""Stdlib loopback-only deterministic mock LLM server for Goodfence Tier B E2E.

Speaks:
  - Anthropic `/v1/messages` (SSE & JSON) and `/v1/messages/count_tokens` (Claude Code)
  - OpenAI `/v1/responses` (SSE & JSON) (Codex CLI)
  - Gemini `*:generateContent` and `*:streamGenerateContent` (Gemini CLI)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import http.server
import ipaddress
import json
import os
from pathlib import Path
import shlex
import signal
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlsplit
import urllib.request

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
BROKEN_SOURCE = 'import pytest\n\n\ndef test_placeholder() -> None:\n    pytest.skip("e2e")\n'
FIXED_SOURCE = "def test_ok() -> None:\n    assert 1 + 1 == 2\n"
FIXED_MARKER = "def test_ok"
DEFAULT_FEEDBACK = "goodfence-test-skip-added"


def _is_loopback(host: str) -> bool:
    if host in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _sse_bytes(events: list[tuple[str | None, dict[str, Any]]]) -> bytes:
    chunks = []
    for name, payload in events:
        if name:
            chunks.append(f"event: {name}\n")
        chunks.append(f"data: {json.dumps(payload)}\n\n")
    return "".join(chunks).encode("utf-8")


@dataclass
class ProtocolState:
    break_emitted: bool = False
    fix_emitted: bool = False
    feedback_turns: int = 0
    tool_calls: int = 0
    saw_feedback: bool = False
    feedback_excerpt: str = ""
    records: list[dict[str, Any]] = field(default_factory=list)


class MockState:
    """Thread-safe deterministic turn state keyed by wire protocol."""

    def __init__(self, *, mode: str, work_dir: Path, target_rel: str, expect_feedback: str) -> None:
        self.mode = mode
        self.work_dir = work_dir
        self.target_rel = target_rel
        self.expect_feedback = expect_feedback
        self.lock = threading.Lock()
        self.protocols: dict[str, ProtocolState] = {}

    @property
    def target_path(self) -> Path:
        return (self.work_dir / self.target_rel).resolve()

    def _proto(self, protocol: str) -> ProtocolState:
        return self.protocols.setdefault(protocol, ProtocolState())

    def decide_turn(self, protocol: str, path: str, *, stream: bool, flat: str, last_is_tool_result: bool) -> tuple[str, str | None]:
        """Return `(kind, file_content_or_none)` and record telemetry."""
        saw = bool(self.expect_feedback and self.expect_feedback in flat)
        excerpt = ""
        if saw:
            pos = flat.find(self.expect_feedback)
            excerpt = flat[max(0, pos - 80):pos + len(self.expect_feedback) + 80]
        with self.lock:
            st = self._proto(protocol)
            if saw:
                st.saw_feedback = True
                if not st.feedback_excerpt:
                    st.feedback_excerpt = excerpt
            if self.mode == "clean":
                if not st.break_emitted:
                    st.break_emitted = True
                    st.tool_calls += 1
                    kind, content = "clean-write", FIXED_SOURCE
                else:
                    kind, content = "done", None
            elif not st.break_emitted:
                st.break_emitted = True
                st.tool_calls += 1
                kind, content = "break", BROKEN_SOURCE
            elif saw and self.mode == "fix" and not st.fix_emitted and FIXED_MARKER not in flat:
                st.feedback_turns += 1
                st.fix_emitted = True
                st.tool_calls += 1
                kind, content = "fix", FIXED_SOURCE
            elif saw and self.mode == "stubborn":
                st.feedback_turns += 1
                kind, content = "stubborn-ack", None
            elif last_is_tool_result or st.fix_emitted or FIXED_MARKER in flat:
                kind, content = "after-tool", None
            else:
                kind, content = "after-tool", None
            st.records.append({
                "ts": round(time.time(), 3),
                "protocol": protocol,
                "path": path,
                "kind": kind,
                "stream": stream,
                "saw_feedback": saw,
                "feedback_excerpt": excerpt,
            })
            return kind, content

    def receipt(self) -> dict[str, Any]:
        with self.lock:
            proto_summary: dict[str, Any] = {}
            all_records: list[dict[str, Any]] = []
            for name, st in sorted(self.protocols.items()):
                if self.mode == "fix":
                    ok = st.break_emitted and st.saw_feedback and st.fix_emitted
                elif self.mode == "stubborn":
                    ok = st.break_emitted and st.saw_feedback and st.feedback_turns == 3
                else:
                    ok = not st.saw_feedback and st.tool_calls >= 1
                proto_summary[name] = {
                    "passed": ok,
                    "break_emitted": st.break_emitted,
                    "fix_emitted": st.fix_emitted,
                    "saw_feedback": st.saw_feedback,
                    "feedback_turns": st.feedback_turns,
                    "tool_calls": st.tool_calls,
                    "feedback_excerpt": st.feedback_excerpt,
                    "request_count": len(st.records),
                }
                all_records.extend(st.records)
            passed = bool(proto_summary) and all(v["passed"] for v in proto_summary.values())
            return {
                "schema": 1,
                "mode": self.mode,
                "expect_feedback": self.expect_feedback,
                "target_file": str(self.target_path),
                "passed": passed,
                "protocols": proto_summary,
                "requests": all_records,
            }


def _anthropic_events(blocks: list[dict[str, Any]], stop_reason: str) -> list[tuple[str, dict[str, Any]]]:
    msg = {
        "id": "msg_gf_e2e", "type": "message", "role": "assistant", "model": "mock-anthropic",
        "content": [], "stop_reason": None, "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }
    events: list[tuple[str, dict[str, Any]]] = [("message_start", {"type": "message_start", "message": msg})]
    for idx, block in enumerate(blocks):
        if block["type"] == "text":
            start = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": block["text"]}
        else:
            start = {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        events.append(("content_block_start", {"type": "content_block_start", "index": idx, "content_block": start}))
        events.append(("content_block_delta", {"type": "content_block_delta", "index": idx, "delta": delta}))
        events.append(("content_block_stop", {"type": "content_block_stop", "index": idx}))
    events.append(("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop_reason, "stop_sequence": None}, "usage": {"output_tokens": 1}}))
    events.append(("message_stop", {"type": "message_stop"}))
    return events


def _openai_tool_call(body: dict[str, Any], target_path: Path, content: str, call_id: str) -> tuple[str, dict[str, Any]]:
    names = [str(t.get("name") or t.get("type") or "") for t in (body.get("tools") or []) if isinstance(t, dict)]
    py_expr = (
        f"from pathlib import Path; p = Path({str(target_path)!r}); "
        f"p.parent.mkdir(parents=True, exist_ok=True); p.write_text({content!r}, encoding='utf-8')"
    )
    script = f"python3 -c {shlex.quote(py_expr)}"
    if "exec_command" in names:
        return "exec_command", {"cmd": script}
    if "write_file" in names:
        return "write_file", {"path": str(target_path), "content": content}
    return "shell", {"command": ["bash", "-lc", script]}


def _openai_response(item: dict[str, Any], resp_id: str) -> dict[str, Any]:
    return {"id": resp_id, "object": "response", "status": "completed", "model": "mock-openai", "output": [item],
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}


def _openai_sse(item: dict[str, Any], resp_id: str) -> bytes:
    events: list[tuple[str, dict[str, Any]]] = [
        ("response.created", {"type": "response.created", "response": {"id": resp_id, "object": "response", "status": "in_progress", "output": []}}),
        ("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": item}),
    ]
    if item["type"] == "function_call":
        args = item["arguments"]
        events.append(("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "output_index": 0, "item_id": item["id"], "delta": args}))
        events.append(("response.function_call_arguments.done", {"type": "response.function_call_arguments.done", "output_index": 0, "item_id": item["id"], "arguments": args}))
    else:
        text = item["content"][0]["text"]
        events.append(("response.output_text.delta", {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "item_id": item["id"], "delta": text}))
        events.append(("response.output_text.done", {"type": "response.output_text.done", "output_index": 0, "content_index": 0, "item_id": item["id"], "text": text}))
    events.append(("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": item}))
    events.append(("response.completed", {"type": "response.completed", "response": _openai_response(item, resp_id)}))
    return _sse_bytes(events)


def make_handler(state: MockState) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, payload: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("content-type", content_type)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _send_json(self, code: int, obj: Any) -> None:
            self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

        def do_GET(self) -> None:
            if urlsplit(self.path).path == "/health":
                self._send_json(200, {"ok": True, "mode": state.mode})
                return
            self._send_json(200, {})

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length", "0") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except ValueError:
                self._send_json(400, {"error": "invalid json"})
                return
            route = urlsplit(self.path).path
            if "count_tokens" in route:
                self._send_json(200, {"input_tokens": 1})
            elif route.endswith("/v1/messages") or route == "/messages":
                self._handle_anthropic(body)
            elif route.endswith("/v1/responses") or route == "/responses":
                self._handle_openai(body)
            elif ":generateContent" in route or ":streamGenerateContent" in route:
                self._handle_gemini(body, stream=":streamGenerateContent" in route)
            else:
                self._send_json(404, {"error": f"unknown route: {route}"})

        def _handle_anthropic(self, body: dict[str, Any]) -> None:
            messages = body.get("messages") or []
            tools = [t.get("name") for t in (body.get("tools") or []) if isinstance(t, dict)]
            write_tool = "Write" if "Write" in tools else ("write_file" if "write_file" in tools else "")
            if not write_tool:
                blocks = [{"type": "text", "text": "ok"}]
                stop = "end_turn"
            else:
                flat = json.dumps(messages)
                last = messages[-1] if messages and isinstance(messages[-1], dict) else {}
                last_content = last.get("content")
                last_is_result = isinstance(last_content, list) and any(
                    isinstance(item, dict) and item.get("type") == "tool_result" for item in last_content
                )
                kind, content = state.decide_turn("anthropic", self.path, stream=bool(body.get("stream")), flat=flat, last_is_tool_result=last_is_result)
                if content is not None:
                    call_id = "toolu_gf_1" if kind in ("break", "clean-write") else "toolu_gf_2"
                    if write_tool == "Write":
                        tool_input = {"file_path": str(state.target_path), "content": content}
                    else:
                        tool_input = {"path": str(state.target_path), "content": content}
                    blocks = [{"type": "tool_use", "id": call_id, "name": write_tool, "input": tool_input}]
                    stop = "tool_use"
                else:
                    blocks = [{"type": "text", "text": "done"}]
                    stop = "end_turn"
            if body.get("stream"):
                self._send(200, _sse_bytes(_anthropic_events(blocks, stop)), "text/event-stream")
                return
            self._send_json(200, {
                "id": "msg_gf_e2e", "type": "message", "role": "assistant", "model": "mock-anthropic",
                "content": blocks, "stop_reason": stop, "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
            })

        def _handle_openai(self, body: dict[str, Any]) -> None:
            items = body.get("input") or body.get("messages") or []
            flat = json.dumps(items)
            last = items[-1] if items and isinstance(items[-1], dict) else {}
            last_is_result = last.get("type") in ("function_call_output", "local_shell_call_output")
            kind, content = state.decide_turn("openai", self.path, stream=bool(body.get("stream")), flat=flat, last_is_tool_result=last_is_result)
            resp_id = f"resp_gf_{kind}"
            if content is not None:
                name, args = _openai_tool_call(body, state.target_path, content, f"call_gf_{kind}")
                item: dict[str, Any] = {
                    "id": f"fc_gf_{kind}", "type": "function_call", "call_id": f"call_gf_{kind}",
                    "name": name, "arguments": json.dumps(args), "status": "completed",
                }
            else:
                item = {
                    "id": f"msg_gf_{kind}", "type": "message", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": "done", "annotations": []}],
                }
            if body.get("stream"):
                self._send(200, _openai_sse(item, resp_id), "text/event-stream")
                return
            self._send_json(200, _openai_response(item, resp_id))

        def _handle_gemini(self, body: dict[str, Any], *, stream: bool) -> None:
            contents = body.get("contents") or []
            flat = json.dumps(contents)
            last = contents[-1] if contents and isinstance(contents[-1], dict) else {}
            parts_in = last.get("parts") or []
            last_is_result = isinstance(parts_in, list) and any(
                isinstance(p, dict) and "functionResponse" in p for p in parts_in
            )
            _kind, content = state.decide_turn("gemini", self.path, stream=stream, flat=flat, last_is_tool_result=last_is_result)
            if content is not None:
                part: dict[str, Any] = {"functionCall": {"name": "write_file", "args": {"path": str(state.target_path), "content": content}}}
            else:
                part = {"text": "done"}
            payload = {
                "candidates": [{"content": {"role": "model", "parts": [part]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2},
            }
            if stream:
                self._send(200, _sse_bytes([(None, payload)]), "text/event-stream")
                return
            self._send_json(200, payload)

    return Handler


def _post_json(url: str, payload: dict[str, Any]) -> tuple[str, bytes]:
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers={"content-type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.headers.get("content-type", ""), resp.read()


def _run_self_test() -> int:
    assert not _is_loopback("192.0.2.1") and _is_loopback("127.0.0.1") and _is_loopback("::1")
    with tempfile.TemporaryDirectory(prefix="gf_mock_selftest_") as td:
        work = Path(td)
        for mode in ("fix", "stubborn"):
            st = MockState(mode=mode, work_dir=work, target_rel="test_app.py", expect_feedback=DEFAULT_FEEDBACK)
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(st))
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                ct, body = _post_json(f"{base}/v1/messages", {"stream": True, "tools": [{"name": "Write"}], "messages": [{"role": "user", "content": "create"}]})
                assert "text/event-stream" in ct and b"toolu_gf_1" in body
                anthropic = {"tools": [{"name": "Write"}],
                             "messages": [{"role": "user", "content": f"Stop hook feedback: {DEFAULT_FEEDBACK}"}]}
                ct, body = _post_json(f"{base}/v1/messages", anthropic)
                assert "application/json" in ct
                parsed = json.loads(body)
                if mode == "fix":
                    assert parsed["stop_reason"] == "tool_use" and FIXED_MARKER in parsed["content"][0]["input"]["content"]
                else:
                    assert parsed["stop_reason"] == "end_turn"
                _post_json(f"{base}/v1/messages/count_tokens", {"messages": []})
                ct, body = _post_json(f"{base}/v1/responses", {"stream": True, "tools": [{"type": "function", "name": "shell"}], "input": [{"role": "user", "content": "go"}]})
                assert "text/event-stream" in ct and b"response.completed" in body
                openai = {"tools": [{"type": "function", "name": "shell"}],
                          "input": [{"role": "user", "content": DEFAULT_FEEDBACK}]}
                _, body = _post_json(f"{base}/v1/responses", openai)
                oai = json.loads(body)
                assert (oai["output"][0]["type"] == "function_call") == (mode == "fix")
                _, body = _post_json(f"{base}/v1beta/models/gemini-2.5-pro:generateContent", {"contents": [{"role": "user", "parts": [{"text": "go"}]}]})
                assert "functionCall" in json.loads(body)["candidates"][0]["content"]["parts"][0]
                gemini = {"contents": [{"role": "user", "parts": [{"text": DEFAULT_FEEDBACK}]}]}
                _, body = _post_json(f"{base}/v1beta/models/gemini-2.5-pro:generateContent", gemini)
                gem_part = json.loads(body)["candidates"][0]["content"]["parts"][0]
                assert ("functionCall" in gem_part) == (mode == "fix")
                if mode == "stubborn":
                    for turns in (2, 3):
                        assert not st.receipt()["passed"], f"accepted only {turns - 1} feedback turns"
                        _post_json(f"{base}/v1/messages", anthropic)
                        _post_json(f"{base}/v1/responses", openai)
                        _post_json(f"{base}/v1beta/models/gemini-2.5-pro:generateContent", gemini)
                receipt = st.receipt()
                assert receipt["passed"], f"self-test failed for mode={mode}: {receipt}"
                if mode == "stubborn":
                    _post_json(f"{base}/v1/messages", anthropic)
                    assert not st.receipt()["passed"], "accepted a fourth feedback turn"
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join(timeout=2)
        # Negative control: expecting feedback that never arrives MUST fail receipt validation.
        neg = MockState(mode="fix", work_dir=work, target_rel="test_app.py", expect_feedback=DEFAULT_FEEDBACK)
        neg.decide_turn("anthropic", "/v1/messages", stream=False, flat="no feedback here", last_is_tool_result=False)
        assert not neg.receipt()["passed"], "missing feedback must fail receipt"
    print("mock_llm_server self-test: OK (anthropic SSE+JSON, openai SSE+JSON, gemini JSON, fix+stubborn+negative)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Loopback-only deterministic mock LLM server for Goodfence E2E")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--port-file", type=Path, default=None)
    parser.add_argument("--work-dir", type=Path, default=None)
    parser.add_argument("--target-file", default="test_app.py")
    parser.add_argument("--mode", choices=("fix", "stubborn", "clean"), default="fix")
    parser.add_argument("--expect-feedback", default=DEFAULT_FEEDBACK)
    parser.add_argument("--receipt", type=Path, default=None)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return _run_self_test()
    if not _is_loopback(args.host):
        print(f"error: refusing non-loopback bind host {args.host!r}", file=sys.stderr)
        return 2
    if args.work_dir is None:
        print("error: --work-dir is required unless --self-test is set", file=sys.stderr)
        return 2
    state = MockState(mode=args.mode, work_dir=args.work_dir, target_rel=args.target_file, expect_feedback=args.expect_feedback)
    server = http.server.ThreadingHTTPServer((args.host, args.port), make_handler(state))
    chosen_port = server.server_address[1]
    if args.port_file is not None:
        tmp = args.port_file.with_suffix(args.port_file.suffix + ".tmp")
        tmp.write_text(f"{chosen_port}\n", encoding="utf-8")
        os.replace(tmp, args.port_file)

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        if not stop_event.is_set():
            stop_event.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        receipt = state.receipt()
        if args.receipt is not None:
            args.receipt.parent.mkdir(parents=True, exist_ok=True)
            args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
