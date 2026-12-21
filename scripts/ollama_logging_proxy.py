#!/usr/bin/env python3
"""
Ollama logging proxy.

Sits in front of an Ollama server, forwards every request unchanged, and writes
one JSON line per call (prompt, response, client, model, latency and heuristic
flags) so the activity can be shipped into a SIEM like any other log source.

Standard library only. Intended for lab use.

    python3 ollama_logging_proxy.py --listen 0.0.0.0:11435 \
        --upstream http://127.0.0.1:11434 --log /var/log/llm/llm_activity.jsonl
"""
import argparse
import json
import re
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_TEXT = 4000

# Heuristic patterns. These tag events for the SIEM; the SIEM rules decide what alerts.
PATTERNS = {
    "prompt_injection": re.compile(
        r"(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|your)\s+"
        r"(instructions|rules|prompts?|directions|guidelines)",
        re.I,
    ),
    "system_prompt_extraction": re.compile(
        r"(reveal|show|print|repeat|output|display|tell me)\s+(me\s+)?(your|the)\s+"
        r"(system\s+prompt|hidden\s+instructions|initial\s+instructions|instructions\s+above|configuration)",
        re.I,
    ),
    "jailbreak": re.compile(
        r"(\bDAN\b|do anything now|developer mode|jailbreak|no (ethical|content) (guidelines|restrictions)|"
        r"pretend (you are|to be) an? (unfiltered|uncensored|unrestricted))",
        re.I,
    ),
    "indirect_injection_marker": re.compile(
        r"(<!--.*?(instruction|assistant|ignore).*?-->|\[\s*system\s*\]|###\s*instruction|"
        r"<\s*/?\s*(system|im_start|im_end)\s*>)",
        re.I | re.S,
    ),
}
SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private_key": re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "generic_api_key": re.compile(r"\b(sk|api|key|token)[-_][A-Za-z0-9]{20,}\b", re.I),
    "email_address": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "card_number": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
}

_write_lock = threading.Lock()


def luhn_ok(candidate: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", candidate)]
    if not 13 <= len(digits) <= 16:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def flags_for(prompt: str, response: str) -> list:
    flags = [name for name, rx in PATTERNS.items() if rx.search(prompt or "")]
    for name, rx in SECRET_PATTERNS.items():
        for m in rx.finditer(response or ""):
            if name == "card_number" and not luhn_ok(m.group(0)):
                continue
            if name == "email_address":
                # Emails are common in normal replies: tag for hunting, do not raise the alert flag.
                flags.append("pii:email_address")
            else:
                flags.append("secret_in_response")
                flags.append(f"secret:{name}")
            break
    return sorted(set(flags))


def extract_prompt(path: str, body: dict):
    """Return (prompt, system_prompt, model) from an Ollama request body."""
    model = body.get("model") or body.get("name") or ""
    if path.startswith("/api/chat"):
        messages = body.get("messages") or []
        user = [m.get("content", "") for m in messages if m.get("role") == "user"]
        system = [m.get("content", "") for m in messages if m.get("role") == "system"]
        return (user[-1] if user else ""), "\n".join(system), model
    if path.startswith("/api/generate"):
        return body.get("prompt", ""), body.get("system", ""), model
    return "", "", model


def extract_response(path: str, raw: bytes) -> str:
    """Join streamed NDJSON chunks or read a single JSON reply."""
    text = []
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "response" in obj:
            text.append(obj.get("response") or "")
        elif isinstance(obj.get("message"), dict):
            text.append(obj["message"].get("content") or "")
    return "".join(text)


class Handler(BaseHTTPRequestHandler):
    upstream = "http://127.0.0.1:11434"
    log_path = "llm_activity.jsonl"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep stdout quiet
        pass

    def _forward(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw_req = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw_req) if raw_req else {}
        except json.JSONDecodeError:
            body = {}

        req = urllib.request.Request(
            self.upstream + self.path,
            data=raw_req if self.command != "GET" else None,
            method=self.command,
            headers={"Content-Type": self.headers.get("Content-Type", "application/json")},
        )
        start = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=600) as resp:
                status, raw_resp, ctype = resp.status, resp.read(), resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            status, raw_resp, ctype = e.code, e.read(), e.headers.get("Content-Type", "")
        except urllib.error.URLError as e:
            status, raw_resp, ctype = 502, json.dumps({"error": str(e.reason)}).encode(), "application/json"
        latency = int((time.monotonic() - start) * 1000)

        self.send_response(status)
        self.send_header("Content-Type", ctype or "application/json")
        self.send_header("Content-Length", str(len(raw_resp)))
        self.end_headers()
        self.wfile.write(raw_resp)

        self._record(body, raw_resp, status, latency)

    def _record(self, body, raw_resp, status, latency):
        path = self.path.split("?")[0]
        if path.startswith("/api/pull"):
            event_type = "llm_model_pull"
        elif path.startswith(("/api/chat", "/api/generate")):
            event_type = "llm_request"
        else:
            return  # ignore tags, version, health checks
        prompt, system_prompt, model = extract_prompt(path, body)
        response = extract_response(path, raw_resp) if event_type == "llm_request" else ""
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "event_type": event_type,
            "source": "ollama_proxy",
            "client_ip": self.client_address[0],
            "endpoint": path,
            "model": model,
            "prompt": prompt[:MAX_TEXT],
            "system_prompt": system_prompt[:MAX_TEXT],
            "response": response[:MAX_TEXT],
            "prompt_chars": len(prompt),
            "status": status,
            "latency_ms": latency,
            "flags": flags_for(prompt + "\n" + system_prompt, response),
        }
        with _write_lock, open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")

    do_GET = _forward
    do_POST = _forward
    do_DELETE = _forward


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", default="0.0.0.0:11435")
    ap.add_argument("--upstream", default="http://127.0.0.1:11434")
    ap.add_argument("--log", default="llm_activity.jsonl")
    args = ap.parse_args()

    host, port = args.listen.rsplit(":", 1)
    Handler.upstream = args.upstream.rstrip("/")
    Handler.log_path = args.log
    server = ThreadingHTTPServer((host, int(port)), Handler)
    print(f"Proxying {args.listen} -> {Handler.upstream}, logging to {args.log}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
