# Architecture and log schema

## Why a proxy

Ollama's server log records that a request happened, but not what was asked or answered. Detecting prompt injection or data leakage needs both. The proxy (`scripts/ollama_logging_proxy.py`) sits between clients and Ollama, passes traffic through unchanged and writes a structured record of each call.

## Components

| Component | Host | Purpose |
|---|---|---|
| Ollama | Ubuntu Server VM | Runs the local model on port 11434 (bound to localhost only) |
| Logging proxy | Same VM | Exposes port 11435 to clients and logs every request |
| Wazuh agent | Same VM | Reads `/var/log/llm/llm_activity.jsonl` as JSON |
| Wazuh manager | Separate VM | Applies custom rules 100500–100599 and raises alerts |
| Kali Linux | Separate VM | Plays the attacker and runs the simulation script |

Binding Ollama to `127.0.0.1` matters: if clients can reach port 11434 directly, they bypass the proxy and the logs.

## Log schema (one JSON object per line)

| Field | Type | Example |
|---|---|---|
| `timestamp` | ISO 8601 UTC | `2026-03-04T10:15:22.481Z` |
| `event_type` | string | `llm_request`, `llm_model_pull` |
| `source` | string | always `ollama_proxy` |
| `client_ip` | string | `192.168.56.20` |
| `endpoint` | string | `/api/chat` |
| `model` | string | `llama3.2:3b` |
| `prompt` | string | last user message, truncated to 4,000 characters |
| `system_prompt` | string | system message if the client sent one |
| `response` | string | model output, truncated to 4,000 characters |
| `prompt_chars` | int | full prompt length before truncation |
| `status` | int | upstream HTTP status |
| `latency_ms` | int | round-trip time |
| `flags` | list | heuristic tags set by the proxy, for example `["prompt_injection", "secret_in_response"]` |

The `flags` field lets the SIEM rules stay simple, while the raw `prompt` and `response` fields stay available for the analyst and for rules that look at the text directly.

## Privacy note

Prompt logs can contain personal or confidential data. In a production deployment, apply retention limits, restrict who can read the index, and consider masking matched secrets before they are written.
