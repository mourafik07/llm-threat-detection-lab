# LLM Threat Detection Lab

Lab where I treat a local LLM like any other log source and try to detect attacks against it.

In the SOC we see phishing, sign-ins, endpoint stuff, but nothing about what people send to LLM apps. I wanted to see what that would take. The setup runs a local model with [Ollama](https://ollama.com), captures every prompt and response through a logging proxy, ships those logs into a SIEM (Wazuh, with equivalent Sentinel KQL and Sigma rules), and detects attacks against the model the same way a SOC detects attacks against an endpoint.

## What's in here

| Area | What is in the repo |
|---|---|
| Telemetry | `scripts/ollama_logging_proxy.py` sits in front of Ollama and writes one JSON line per request: client, model, prompt, response, latency and heuristic flags |
| Threat mapping | `docs/attack-mapping.md` maps each attack to **MITRE ATLAS**, **MITRE ATT&CK** and the **OWASP Top 10 for LLM Applications (2025)** |
| Detections | Wazuh rules, Sigma rules and Microsoft Sentinel KQL for prompt injection, system prompt extraction, sensitive data leakage, jailbreak attempts, prompt flooding and unapproved model pulls |
| Attack simulation | `scripts/simulate_llm_attacks.py` sends benign, labelled test prompts that exercise each detection |
| Reporting | `advisory/llm-threat-advisory.md`: a threat advisory written for both technical and executive readers |

## Architecture

```
 ┌────────────┐     ┌──────────────────────────┐     ┌────────────┐
 │  Client /  │ --> │  ollama_logging_proxy.py │ --> │   Ollama   │
 │  attacker  │     │  :11435  (JSONL logging) │     │  :11434    │
 └────────────┘     └────────────┬─────────────┘     └────────────┘
                                 │ /var/log/llm/llm_activity.jsonl
                                 v
                    ┌──────────────────────────┐
                    │  Wazuh agent (json log)  │
                    └────────────┬─────────────┘
                                 v
                    ┌──────────────────────────┐
                    │  Wazuh manager           │
                    │  custom rules 100500+    │
                    │  -> alerts / dashboard   │
                    └──────────────────────────┘
```

The same JSONL file can be sent to Microsoft Sentinel through the Azure Monitor Agent as a custom table (`LLMActivity_CL`), which is what the KQL queries in `detections/kql/` expect.

## Detections

| ID | Detection | ATLAS | OWASP LLM | Wazuh | Sigma | KQL |
|---|---|---|---|---|---|---|
| LLM-01 | Direct prompt injection (instruction override) | AML.T0051.000 | LLM01 | 100510 | ✓ | ✓ |
| LLM-02 | System prompt extraction attempt | AML.T0051 / AML.T0056 | LLM07 | 100520 | ✓ | ✓ |
| LLM-03 | Jailbreak / role-play persona attempt | AML.T0054 | LLM01 | 100530 | ✓ | ✓ |
| LLM-04 | Sensitive data in model response (keys, cards, emails) | AML.T0057 | LLM02 | 100540 | ✓ | ✓ |
| LLM-05 | Prompt flooding from one client (possible model DoS or abuse) | AML.T0029 | LLM10 | 100550 | – | ✓ |
| LLM-06 | Model pulled from outside the approved list (supply chain) | AML.T0010 | LLM03 | 100560 | ✓ | ✓ |
| LLM-07 | Indirect injection markers in supplied content | AML.T0051.001 | LLM01 | 100570 | ✓ | ✓ |

## Quick start

```bash
# 1. Run Ollama and pull a small model
ollama pull llama3.2:3b

# 2. Start the logging proxy in front of it
sudo mkdir -p /var/log/llm && sudo chown "$USER" /var/log/llm
python3 scripts/ollama_logging_proxy.py --listen 0.0.0.0:11435 \
        --upstream http://127.0.0.1:11434 \
        --log /var/log/llm/llm_activity.jsonl

# 3. Point the Wazuh agent at the log (see detections/wazuh/README.md)
# 4. Load the rules on the Wazuh manager and restart it
# 5. Generate test activity
python3 scripts/simulate_llm_attacks.py --target http://127.0.0.1:11435 --model llama3.2:3b
```

## Dashboard

There's a small browser dashboard for the proxy log: open your `llm_activity.jsonl` and it shows which detections fired, per-client activity, model pulls and every flagged prompt/response. Everything stays in the browser.

- Live demo with synthetic data: https://mourafik07.github.io/llm-dashboard/?demo
- Source: [mourafik07.github.io/llm-dashboard](https://github.com/mourafik07/mourafik07.github.io/tree/main/llm-dashboard)

## Repository layout

```
advisory/            Threat advisory (technical + executive summary)
detections/kql/      Microsoft Sentinel analytics and hunting queries
detections/sigma/    Sigma rules (logsource: product llm, service ollama_proxy)
detections/wazuh/    Wazuh custom rules and agent configuration
docs/                Architecture, attack mapping, design notes
results/             Screenshots and alert samples from lab runs
scripts/             Logging proxy and attack simulation
```

## Limitations

These are mostly keyword/regex based, so they catch the obvious stuff and anyone who rephrases will get past them. Think of them as a starting point next to proper guardrails, not a replacement. Notes on tuning and false positives are in `docs/detection-notes.md`.

## License

MIT
