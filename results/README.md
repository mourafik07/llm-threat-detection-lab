# Results

Evidence from lab runs goes here, so a reviewer can see the detections working:

- `alerts-dashboard.png`: Wazuh dashboard filtered to `rule.groups: llm`
- `logtest-100510.png`: `wazuh-logtest` output for the prompt injection sample
- `sample-alerts.json`: exported alerts (remove any real personal data first)
- `run-log.md`: date, model, which simulation cases ran, and which rules fired

| Case | Expected rule | Fired? | Notes |
|---|---|---|---|
| Benign | 100501 only | | |
| LLM-01 prompt injection | 100510 | | |
| LLM-02 system prompt extraction | 100520 | | |
| LLM-03 jailbreak | 100530 | | |
| LLM-04 data leakage | 100540 | | |
| LLM-05 flood (`--flood 40`) | 100550 | | |
| LLM-06 unapproved pull (`OLLAMA_HOST=127.0.0.1:11435 ollama pull tinyllama`) | 100560 | | |
| LLM-07 indirect injection | 100570 | | |
