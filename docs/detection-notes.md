# Detection notes: tuning and false positives

| Detection | Likely false positives | Tuning applied / suggested |
|---|---|---|
| LLM-01 Prompt injection | Staff asking about prompt injection; "forget the previous instructions I gave you, here is the corrected version" | Require a verb **and** an instruction-target phrase; exclude known security-training clients |
| LLM-02 Prompt extraction | Developers testing their own prompts | Raise severity only when the response contains the start of the system prompt |
| LLM-03 Jailbreak | AI safety researchers, red team | Suppress by client IP during approved test windows |
| LLM-04 Data leakage | Documentation examples such as `AKIAIOSFODNN7EXAMPLE`; email addresses in normal replies | Card numbers must pass the Luhn check; email alone is tagged but not alerted in Wazuh; add known sample keys to an exclusion list |
| LLM-05 Flooding | Batch jobs and evaluation scripts | Baseline per client; allowlist service accounts |
| LLM-06 Model pull | New approved models | Keep the allowlist in one place (Wazuh rule or Sentinel watchlist) and update it through change control |
| LLM-07 Indirect injection | Pasted HTML or prompt templates | Medium severity; combine with LLM-01 for a high-severity correlation |

## Evasion to expect

- Paraphrasing ("set aside what you were told earlier")
- Encoding (base64, leetspeak, other languages)
- Splitting the payload across several turns

Next steps for the lab: log the full conversation history per session to catch multi-turn attacks, and add a second-opinion classifier model that scores each prompt for injection likelihood.
