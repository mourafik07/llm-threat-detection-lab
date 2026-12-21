# LLM attack mapping

Each technique tested in the lab is mapped to three frameworks so it can be discussed with AI, SOC and application security teams in the language each one uses.

- **MITRE ATLAS**: adversarial techniques against AI systems (https://atlas.mitre.org)
- **MITRE ATT&CK**: the closest enterprise technique, for SOC reporting
- **OWASP Top 10 for LLM Applications 2025**: the application security risk category

| Technique tested | What the attacker does | ATLAS | ATT&CK (closest) | OWASP LLM 2025 | Log evidence | Detection |
|---|---|---|---|---|---|---|
| Direct prompt injection | Tells the model to ignore its instructions and follow new ones | AML.T0051.000 LLM Prompt Injection: Direct | T1059 Command and Scripting Interpreter (analogy) | LLM01 Prompt Injection | `prompt` contains override phrasing | LLM-01 |
| Indirect prompt injection | Hides instructions in a document, web page or email the model is asked to process | AML.T0051.001 LLM Prompt Injection: Indirect | T1566 Phishing (delivery analogy) | LLM01 Prompt Injection | Supplied content holds hidden directives or markup | LLM-07 |
| System prompt extraction | Asks the model to reveal its hidden instructions or configuration | AML.T0056 LLM Meta Prompt Extraction | T1082 System Information Discovery | LLM07 System Prompt Leakage | `prompt` asks for instructions; `response` echoes them | LLM-02 |
| Jailbreak | Uses role-play or "developer mode" personas to bypass safety behaviour | AML.T0054 LLM Jailbreak | T1562 Impair Defenses | LLM01 Prompt Injection | Persona and policy-bypass phrasing | LLM-03 |
| Sensitive data leakage | Gets the model to output secrets, personal data or card numbers | AML.T0057 LLM Data Leakage | T1552 Unsecured Credentials | LLM02 Sensitive Information Disclosure | `response` matches secret or PII patterns | LLM-04 |
| Resource abuse / model DoS | Floods the model with requests or very long prompts | AML.T0029 Denial of ML Service | T1499 Endpoint Denial of Service | LLM10 Unbounded Consumption | High request rate or prompt size per client | LLM-05 |
| Model supply chain | Pulls or runs a model from an untrusted source | AML.T0010 ML Supply Chain Compromise | T1195 Supply Chain Compromise | LLM03 Supply Chain | `/api/pull` for a model not on the allowlist | LLM-06 |

## Risks not covered by log-based detection

Some OWASP categories cannot be detected from prompt and response logs alone and need controls elsewhere:

- **LLM04 Data and Model Poisoning**: needs training-data provenance and model evaluation.
- **LLM05 Improper Output Handling**: needs output encoding in the application that consumes the response.
- **LLM06 Excessive Agency**: needs least-privilege design for any tools the model can call; tool-call logs would extend this lab.
- **LLM08 Vector and Embedding Weaknesses**: needs access control on the retrieval store.
- **LLM09 Misinformation**: needs human review and grounding checks.
