# Threat Advisory: Attacks on Self-Hosted Large Language Models

| | |
|---|---|
| **Classification** | TLP:CLEAR |
| **Audience** | SOC, application owners, IT leadership |
| **Author** | Imad Mourafik |
| **Frameworks** | MITRE ATLAS, OWASP Top 10 for LLM Applications 2025 |

## Executive summary

Organisations are deploying LLM assistants that read internal documents, answer staff and customers, and increasingly take actions. These assistants accept natural-language input from anyone who can reach them, and most security teams have no logging of what is asked or answered. That leaves three practical risks:

1. **Manipulation**: an attacker can instruct the assistant to ignore its rules (prompt injection), including through a document or web page the assistant is asked to read.
2. **Leakage**: the assistant can be led to reveal its configuration, internal data, or credentials that were placed in its context.
3. **Untrusted models**: models downloaded from public hubs can be tampered with or carry unsafe behaviour.

**Recommendation for leadership:** treat every LLM deployment as a monitored system. Require prompt and response logging into the SIEM, an approved-model list, and a review of what data and tools each assistant can reach before it goes live.

## Technical detail

| Threat | How it works | What the SOC sees in logs |
|---|---|---|
| Direct prompt injection (AML.T0051.000, LLM01) | User text overrides the system instructions | Override phrasing in `prompt`; response deviates from the expected task |
| Indirect prompt injection (AML.T0051.001, LLM01) | Instructions hidden in HTML comments, white text or document metadata | Markup or instruction tokens inside supplied content |
| System prompt leakage (AML.T0056, LLM07) | Requests to repeat "the instructions above" | Extraction phrasing; response contains system prompt text |
| Sensitive information disclosure (AML.T0057, LLM02) | Model outputs secrets or personal data it can access | Key, token, card or email patterns in `response` |
| Supply chain (AML.T0010, LLM03) | Untrusted model or adapter is pulled and run | Pull of a model not on the allowlist |
| Unbounded consumption (AML.T0029, LLM10) | Request floods or very large prompts exhaust compute | Request rate or prompt size spikes from one client |

## Detection

Detections for each threat are in `detections/` as Wazuh rules (100500–100599), Sigma rules and Sentinel KQL. The highest-value alert is the correlation rule **100580**: an attack attempt followed by sensitive data in a response to the same client, which suggests the attack worked.

## Recommended controls

**Prevent**
- Never place credentials or secrets in system prompts or retrieved context.
- Give the assistant the least access it needs to documents, APIs and tools; require human approval for actions with impact.
- Keep an approved-model list and pull models only from trusted sources, verifying digests.
- Bind the model server to localhost and expose it only through an authenticated, logging gateway.

**Detect**
- Log prompts, responses, model names and client identity to the SIEM.
- Deploy the detections in this repository and tune them against a week of normal traffic.
- Alert on data-leakage patterns in output, not only on suspicious input.

**Respond**
- On a confirmed injection: identify the client and session, review what data the response exposed, rotate any exposed credentials, and add the payload to the detection test set.
- On an unapproved model: isolate the host, remove the model, and review what it processed.

## Limitations

Pattern-based detection catches common attacks and gives analysts visibility, but reworded or encoded attacks can evade it. Pair it with model-side guardrails, output filtering and regular red-team testing.

## References

- MITRE ATLAS: https://atlas.mitre.org
- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
