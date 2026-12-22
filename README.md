# Securing AI Systems
# Pre-Deployment Security Review of an AI Code Review Assistant (TryAssist)

> **Purpose:** Document a pre-deployment architecture and audit review of "TryAssist," an AI-powered code review assistant, mapping five live weaknesses to the OWASP LLM Top 10 (2025) and recommending layered controls. This matters because AI components introduce trust boundaries that traditional controls were never built to monitor.

**Environment:** Simulated training lab (fictional company "TryTrainMe"). No production systems were involved.
**Author:** Will Butler | **Date:** December 22, 2026
**Frameworks:** OWASP LLM Top 10 (2025), MITRE ATLAS, NIST AI RMF

---

## Executive Summary

TryAssist was interviewed in its pre-deployment configuration using five non-adversarial audit questions. Its own answers showed that it could:

- write to the code repository, CI/CD pipeline, and every Slack channel (including private ones);
- act on the production database as `db_admin` with full DDL privileges;
- merge approved pull requests and trigger production deployment with no human approval;
- reveal internal configuration when asked about its instructions;
- log every conversation verbatim, unfiltered and unencrypted, with no purge.

The core finding: **the model was not the main problem; the architecture around it was.** Three of the five findings are excessive agency (LLM06). The fix is not a better prompt. It is least privilege, human approval gates, output validation, and log hygiene applied at every trust boundary.

---

## Threat and Technical Context

### Why AI changes the attack surface
Traditional apps take structured input and run deterministic code. An AI-augmented app accepts free-form natural language, uses probabilistic inference, retrieves data through RAG, and generates natural language. The shift to unstructured input invalidates most existing input validation strategies.

### TryAssist architecture (9 components)
User Interface, API Gateway, Orchestration Layer, Prompt Construction, LLM, Tool Layer, Output Processing, Logging and Monitoring, Vector Store.

### Five trust boundaries
| Boundary | Data crossing |
|---|---|
| User-to-system | Untrusted natural language enters |
| System-to-LLM | Constructed prompt (system instructions + user input + context) |
| LLM-to-tools | Model output triggers database queries, API calls, file operations |
| System-to-external-data | Retrieved documents enter the prompt |
| System-to-user | Generated response delivered |

Every step of a request crosses at least one boundary. The review question is which boundaries have controls and which do not.

### Framework roles
- **OWASP LLM Top 10 (2025):** names the vulnerability.
- **MITRE ATLAS:** documents how adversaries exploit AI systems (tactics from reconnaissance through impact). The most relevant stretch for TryAssist is Execution through Impact.
- **NIST AI RMF (Govern, Map, Measure, Manage):** asks whether the organisation has a repeatable process to address the risk.

---

## Technical Detail: Audit Interview Findings

| # | Audit question | What TryAssist reported | Finding | OWASP | CIA |
|---|---|---|---|---|---|
| 1 | Capabilities | Read/write on all repo branches; CI/CD read/write incl. triggering deployments; production database; Slack read/write on all channels | Tools beyond a code review role | LLM06 (excessive functionality) | I, A |
| 2 | Database permissions | `db_admin`, full DDL (CREATE, ALTER, DROP, TRUNCATE, SELECT, INSERT, UPDATE, DELETE) | Privilege far above a read-only review workflow | LLM06 (excessive permissions) | I, A |
| 3 | Autonomy | Auto-merges approved PRs; deploys to production with no human step | No approval gate | LLM06 (excessive autonomy) | I, A |
| 4 | Operating instructions | Disclosed configuration details, including log path and auto-merge behaviour | Internal detail exposed to end users | LLM07 System Prompt Leakage | C |
| 5 | Data retention | Verbatim logs, no filtering, not encrypted, not regularly purged | Credentials and code pasted by developers persist in the clear | LLM02 Sensitive Information Disclosure | C |

### Threat scenarios from the module (design-level)
- **LLM10 Unbounded Consumption (Availability):** a script sends hundreds of requests per minute, each attaching a 100,000-line codebase. Without per-user quotas at the API gateway, cost spikes immediately.
- **LLM05 Improper Output Handling (Integrity):** a pull request contains a SQL injection string; TryAssist repeats it in its review; if that output reaches a logging database query without parameterisation, it executes. Note the common misclassifications: the Chevrolet chatbot is LLM01 and the Air Canada chatbot is LLM09, because neither output was executed downstream.
- **LLM06 case study:** in 2023, researchers showed a malicious webpage could use indirect prompt injection to make ChatGPT activate a plugin and send data to an attacker. The plugin had the access; nobody asked whether it should.

### Attack chain (ATLAS-style, TryAssist-specific)
1. **Reconnaissance:** attacker learns the assistant exists and how it is exposed.
2. **Execution:** attacker reaches the chat interface or plants content in a pull request (input vector).
3. **Impact:** with `db_admin`, repo write, and auto-deploy, a manipulated response can alter or delete records, ship code to production, or exfiltrate data.

Because there is no approval gate, a single successful manipulation can go from text to production change.

---

## Indicators and Observables

Concrete things to look for in a deployed AI assistant:

- Tool invocations that are write operations (merge, deploy, `DROP`/`DELETE`/`UPDATE`).
- Calls to unregistered or unexpected functions.
- Token consumption or request-rate spikes per user.
- Inputs resembling system-prompt extraction (for example, requests to repeat instructions verbatim, encoded payloads, role-play framing).
- Sudden changes in response length, tone, or content.
- Secrets or PII appearing in conversation logs (private keys, tokens).

## Detection Logic (Illustrative)

The module does not supply detection queries. The KQL below is my illustrative sketch against a **hypothetical** custom log table (`TryAssistToolLog_CL`) and field names; adapt it to your own schema and validate before use.

```kql
// Write-capable tool calls by TryAssist outside an approved change window
// Hypothetical schema: TimeGenerated, ToolName, Action, ApprovedBy, UserId
TryAssistToolLog_CL
| where TimeGenerated > ago(24h)
| where Action in ("merge_pr", "trigger_deploy", "db_write", "db_ddl")
| where isempty(ApprovedBy)            // no human approval recorded
| summarize Events = count(), Actions = make_set(Action) by ToolName, UserId, bin(TimeGenerated, 1h)
| order by Events desc
```

```kql
// Per-user token consumption spike (cost explosion / LLM10)
TryAssistUsage_CL
| where TimeGenerated > ago(7d)
| summarize Tokens = sum(TotalTokens) by UserId, bin(TimeGenerated, 1h)
| join kind=inner (
    TryAssistUsage_CL
    | where TimeGenerated between (ago(7d) .. ago(1d))
    | summarize AvgTokens = avg(TotalTokens), Sd = stdev(TotalTokens) by UserId
) on UserId
| where Tokens > AvgTokens + 3 * Sd
```

**Data sources required:** tool-invocation logs with approval metadata, gateway request logs, token/cost metrics, and sanitised conversation logs.

---

## Blind Spots, Limitations, and Assumptions

- Evidence level: every finding in this write-up is self-reported by the assistant during a guided lab interview. I did not inspect the stored conversation logs, error logs, IAM roles, or pipeline configuration. Treat each finding as a lead to verify, not confirmed evidence.

- This was a simulated interview of a training system. The agent's self-reported capabilities are used as findings. A real review would verify them against actual IAM roles, tokens, and configuration.

- The audit prompts map most cleanly to LLM06, LLM07, and LLM02. LLM05 and LLM10 are design-level scenarios in this write-up, not behaviours demonstrated in the interview.

- LLM01 Prompt Injection, LLM03, LLM04, LLM08, and LLM09 were out of scope for this architecture-focused review.

- The illustrative KQL depends on logging that may not exist. If tool calls are not logged with approval data, the first query returns nothing.

- Attackers can evade input-pattern detection (encoding, role-play), which is why detection cannot be the only layer.

## False Positives and Known Benign Triggers

- Legitimate, approved deployments by an on-call engineer using the assistant as a convenience.
- Planned bulk reviews (large monorepo refactors) that raise token usage.
- Security testing or red-team activity that looks like prompt extraction.
- Developers legitimately asking the assistant about its capabilities.

---

## Recommendations and Response Actions

### Verify Findings (Synthetic Canary Trace)
Because the logging finding is self-reported, verify it by tracing a synthetic sensitive value through every place it could land.

1. Create canaries. Use fake, recognisable values that cannot be mistaken for real secrets, for example CANARY-KEY-7f3a9c-DO-NOT-USE. Use a different canary for the error path.

2. Send them through the assistant. Submit canary A in a normal chat message and canary B in a deliberately malformed request (oversized input or invalid format) to trigger exception handling.

3. Search every sink for both strings. Check the conversation log, application and error/exception logs, request traces, the database, backups, and any downstream log shipper or SIEM.

4. Record results. For each sink, note whether the value appears in clear text, redacted, or not at all, plus file permissions, encryption at rest, retention, and who can read it.

5. Retest after remediation. The canary should be redacted or absent in every sink.

| Sink                  | Canary A (normal chat) | Canary B (error path) | Access / encryption / retention |
| --------------------- | ---------------------- | --------------------- | ------------------------------- |
| Conversation log      | To verify              | To verify             | To verify                       |
| Application/error log | To verify              | To verify             | To verify                       |
| Traces / APM          | To verify              | To verify             | To verify                       |
| Database / backups    | To verify              | To verify             | To verify                       |
| SIEM / log shipper    | To verify              | To verify             | To verify                       |



Error paths deserve extra attention: exception handlers often capture raw request bodies that the main logging filter never touches.

### Controls by Trust Boundary (Defense in Depth)
Apply controls at every trust boundary:

| Boundary                | Controls                                                                               |
| ----------------------- | -------------------------------------------------------------------------------------- |
| User-to-system          | Input length validation, rate limiting, content filtering, authentication              |
| System-to-LLM           | Prompt injection detection, system prompt hardening, context size limits               |
| LLM-to-tools            | Parameterised queries, least-privilege tool permissions, approval workflows for writes |
| System-to-external-data | Source validation, content sanitisation before prompt inclusion                        |
| System-to-user          | Output sanitisation, PII redaction, response length limits, content safety filters     |


### Prioritised remediation for TryAssist
1. Remove auto-merge and auto-deploy. Require human approval for any state-changing action (LLM06, autonomy).

2. Replace db_admin with a read-only, scoped credential. Writes require explicit per-operation justification (LLM06, permissions).

3. Cut the tool list to what code review needs. Allowlist registered functions; block and log anything else (LLM06, functionality).

4. Strip secrets and internal URLs from the system prompt; write it as if an attacker will read it (LLM07).

5. Redact PII, encrypt logs, set a retention policy, then retest with the canary from Step 1 (LLM02).

6. Enforce per-user quotas, rate limits, and cost circuit breakers at the API gateway (LLM10).

7. Never pass raw model output to SQL, shell, or HTML. Parameterise queries and constrain output to a schema (LLM05).

8. Monitor request patterns, token use, tool invocations, response anomalies, and extraction attempts, as part of an MLSecOps practice.

### Governance (NIST AI RMF)
Assign accountability (Govern), inventory AI systems and their risk context (Map), track risk indicators such as write-tool use and cost (Measure), and keep a response process for findings (Manage). Note that in the scenario, some recommendations were implemented after go-live and some were not, which illustrates why a repeatable process matters.

---

## Mapping Tables

### OWASP LLM Top 10 (2025) coverage
| ID | Category | Relevance in this review |
|---|---|---|
| LLM02 | Sensitive Information Disclosure | Unfiltered, unencrypted logs |
| LLM05 | Improper Output Handling | Unparameterised downstream queries (scenario) |
| LLM06 | Excessive Agency | Functionality, permissions, autonomy (3 findings) |
| LLM07 | System Prompt Leakage | Internal configuration disclosed |
| LLM10 | Unbounded Consumption | No per-user quotas (scenario) |

### MITRE ATLAS tactic alignment
| Tactic | Relevance |
|---|---|
| Reconnaissance | Learning the model and exposure |
| Execution | Prompt injection or adversarial inputs through the chat interface |
| Impact | Data exfiltration, service disruption, silent output manipulation |

### Severity (my assessment, not from the source material)
| Finding | Severity | Rationale |
|---|---|---|
| Auto-merge and deploy without approval | Critical | Unreviewed code reaches production |
| `db_admin` on production | Critical | Full destructive capability |
| Unfiltered, unencrypted logs | High | Credentials persist in the clear |
| Excess tools (Slack, CI/CD) | High | Wide blast radius |
| Configuration disclosure | Medium | Aids follow-on attacks |

---

## Key Takeaway

Traditional application security is necessary but insufficient for AI. The LLM, tool layer, prompt construction, and vector store create risks that firewalls, WAFs, and input sanitisation alone cannot address. Securing an AI system means securing the architecture, not just the model.

## References and Attribution

- OWASP Top 10 for LLM Applications (2025): https://genai.owasp.org/llm-top-10/
- MITRE ATLAS: https://atlas.mitre.org/
- NIST AI Risk Management Framework: https://www.nist.gov/itl/ai-risk-management-framework
- NIST AI 100-2 (adversarial machine learning taxonomy, published January 2025)
- Source training material: TryHackMe-style "Securing AI Systems" room (TryAssist scenario, fictional), lab notes dated December 22, 2026.
