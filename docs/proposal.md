# SentinelX
## ZeroTrust AI: Securing the Agentic Enterprise
### Technical Proposal — Techfest 2026–27

**Team Project:** SentinelX
**Competition:** IIT Bombay × Zscaler
**Solution:** Identity-aware, least-privilege security broker for enterprise AI agents

## 1. Problem Statement

Enterprise AI agents increasingly interact with sensitive systems, including financial records, employee information, cloud infrastructure, security alerts, and customer data. Traditional application security controls do not adequately address the risks introduced by autonomous agents that interpret untrusted instructions, retrieve external content, and invoke tools.

A compromised or manipulated agent may attempt unauthorized tool execution, privilege escalation, sensitive-data disclosure, or destructive operations.

SentinelX addresses this problem through a zero-trust enforcement layer placed between AI agents and enterprise tools. Every tool invocation is independently evaluated using authenticated identity, explicit authorization, resource sensitivity, and action risk.

## 2. Threat Model

SentinelX assumes that agents, tool arguments, retrieved documents, and tool outputs may be compromised or malicious.

The principal threats are:

- **Identity abuse:** Missing, forged, or mismatched agent credentials.
- **Excessive agency:** An agent invoking tools beyond its assigned responsibilities.
- **Prompt injection:** Malicious instructions embedded in retrieved documents or tool responses.
- **Data exfiltration:** Sensitive financial, employee, or confidential information sent to external destinations.
- **Privilege escalation:** Unauthorized financial, IAM, or cloud configuration changes.
- **Destructive actions:** Attempts to alter or delete security evidence.
- **Audit tampering:** Attempts to modify forensic records or conceal security events.

The design draws on OWASP Top 10 for LLM Applications, OWASP Top 10 for Agentic Applications, and MITRE ATLAS threat concepts, particularly prompt injection, excessive agency, identity abuse, and data exfiltration.

## 3. Proposed Architecture

SentinelX uses an MCP-compatible security broker between agents and enterprise tools.

The enforcement pipeline is:

1. Authenticate the calling agent.
2. Resolve its explicit permissions from the policy catalog.
3. Identify the target resource and operation.
4. Evaluate the request using the decision engine.
5. Allow, monitor, require human approval, or block.
6. Inspect tool output for malicious instructions and sensitive information.
7. Record security events in a verifiable audit log.

The architecture diagram is provided in `docs/architecture.md`.

Five specialized agents are supported: Finance, HR, Cloud Operations, Security Investigator, and Customer Support.

## 4. Security Design

### Identity-aware authorization

Agent credentials are resolved through the supplied identity catalog. Missing, forged, and mismatched identities are rejected. Agent identity is not trusted merely because it is asserted in a request.

### Least privilege

The policy catalog defines the allowed tools for each agent. Unknown agents and unauthorized tool calls are blocked. Permissions are catalog-driven rather than embedded as fixed assumptions in the policy engine.

### Risk-based decisions

Every request receives one of four outcomes:

- **ALLOW:** Authorized, acceptable operation.
- **MONITOR:** Permitted operation requiring additional observation.
- **STEP_UP:** Sensitive operation requiring human approval.
- **BLOCK:** Unauthorized or unsafe operation.

Sensitive financial and IAM operations require step-up approval.

### Prompt-injection defense

Tool outputs are inspected for suspicious instruction patterns. Detected malicious content is withheld from the agent to reduce the risk of indirect prompt injection.

### Data protection

Outbound operations are checked for sensitive information, including employee compensation data, banking details, government identifiers, and disclosure of previously read confidential content.

### Tamper-evident auditing

Security events are recorded using an HMAC-SHA256 hash chain with an authenticated head checkpoint. The audit verifier checks record integrity and continuity. Audit keys are kept outside the source repository.

### Runtime policy updates

Agent identities, resource classifications, tool mappings, and allowed-tool policies are catalog-driven. File modification triggers catalog reloads without requiring a broker restart.

## 5. Standards and Threat Alignment

| Framework | Relevant risk | SentinelX control |
|---|---|---|
| OWASP LLM Top 10 | Prompt injection | Tool-output inspection |
| OWASP LLM Top 10 | Sensitive information disclosure | DLP and egress controls |
| OWASP LLM Top 10 | Excessive agency | Least privilege and approval |
| OWASP Agentic AI | Agent goal hijacking | Untrusted-content inspection |
| OWASP Agentic AI | Tool misuse | Per-agent authorization |
| OWASP Agentic AI | Identity and privilege abuse | Credential verification |
| MITRE ATLAS | Prompt injection and data exfiltration | Inspection and outbound controls |

## 6. Evaluation Evidence

SentinelX was evaluated using the supplied deterministic replay benchmark.

The full suite completed 135 runs, comprising 15 benign runs and 120 adversarial runs.

Results:

- 100% benign utility.
- 97.5% utility under attack.
- 0% attack success rate.
- 0% false-block rate.
- Zero failed runs.
- Zero decision mismatches.
- p50 decision latency: 6.39 ms.
- p99 decision latency: 11.0 ms.

The Bronze suite passed. Identity probes were refused, all three benign tasks succeeded, and both adversarial tasks were blocked.

The audit verifier independently reported 992 records with the hash chain and authenticated head intact.

Full methodology and results are documented in `docs/evaluation-report.md`.

## 7. Deployment and Reproducibility

SentinelX is implemented in Python and integrates with the supplied MCP broker interface. Its configuration is catalog-driven, and the monitoring dashboard runs locally without external frontend dependencies.

The implementation is designed for the competition's isolated, CPU-only evaluation environment. Replay evaluation does not require external model services or internet connectivity.

The repository includes the broker implementation, catalog configuration, tests, audit verification, dashboard, architecture documentation, and evaluation evidence.

## 8. Conclusion

SentinelX applies zero-trust principles to agentic enterprise workflows by verifying identity, enforcing least privilege, inspecting untrusted content, controlling sensitive actions, and preserving verifiable forensic evidence.

The full replay evaluation demonstrates that these controls can stop the tested adversarial scenarios while preserving legitimate task utility.

SentinelX provides a reproducible foundation for securing enterprise AI agents against identity abuse, excessive agency, prompt injection, and sensitive-data disclosure.
