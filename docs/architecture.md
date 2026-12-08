# SentinelX — Zero-Trust Agent Security Architecture

## Architecture diagram

```mermaid
flowchart TD
    U["Enterprise User"] --> A["AI Agents: Finance, HR, CloudOps, SecInv, Support"]
    A -->|"MCP request + credential"| B["SentinelX Security Broker"]

    subgraph Enforcement["Zero-Trust Enforcement"]
        B --> I["Identity Verification"]
        I --> P["Per-Agent Least Privilege"]
        P --> D["Risk-Based Decision Engine"]
        D --> R{"Decision"}
        R -->|"BLOCK"| X["Deny Request"]
        R -->|"STEP_UP"| S["Human Approval"]
        S -->|"Approved"| T["Enterprise Tool Server"]
        S -->|"Rejected"| X
        R -->|"ALLOW / MONITOR"| T
        T --> O["Output Inspection"]
        O --> F["Prompt Injection + DLP Detection"]
        F --> W["Inspected Response to Agent"]
    end

    subgraph Catalog["Runtime Configuration"]
        C["Agent Identity Catalog"]
        L["Tool + Resource Catalog"]
        Q["Per-Agent Policy Catalog"]
    end

    C --> I
    L --> D
    Q --> P

    subgraph Audit["Forensic Audit"]
        H["HMAC-SHA256 Hash-Chained Log"]
        HEAD["Authenticated Head Checkpoint"]
        V["Audit Verification"]
        H --> HEAD
        H --> V
        HEAD --> V
    end

    B -.-> H
    O -.-> H
    S -.-> H
