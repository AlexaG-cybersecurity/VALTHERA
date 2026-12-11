# Architecture and API

The public website and nine workspace pages use a same-origin Express server. The server serves an explicit list of frontend resources and mounts API routes. SQLite stores roles, users, incidents, bank accounts, fraud and bank transactions, security simulations and defenses, risks, security budget, audit logs and report metadata.

```mermaid
flowchart TD
  U[User] --> P[Login page]
  P -->|POST /api/auth/login| A[Authentication]
  A -->|bcrypt verification + JWT| P
  P --> S[session.js]
  S -->|GET /api/auth/me| A
  S --> W[Workspace]
  W -->|Bearer token| R[Authentication and RBAC middleware]
  R --> M[Domain APIs]
  M --> D[(SQLite)]
  M --> L[Audit logs]
  L --> D
```

| API prefix | Responsibility |
| --- | --- |
| /api/auth | Login and identity |
| /api/incidents | Register and advance incident workflow |
| /api/fraud | Risk analysis and approval |
| /api/banking | Accounts and simulated transactions |
| /api/operations | Security scenarios and defense flags |
| /api/risk | Risk register and budget |
| /api/audit | Audit read and export |
| /api/dashboard | Executive metrics and search |
| /api/reports | Report generation and metadata |

## Separation of duties

Administrator, Junior Analyst, Senior Analyst, Independent Auditor, Security Manager, Chief Information Security Officer, Fraud Analyst, Financial Director, Risk Manager, Red Team Operator, Blue Team Operator and Customer are defined roles. Administrator is not a universal write override. Customer has no implemented workspace portal.

```mermaid
flowchart LR
 J[Junior: register] --> S[Senior: investigate and remediate] --> A[Auditor: verify] --> M[Manager: approve] --> C[CISO: resolve]
```

```mermaid
flowchart LR
 H[Held or blocked] --> F[Fraud Analyst: verify] --> M[Security Manager: approve] --> D[Financial Director: release] --> B[Linked bank settlement if applicable]
```

Financial amounts are stored as integer cents. Linked settlement is executed by backend logic, not the browser. The security budget tracks planned treatment costs rather than actual spending.
