
<div align="center">

# V A L T H E R A

### Power. Precision. Protection.

Cybersecurity · Financial Intelligence · Enterprise Risk Management

![Node.js](https://img.shields.io/badge/Node.js-Backend-339933)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57)
![Security](https://img.shields.io/badge/Security-JWT%20%26%20RBAC-801D32)
![Tests](https://img.shields.io/badge/Tests-170%20Passed-238636)
![Deployment](https://img.shields.io/badge/Deployment-Railway-17151F)

[Explore Live Platform](https://valthera-production.up.railway.app)

</div>

---

## Project Overview

VALTHERA is an educational full-stack cybersecurity and financial intelligence platform designed to simulate enterprise security operations and financial risk management.

## Core Modules

| Module | Functionality |
|---|---|
| Dashboard | Executive security intelligence |
| Incidents | Incident lifecycle management |
| Fraud Detection | Transaction risk assessment |
| Financial Analytics | Financial exposure analysis |
| Audit Logs | Centralized activity monitoring |
| Digital Banking | Simulated financial operations |
| Red & Blue Team | Controlled security simulations |
| Risk Management | Enterprise risk assessment |
| Reports & Export | Management reporting |

## System Architecture

```mermaid
flowchart TD
    A[Web Browser] --> B[HTTPS - Railway]
    B --> C[Node.js / Express]
    C --> D[JWT Authentication]
    D --> E[Role-Based Access Control]
    E --> F[REST API Modules]
    F --> G[SQLite Database]
    G --> H[Persistent Cloud Volume]
```

## Security & Testing

- JWT-based authentication
- Role-based access control
- Password hashing with bcrypt
- Centralized audit logging
- Parameterized database queries
- API rate limiting
- Restricted portfolio viewer access

### Automated Test Results

170 passed / 0 failed

The automated test suite primarily verifies read-access permissions, role identity, API protection and database integrity. It does not constitute a complete penetration test.

## Disclaimer

VALTHERA is an educational portfolio project. All financial records, customer identities and security scenarios are fictional. No real banking transactions or external cyberattacks are performed.

## Author

Alexandra Georgieva
# VALTHERA

**Power. Precision. Protection.**

An educational cybersecurity and financial intelligence platform integrating incident response, fraud investigation, simulated banking and enterprise risk governance in a unified workspace.

## Project overview

VALTHERA demonstrates full-stack development, role-based access control, security operations, financial risk analysis and auditability. All customers, financial records and adversary scenarios are fictional. No real banking transactions or external attacks are performed.

## Modules

| Module | Purpose |
| --- | --- |
| Executive Dashboard | Consolidated operational metrics and search |
| Incident Management | Role-separated investigation and approval workflow |
| Fraud Detection | Server-side rule-based risk scoring and release approvals |
| Financial Analytics | Transaction exposure and risk distribution |
| Digital Banking | Simulated accounts, deposits, withdrawals and transfers |
| Red / Blue Team | Isolated scenario and defense-state simulation |
| Risk Management | Inherent/residual risk, treatment and planned budget |
| Audit Logs | Centralized activity and access-denial records |
| Reports & Export | Executive, security, financial, fraud, risk and audit reports |

## Architecture

```mermaid
flowchart LR
  B[Browser: HTML CSS JavaScript] -->|Same-origin HTTP / JSON| E[Express API]
  E --> A[JWT authentication]
  A --> R[Role-based authorization]
  R --> M[Domain routes and services]
  M --> D[(SQLite)]
  M --> L[Audit service]
  L --> D
  E -->|Allowlisted static resources| B
```

## Technology

JavaScript, Node.js (tested on v26.13.1), Express, SQLite via node:sqlite, bcryptjs, JSON Web Tokens, Helmet, express-rate-limit, HTML and CSS.

## Local setup

Install Node.js with built-in `node:sqlite` support (the recorded environment used v26.13.1). From the repository root, in PowerShell:

```powershell
cd backend
npm.cmd ci
node -e "const fs=require('node:fs');const crypto=require('node:crypto');fs.writeFileSync('.env','PORT=3000\nJWT_EXPIRES_IN=30m\nJWT_SECRET='+crypto.randomBytes(64).toString('hex')+'\n',{flag:'wx'})"
node services/create-user.js
node services/create-roles.js
node server.js
```

If `.env` already exists, do not overwrite it. Save generated demo passwords privately; never commit them. Open http://127.0.0.1:3000/login.html and sign in using a generated demo account. The application initializes a new database; historical screenshots show a populated local test environment, not the initial empty installation. On non-Windows systems use `npm ci` instead of `npm.cmd ci`.

## Verification

A local run on 11 December 2026 reported **170 passed, 0 failed** automated checks. The suite covered read authorization, role identity, SQLite integrity, selected ledger invariants, static routes and syntax. It generated local test JWTs rather than exercising password login for every account. This is not a comprehensive security audit. A simulated EUR 30,000 transfer was manually verified through the approval workflow and completed settlement.

## Documentation

- [Architecture and API](docs/ARCHITECTURE.md)
- [Security and limitations](docs/SECURITY.md)
- [Test evidence and screenshot guide](docs/TESTING.md)

## Status

Local portfolio prototype. Public HTTPS deployment is a separate pending milestone. Customer portal, real MFA, full legacy data migration, server-side logout revocation and comprehensive write-path/mobile testing are not complete. Do not deploy as a real financial service.
## Platform Preview

Screenshots from the deployed synthetic demo and earlier local verification. All financial records are fictional.

### Executive Dashboard (cloud demo)

![Executive Dashboard (cloud demo)](docs/screenshots/dashboard.png)

### Incident Management (local test)

![Incident Management (local test)](docs/screenshots/incidents.png)

### Fraud Detection (local test)

![Fraud Detection (local test)](docs/screenshots/fraud.png)

### Financial Analytics (local test)

![Financial Analytics (local test)](docs/screenshots/analytics.png)

### Audit Logs (local test)

![Audit Logs (local test)](docs/screenshots/audit.png)

### Digital Banking (local test)

![Digital Banking (local test)](docs/screenshots/banking.png)

### Red & Blue Team (local test)

![Red & Blue Team (local test)](docs/screenshots/operations.png)

### Enterprise Risk Management (local test)

![Enterprise Risk Management (local test)](docs/screenshots/risk.png)

### Reports & Export (local test)

![Reports & Export (local test)](docs/screenshots/reports.png)

### Automated checks (local test)

![Automated checks (local test)](docs/screenshots/testing.png)


