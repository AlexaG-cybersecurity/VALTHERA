# Security and limitations

Implemented controls include bcrypt password hashing, signed expiring JWTs, password-change session invalidation, backend role authorization, parameterized SQLite queries, request limits, Helmet headers and audit records. Frontend navigation restrictions are usability controls, not security boundaries.

The local test suite uses the private signing secret and password-hash-derived version claims to produce short-lived test tokens. Never expose the signing secret or run privileged testing against someone else's deployment. Password reset and account creation tools print generated credentials; keep terminal output private.

Known limitations: bearer tokens in sessionStorage are accessible to same-origin JavaScript; logout only clears the browser session; audit records are not a tamper-proof external log; real MFA and customer identity verification are not implemented; simulations are rule-based rather than actual attacks; public report classification does not itself guarantee redaction. Legacy migration and some write-path/mobile tests remain incomplete.

Before internet deployment: configure HTTPS and proxy behavior, persistent storage, safe secret management, browser session protection, rate-limit behavior, authorization tests for mutations, demo isolation, dependency review and backups. Never publish privileged credentials, live SQLite files, private screenshots, exports or environment files.

Report vulnerabilities privately to the repository owner; avoid including credentials in public issues.
