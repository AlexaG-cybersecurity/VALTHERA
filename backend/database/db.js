
const { DatabaseSync } = require("node:sqlite");
const path = require("node:path");

const db = new DatabaseSync(
    process.env.DB_PATH || path.join(__dirname, "valthera.db")
);

db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;

    CREATE TABLE IF NOT EXISTS roles (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE
    );

    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role_id INTEGER NOT NULL,
        active INTEGER NOT NULL DEFAULT 1
            CHECK(active IN (0, 1)),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (role_id) REFERENCES roles(id)
    );

    CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reference TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL
            CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        department TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Registered',
        created_by INTEGER,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT,
        FOREIGN KEY (created_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS bank_accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reference TEXT NOT NULL UNIQUE,
        customer_name TEXT NOT NULL,
        iban TEXT NOT NULL UNIQUE,
        account_type TEXT NOT NULL,
        balance_cents INTEGER NOT NULL DEFAULT 0
            CHECK(balance_cents >= 0),
        status TEXT NOT NULL DEFAULT 'ACTIVE'
            CHECK(status IN ('ACTIVE', 'BLOCKED')),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS fraud_transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reference TEXT NOT NULL UNIQUE,
        customer_reference TEXT NOT NULL,
        amount_cents INTEGER NOT NULL
            CHECK(amount_cents > 0),
        transaction_type TEXT NOT NULL,
        risk_score INTEGER NOT NULL
            CHECK(risk_score BETWEEN 0 AND 100),
        risk_level TEXT NOT NULL
            CHECK(risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        status TEXT NOT NULL,
        risk_indicators TEXT NOT NULL DEFAULT '[]',
        verification_stage INTEGER NOT NULL DEFAULT 0
            CHECK(verification_stage BETWEEN 0 AND 5),
        incident_id INTEGER,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (incident_id) REFERENCES incidents(id)
    );

    CREATE TABLE IF NOT EXISTS bank_transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reference TEXT NOT NULL UNIQUE,
        source_account INTEGER,
        destination_account INTEGER,
        operation_type TEXT NOT NULL,
        amount_cents INTEGER NOT NULL
            CHECK(amount_cents > 0),
        status TEXT NOT NULL,
        fraud_transaction_id INTEGER UNIQUE,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (source_account) REFERENCES bank_accounts(id),
        FOREIGN KEY (destination_account) REFERENCES bank_accounts(id),
        FOREIGN KEY (fraud_transaction_id)
            REFERENCES fraud_transactions(id)
    );

    CREATE TABLE IF NOT EXISTS security_simulations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reference TEXT NOT NULL UNIQUE,
        scenario TEXT NOT NULL,
        target TEXT NOT NULL,
        severity TEXT NOT NULL,
        result TEXT NOT NULL
            CHECK(result IN ('MITIGATED', 'DETECTED', 'UNDETECTED')),
        incident_id INTEGER,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (incident_id) REFERENCES incidents(id)
    );

    CREATE TABLE IF NOT EXISTS risks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reference TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        owner TEXT NOT NULL,
        description TEXT NOT NULL,
        likelihood INTEGER NOT NULL
            CHECK(likelihood BETWEEN 1 AND 5),
        impact INTEGER NOT NULL
            CHECK(impact BETWEEN 1 AND 5),
        residual_likelihood INTEGER NOT NULL
            CHECK(residual_likelihood BETWEEN 1 AND 5),
        residual_impact INTEGER NOT NULL
            CHECK(residual_impact BETWEEN 1 AND 5),
        treatment TEXT NOT NULL,
        strategy TEXT NOT NULL,
        cost_cents INTEGER NOT NULL DEFAULT 0
            CHECK(cost_cents >= 0),
        status TEXT NOT NULL DEFAULT 'OPEN'
            CHECK(status IN (
                'OPEN',
                'UNDER TREATMENT',
                'MITIGATED',
                'ACCEPTED'
            )),
        incident_id INTEGER UNIQUE,
        notes TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT,
        FOREIGN KEY (incident_id) REFERENCES incidents(id)
    );

    CREATE TABLE IF NOT EXISTS security_budget (
        id INTEGER PRIMARY KEY CHECK(id = 1),
        allocated_cents INTEGER NOT NULL
            CHECK(allocated_cents >= 0),
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        role TEXT NOT NULL,
        module TEXT NOT NULL,
        action TEXT NOT NULL,
        record_reference TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reference TEXT NOT NULL UNIQUE,
        report_type TEXT NOT NULL,
        classification TEXT NOT NULL,
        prepared_by INTEGER,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (prepared_by) REFERENCES users(id)
    );

    CREATE INDEX IF NOT EXISTS idx_incident_status
        ON incidents(status);

    CREATE INDEX IF NOT EXISTS idx_fraud_status
        ON fraud_transactions(status);

    CREATE INDEX IF NOT EXISTS idx_risk_status
        ON risks(status);

    CREATE INDEX IF NOT EXISTS idx_audit_module
        ON audit_logs(module);

    CREATE INDEX IF NOT EXISTS idx_audit_date
        ON audit_logs(created_at);

    INSERT OR IGNORE INTO security_budget (
        id, allocated_cents
    ) VALUES (1, 1950000);
`);

const roles = [
    "Administrator",
    "Junior Analyst",
    "Senior Analyst",
    "Independent Auditor",
    "Security Manager",
    "Chief Information Security Officer",
    "Fraud Analyst",
    "Financial Director",
    "Risk Manager",
    "Red Team Operator",
    "Blue Team Operator",
    "Customer"
];

const insertRole = db.prepare(`
    INSERT OR IGNORE INTO roles (name)
    VALUES (?)
`);

for (const role of roles) {
    insertRole.run(role);
}

console.log("[VALTHERA] SQLite database initialized.");
console.log("[VALTHERA] Security roles initialized.");

module.exports = db;
