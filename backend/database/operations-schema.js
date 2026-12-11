
const db = require("./db");

db.exec(`
    CREATE TABLE IF NOT EXISTS security_defenses (
        name TEXT PRIMARY KEY,
        enabled INTEGER NOT NULL DEFAULT 1
            CHECK(enabled IN (0, 1)),
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
`);

const controls = [
    "auth",
    "mfa",
    "access",
    "email",
    "fraud"
];

const insert = db.prepare(`
    INSERT OR IGNORE INTO security_defenses (
        name,
        enabled
    )
    VALUES (?, 1)
`);

for (const control of controls) {

    insert.run(control);

}

console.log(
    "[VALTHERA] Security defense configuration initialized."
);

module.exports = db;
