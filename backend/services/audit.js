
const db = require("../database/db");

function writeAudit({
    userId = null,
    role = "SYSTEM",
    module,
    action,
    reference = null
}) {

    const statement = db.prepare(`
        INSERT INTO audit_logs (
            user_id,
            role,
            module,
            action,
            record_reference,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
    `);

    return statement.run(
        userId,
        role,
        module,
        action,
        reference,
        new Date().toISOString()
    );

}

module.exports = writeAudit;
