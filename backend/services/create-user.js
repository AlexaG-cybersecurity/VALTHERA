
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const db = require("../database/db");
const writeAudit = require("./audit");

try {

    const email = "admin@valthera.test";
    const fullName = "VALTHERA Administrator";
    const roleName = "Administrator";

    const existing = db.prepare(`
        SELECT id FROM users WHERE email = ?
    `).get(email);

    if (existing) {

        console.log("[VALTHERA] Administrator already exists.");

    } else {

        const role = db.prepare(`
            SELECT id FROM roles WHERE name = ?
        `).get(roleName);

        if (!role) {
            throw new Error("Role unavailable.");
        }

        const password =
            crypto.randomBytes(24).toString("base64url");

        const passwordHash = bcrypt.hashSync(password, 12);

        db.exec("BEGIN");

        try {

            const result = db.prepare(`
                INSERT INTO users (
                    full_name,
                    email,
                    password_hash,
                    role_id,
                    active
                )
                VALUES (?, ?, ?, ?, 1)
            `).run(
                fullName,
                email,
                passwordHash,
                role.id
            );

            writeAudit({
                userId: Number(result.lastInsertRowid),
                role: roleName,
                module: "User Management",
                action: "Administrator account initialized"
            });

            db.exec("COMMIT");

        } catch (error) {

            db.exec("ROLLBACK");

            throw error;

        }

        console.log("");
        console.log("[VALTHERA] Administrator created.");
        console.log("Email: " + email);
        console.log("Password: " + password);
        console.log("Role: " + roleName);
        console.log("Save the password securely.");
        console.log("");

    }

} catch (error) {

    console.error("[VALTHERA]", error.message);
    process.exitCode = 1;

} finally {

    db.close();

}
