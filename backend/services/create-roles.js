
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const db = require("../database/db");
const writeAudit = require("./audit");

const accounts = [
    ["Junior Analyst", "junior"],
    ["Senior Analyst", "senior"],
    ["Independent Auditor", "auditor"],
    ["Security Manager", "security"],
    ["Chief Information Security Officer", "ciso"],
    ["Fraud Analyst", "fraud"],
    ["Financial Director", "finance"],
    ["Risk Manager", "risk"],
    ["Red Team Operator", "redteam"],
    ["Blue Team Operator", "blueteam"],
    ["Customer", "customer"]
];

try {

    for (const [roleName, username] of accounts) {

        const email = username + "@valthera.test";

        const existing = db.prepare(`
            SELECT id FROM users
            WHERE email = ?
        `).get(email);

        if (existing) {

            console.log("[SKIPPED] " + email);

            continue;

        }

        const role = db.prepare(`
            SELECT id FROM roles
            WHERE name = ?
        `).get(roleName);

        if (!role) {

            throw new Error(
                "Role unavailable: " + roleName
            );

        }

        const password = crypto
            .randomBytes(24)
            .toString("base64url");

        const hash = bcrypt.hashSync(password, 12);

        db.exec("BEGIN IMMEDIATE");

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
                "VALTHERA " + roleName,
                email,
                hash,
                role.id
            );

            writeAudit({
                role: "SYSTEM",
                module: "User Management",
                action: "Demo account initialized | " +
                    roleName,
                reference: "USER-" +
                    result.lastInsertRowid
            });

            db.exec("COMMIT");

        } catch (error) {

            db.exec("ROLLBACK");

            throw error;

        }

        console.log("--------------------------------");
        console.log("Role: " + roleName);
        console.log("Email: " + email);
        console.log("Password: " + password);
        console.log("--------------------------------");

    }

    console.log("");
    console.log("[VALTHERA] User initialization completed.");

} catch (error) {

    console.error("[VALTHERA]", error.message);

    process.exitCode = 1;

} finally {

    db.close();

}
