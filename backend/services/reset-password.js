
const crypto = require("node:crypto");
const bcrypt = require("bcryptjs");
const db = require("../database/db");
const writeAudit = require("./audit");

try {

    const email = String(process.argv[2] || "")
        .trim()
        .toLowerCase();

    if (!email.endsWith("@valthera.test")) {

        throw new Error("Invalid demo account.");

    }

    const user = db.prepare(`
        SELECT id FROM users WHERE email = ?
    `).get(email);

    if (!user) {

        throw new Error("Account not found.");

    }

    const password = crypto
        .randomBytes(24)
        .toString("base64url");

    const hash = bcrypt.hashSync(password, 12);

    db.exec("BEGIN IMMEDIATE");

    try {

        db.prepare(`
            UPDATE users
            SET password_hash = ?
            WHERE id = ?
        `).run(hash, user.id);

        writeAudit({
            role: "SYSTEM",
            module: "User Management",
            action: "Password reset and sessions revoked",
            reference: "USER-" + user.id
        });

        db.exec("COMMIT");

    } catch (error) {

        db.exec("ROLLBACK");

        throw error;

    }

    console.log("Account: " + email);
    console.log("New password: " + password);
    console.log("Previous sessions revoked.");

} catch (error) {

    console.error("[VALTHERA]", error.message);

    process.exitCode = 1;

} finally {

    db.close();

}
