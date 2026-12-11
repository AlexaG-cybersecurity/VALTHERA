
const bcrypt = require("bcryptjs");

if (process.env.DB_PATH !== "/data/valthera.db") {
    throw new Error("Invalid cloud database path.");
}

const db = require("../database/db");

try {

    const email = "admin@valthera.test";

    const existing = db.prepare(
        "SELECT id FROM users WHERE email = ?"
    ).get(email);

    if (existing) {

        console.log("[VALTHERA] Cloud administrator already initialized.");

    } else {

        const password = process.env.CLOUD_ADMIN_PASSWORD;

        if (
            !password ||
            password.length < 20 ||
            Buffer.byteLength(password, "utf8") > 72
        ) {
            throw new Error("Valid cloud administrator password required.");
        }

        const role = db.prepare(
            "SELECT id FROM roles WHERE name = ?"
        ).get("Administrator");

        if (!role) {
            throw new Error("Administrator role unavailable.");
        }

        const hash = bcrypt.hashSync(password, 12);

        db.prepare(`
            INSERT INTO users
            (full_name, email, password_hash, role_id, active)
            VALUES (?, ?, ?, ?, 1)
        `).run(
            "VALTHERA Administrator",
            email,
            hash,
            role.id
        );

        console.log("[VALTHERA] Cloud administrator initialized.");

    }

} finally {

    db.close();

}
