
const jwt = require("jsonwebtoken");
const crypto = require("node:crypto");
const db = require("../database/db");

function authenticate(req, res, next) {

    const header = req.headers.authorization;

    if (!header || !/^Bearer \S+$/i.test(header)) {

        return res.status(401).json({
            success: false,
            message: "Authentication required."
        });

    }

    const token = header.split(" ")[1];

    const secret = process.env.JWT_SECRET;

    if (!secret || !/^[a-f0-9]{128}$/i.test(secret)) {

        return res.status(500).json({
            success: false,
            message: "Authentication configuration unavailable."
        });

    }

    let payload;

    try {

        payload = jwt.verify(token, secret, {
            algorithms: ["HS256"],
            issuer: "VALTHERA",
            audience: "VALTHERA-API"
        });

    } catch {

        return res.status(401).json({
            success: false,
            message: "Invalid or expired token."
        });

    }

    const userId = Number(payload.sub);

    if (!Number.isSafeInteger(userId) || userId < 1) {

        return res.status(401).json({
            success: false,
            message: "Invalid user identity."
        });

    }

    try {

        const user = db.prepare(`
            SELECT
                users.id,
                users.full_name,
                users.email,
                users.active,
                users.password_hash,
                roles.name AS role
            FROM users
            JOIN roles ON users.role_id = roles.id
            WHERE users.id = ?
        `).get(userId);

        if (!user || user.active !== 1) {

            return res.status(401).json({
                success: false,
                message: "Account unavailable."
            });

        }

        const version = crypto
            .createHmac("sha256", secret)
            .update(user.password_hash)
            .digest("hex");

        if (
            typeof payload.passwordVersion !== "string" ||
            !/^[a-f0-9]{64}$/.test(payload.passwordVersion) ||
            !crypto.timingSafeEqual(
                Buffer.from(version, "hex"),
                Buffer.from(payload.passwordVersion, "hex")
            )
        ) {

            return res.status(401).json({
                success: false,
                message: "Session revoked. Login again."
            });

        }

        delete user.password_hash;

        if (user.email === "demo@valthera.test" && !["GET", "HEAD"].includes(req.method)) {
            return res.status(403).json({success:false,message:"Portfolio viewer is read-only."});
        }
        req.user = user;

        next();

    } catch (error) {

        next(error);

    }

}

module.exports = authenticate;
