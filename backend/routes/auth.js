
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("node:crypto");
const { rateLimit } = require("express-rate-limit");

const db = require("../database/db");
const authenticate = require("../middleware/auth");
const writeAudit = require("../services/audit");

const router = express.Router();

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        success: false,
        message: "Too many login attempts. Try again later."
    }
});

const dummyHash = bcrypt.hashSync(
    crypto.randomBytes(32).toString("hex"),
    12
);

router.post("/login", loginLimiter, async (req, res, next) => {

    try {

        const { email, password } = req.body || {};

        if (
            typeof email !== "string" ||
            typeof password !== "string" ||
            !email.trim() ||
            email.length > 254 ||
            !password ||
            Buffer.byteLength(password, "utf8") > 72
        ) {

            return res.status(400).json({
                success: false,
                message: "Invalid login data."
            });

        }

        const user = db.prepare(`
            SELECT
                users.id,
                users.full_name,
                users.email,
                users.password_hash,
                users.active,
                roles.name AS role
            FROM users
            JOIN roles ON users.role_id = roles.id
            WHERE users.email = ?
        `).get(email.trim().toLowerCase());

        const valid = await bcrypt.compare(
            password,
            user ? user.password_hash : dummyHash
        );

        if (!user || !valid || user.active !== 1) {

            writeAudit({
                module: "Authentication",
                action: "Failed login attempt",
                role: "UNAUTHENTICATED"
            });

            return res.status(401).json({
                success: false,
                message: "Invalid email or password."
            });

        }

        const secret = process.env.JWT_SECRET;

        if (
            !secret ||
            !/^[a-f0-9]{128}$/i.test(secret)
        ) {

            return res.status(500).json({
                success: false,
                message: "Authentication configuration unavailable."
            });

        }

        const passwordVersion = crypto
            .createHmac("sha256", secret)
            .update(user.password_hash)
            .digest("hex");

        const token = jwt.sign(
            {
                passwordVersion
            },
            secret,
            {
                algorithm: "HS256",
                subject: String(user.id),
                issuer: "VALTHERA",
                audience: "VALTHERA-API",
                expiresIn: process.env.JWT_EXPIRES_IN || "30m"
            }
        );

        writeAudit({
            userId: user.id,
            role: user.role,
            module: "Authentication",
            action: "Successful login"
        });

        res.set("Cache-Control", "no-store");

        res.json({
            success: true,
            message: "Authentication successful.",
            token,
            user: {
                id: user.id,
                fullName: user.full_name,
                email: user.email,
                role: user.role
            }
        });

    } catch (error) {

        next(error);

    }

});

router.get("/me", authenticate, (req, res) => {

    res.set("Cache-Control", "no-store");

    res.json({
        success: true,
        user: {
            id: req.user.id,
            fullName: req.user.full_name,
            email: req.user.email,
            role: req.user.role
        }
    });

});

module.exports = router;
