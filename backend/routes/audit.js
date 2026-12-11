
const express = require("express");
const db = require("../database/db");
const authenticate = require("../middleware/auth");
const authorize = require("../middleware/rbac");

const router = express.Router();

router.use(authenticate);

router.use(authorize(
    "Administrator",
    "Independent Auditor",
    "Chief Information Security Officer"
));

const modules = [
    "Authentication",
    "Access Control",
    "User Management",
    "Incidents",
    "Fraud Detection",
    "Digital Banking",
    "Red / Blue Team",
    "Risk Management",
    "Reports"
];

function csvCell(value) {

    let text = String(value ?? "");

    if (/^[\s\uFEFF]*[=+@-]|^[\t\r\n]/.test(text)) {

        text = "'" + text;

    }

    return '"' + text.replace(/"/g, '""') + '"';

}

function getFilters(query) {

    const conditions = [];
    const parameters = [];

    if (query.module !== undefined && query.module !== "") {

        if (!modules.includes(query.module)) {

            throw new Error("Invalid module.");

        }

        conditions.push("a.module = ?");

        parameters.push(query.module);

    }

    if (query.role !== undefined && query.role !== "") {

        if (
            typeof query.role !== "string" ||
            query.role.length > 120
        ) {

            throw new Error("Invalid role.");

        }

        conditions.push("a.role = ?");

        parameters.push(query.role);

    }

    if (query.search !== undefined && query.search !== "") {

        if (
            typeof query.search !== "string" ||
            query.search.length > 200
        ) {

            throw new Error("Invalid search query.");

        }

        const search = query.search.trim().toLowerCase();

        conditions.push(`
            INSTR(LOWER(
                COALESCE(a.action, '') || ' ' ||
                COALESCE(a.record_reference, '') || ' ' ||
                COALESCE(a.role, '') || ' ' ||
                COALESCE(a.module, '') || ' ' ||
                COALESCE(u.full_name, '') || ' ' ||
                COALESCE(a.created_at, '')
            ), ?) > 0
        `);

        parameters.push(search);

    }

    if (query.type !== undefined && query.type !== "") {

        if (!["denied", "other"].includes(query.type)) {

            throw new Error("Invalid event type.");

        }

        const deniedCondition = `(
            a.module = 'Access Control'
            OR LOWER(a.action) LIKE '%access denied%'
            OR LOWER(a.action) LIKE '%unauthorized%'
            OR LOWER(a.action) LIKE '%insufficient permissions%'
        )`;

        conditions.push(
            query.type === "denied"
                ? deniedCondition
                : "NOT " + deniedCondition
        );

    }

    return {

        where: conditions.length
            ? "WHERE " + conditions.join(" AND ")
            : "",

        parameters

    };

}

function getLogs(filters, limit, offset = 0) {

    return db.prepare(`
        SELECT
            a.id,
            a.user_id,
            COALESCE(u.full_name, 'System / Unknown')
                AS user_name,
            a.role,
            a.module,
            a.action,
            a.record_reference,
            a.created_at
        FROM audit_logs a
        LEFT JOIN users u
            ON a.user_id = u.id
        ${filters.where}
        ORDER BY a.created_at DESC, a.id DESC
        LIMIT ? OFFSET ?
    `).all(
        ...filters.parameters,
        limit,
        offset
    );

}

function countLogs(filters) {

    return db.prepare(`
        SELECT COUNT(*) AS total
        FROM audit_logs a
        LEFT JOIN users u
            ON a.user_id = u.id
        ${filters.where}
    `).get(
        ...filters.parameters
    ).total;

}

router.get("/", (req, res, next) => {

    let filters;

    const limit = Number(req.query.limit ?? 100);
    const offset = Number(req.query.offset ?? 0);

    try {

        filters = getFilters(req.query);

        if (
            !Number.isSafeInteger(limit) ||
            limit < 1 ||
            limit > 500 ||
            !Number.isSafeInteger(offset) ||
            offset < 0
        ) {

            throw new Error("Invalid pagination.");

        }

    } catch (error) {

        return res.status(400).json({

            success: false,
            message: error.message

        });

    }

    try {

        const total = countLogs(filters);

        const logs = getLogs(
            filters,
            limit,
            offset
        );

        res.set("Cache-Control", "no-store");

        res.json({

            success: true,

            total,

            returned: logs.length,

            limit,

            offset,

            hasMore: offset + logs.length < total,

            logs

        });

    } catch (error) {

        next(error);

    }

});

router.get("/summary", (req, res, next) => {

    try {

        const total = db.prepare(`
            SELECT COUNT(*) AS total
            FROM audit_logs
        `).get().total;

        const grouped = db.prepare(`
            SELECT
                module,
                COUNT(*) AS total
            FROM audit_logs
            GROUP BY module
        `).all();

        const byModule = Object.fromEntries(

            modules.map(module => [

                module,

                grouped.find(
                    item => item.module === module
                )?.total || 0

            ])

        );

        const denials = db.prepare(`
            SELECT COUNT(*) AS total
            FROM audit_logs
            WHERE module = 'Access Control'
            OR LOWER(action) LIKE '%access denied%'
            OR LOWER(action) LIKE '%unauthorized%'
            OR LOWER(action) LIKE '%insufficient permissions%'
        `).get().total;

        const successfulLogins = db.prepare(`
            SELECT COUNT(*) AS total
            FROM audit_logs
            WHERE module = 'Authentication'
            AND action = 'Successful login'
        `).get().total;

        const failedLogins = db.prepare(`
            SELECT COUNT(*) AS total
            FROM audit_logs
            WHERE module = 'Authentication'
            AND action = 'Failed login attempt'
        `).get().total;

        res.set("Cache-Control", "no-store");

        res.json({

            success: true,

            total,

            byModule,

            accessDenials: denials,

            successfulLogins,

            failedLogins

        });

    } catch (error) {

        next(error);

    }

});

router.get("/export", (req, res, next) => {

    let filters;

    try {

        filters = getFilters(req.query);

        if (!["csv", "json"].includes(req.query.format)) {

            throw new Error("Invalid export format.");

        }

    } catch (error) {

        return res.status(400).json({

            success: false,

            message: error.message

        });

    }

    try {

        const total = countLogs(filters);

        if (total > 10000) {

            return res.status(413).json({

                success: false,

                message:
                    "Too many records. Apply additional filters."

            });

        }

        const logs = getLogs(filters, 10000);

        const date = new Date()
            .toISOString()
            .slice(0, 10);

        res.set("Cache-Control", "no-store");

        if (req.query.format === "json") {

            res.attachment(
                "VALTHERA-Audit-" + date + ".json"
            );

            return res.json({

                platform: "VALTHERA",

                environment: "EDUCATIONAL SIMULATION",

                generatedAt: new Date().toISOString(),

                total: logs.length,

                logs

            });

        }

        const rows = [

            [
                "ID",
                "Date and Time",
                "User",
                "Role",
                "Module",
                "Action",
                "Reference"
            ],

            ...logs.map(log => [

                log.id,
                log.created_at,
                log.user_name,
                log.role,
                log.module,
                log.action,
                log.record_reference

            ])

        ];

        const csv = rows.map(row =>

            row.map(csvCell).join(",")

        ).join("\r\n");

        res.attachment(
            "VALTHERA-Audit-" + date + ".csv"
        );

        res.type("text/csv");

        res.send("\uFEFF" + csv);

    } catch (error) {

        next(error);

    }

});

module.exports = router;
