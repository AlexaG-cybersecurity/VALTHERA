
const express = require("express");
const crypto = require("node:crypto");
const db = require("../database/db");
const authenticate = require("../middleware/auth");
const authorize = require("../middleware/rbac");
const writeAudit = require("../services/audit");
const { enrichRisk } = require("../services/risk");

const router = express.Router();

router.use(authenticate);

router.use(authorize(
    "Administrator",
    "Independent Auditor",
    "Chief Information Security Officer"
));

const reportTypes = {

    executive: "Executive Intelligence Report",

    security: "Cybersecurity Operations Report",

    financial: "Financial Intelligence Report",

    fraud: "Fraud Detection Report",

    risk: "Enterprise Risk Management Report",

    audit: "Audit & Compliance Report"

};

const classifications = [

    "INTERNAL",

    "CONFIDENTIAL - DEMO",

    "PUBLIC DEMONSTRATION"

];

function getIncidents() {

    return db.prepare(`
        SELECT *
        FROM incidents
        ORDER BY id DESC
    `).all();

}

function getFraud() {

    return db.prepare(`
        SELECT *
        FROM fraud_transactions
        ORDER BY id DESC
    `).all();

}

function getBanking() {

    return {

        accounts: db.prepare(`
            SELECT *
            FROM bank_accounts
            ORDER BY id DESC
        `).all(),

        transactions: db.prepare(`
            SELECT
                bt.*,
                source.reference AS source_reference,
                destination.reference AS destination_reference,
                ft.reference AS fraud_reference
            FROM bank_transactions bt
            LEFT JOIN bank_accounts source
                ON source.id = bt.source_account
            LEFT JOIN bank_accounts destination
                ON destination.id = bt.destination_account
            LEFT JOIN fraud_transactions ft
                ON ft.id = bt.fraud_transaction_id
            ORDER BY bt.id DESC
        `).all()

    };

}

function getOperations() {

    return {

        simulations: db.prepare(`
            SELECT
                s.*,
                i.reference AS incident_reference
            FROM security_simulations s
            LEFT JOIN incidents i
                ON s.incident_id = i.id
            ORDER BY s.id DESC
        `).all(),

        defenses: db.prepare(`
            SELECT *
            FROM security_defenses
        `).all()

    };

}

function getRisks() {

    const risks = db.prepare(`
        SELECT
            r.*,
            i.reference AS incident_reference
        FROM risks r
        LEFT JOIN incidents i
            ON r.incident_id = i.id
        ORDER BY r.id DESC
    `).all().map(enrichRisk);

    const allocated = db.prepare(`
        SELECT allocated_cents
        FROM security_budget
        WHERE id = 1
    `).get().allocated_cents;

    const planned = risks.reduce(

        (total, risk) =>
            total + risk.cost_cents,

        0

    );

    return {

        risks,

        budget: {

            allocatedCents: allocated,

            plannedCents: planned,

            remainingCents: allocated - planned,

            overBudget: planned > allocated

        }

    };

}

function getAudit() {

    const total = db.prepare(`
        SELECT COUNT(*) AS total
        FROM audit_logs
    `).get().total;

    const logs = db.prepare(`
        SELECT
            a.id,
            a.role,
            a.module,
            a.action,
            a.record_reference,
            a.created_at,
            COALESCE(u.full_name, 'System / Unknown')
                AS user_name
        FROM audit_logs a
        LEFT JOIN users u
            ON a.user_id = u.id
        ORDER BY a.id DESC
        LIMIT 10000
    `).all();

    return {

        total,

        returned: logs.length,

        truncated: total > logs.length,

        logs

    };

}

function collectSections(type) {

    switch (type) {

        case "executive":

            return {

                incidents: getIncidents(),

                fraud: getFraud(),

                banking: getBanking(),

                securityOperations: getOperations(),

                enterpriseRisk: getRisks(),

                audit: getAudit()

            };

        case "security":

            return {

                incidents: getIncidents(),

                securityOperations: getOperations()

            };

        case "financial":

            return {

                banking: getBanking(),

                fraud: getFraud()

            };

        case "fraud":

            return {

                fraud: getFraud()

            };

        case "risk":

            return {

                enterpriseRisk: getRisks()

            };

        case "audit":

            return {

                audit: getAudit()

            };

        default:

            throw new Error("Invalid report type.");

    }

}

function createReference() {

    return "VLTH-RPT-" +

        Date.now() +

        "-" +

        crypto.randomBytes(6)
            .toString("hex")
            .toUpperCase();

}

function csvCell(value) {

    let text = String(value ?? "");

    if (/^[\s\uFEFF]*[=+@-]|^[\t\r\n]/.test(text)) {

        text = "'" + text;

    }

    return '"' +

        text.replace(/"/g, '""') +

        '"';

}

function flatten(value, path, rows) {

    if (
        value !== null &&
        typeof value === "object"
    ) {

        const entries = Object.entries(value);

        if (entries.length === 0) {

            rows.push([
                path,
                Array.isArray(value) ? "[]" : "{}"
            ]);

            return;

        }

        for (const [key, item] of entries) {

            flatten(

                item,

                path ? path + "." + key : key,

                rows

            );

        }

    } else {

        rows.push([

            path,

            value === null ? "" : value

        ]);

    }

}

function sendReport(res, report, format) {

    res.set("Cache-Control", "no-store");

    if (format === "json") {

        res.attachment(

            report.reference + ".json"

        );

        return res.json(report);

    }

    if (format === "csv") {

        const rows = [

            ["Field", "Value"]

        ];

        flatten(report, "", rows);

        const csv = rows.map(row =>

            row.map(csvCell).join(",")

        ).join("\r\n");

        res.attachment(

            report.reference + ".csv"

        );

        res.type("text/csv");

        return res.send("\uFEFF" + csv);

    }

    return res.status(201).json({

        success: true,

        report

    });

}

router.get("/types", (req, res) => {

    res.json({

        success: true,

        reportTypes,

        classifications,

        formats: [

            "preview",

            "json",

            "csv"

        ]

    });

});

router.get("/", (req, res, next) => {

    try {

        const reports = db.prepare(`
            SELECT
                r.*,
                u.full_name AS prepared_by_name
            FROM reports r
            LEFT JOIN users u
                ON r.prepared_by = u.id
            ORDER BY r.id DESC
            LIMIT 500
        `).all();

        res.set("Cache-Control", "no-store");

        res.json({

            success: true,

            returned: reports.length,

            reports

        });

    } catch (error) {

        next(error);

    }

});

router.post("/generate", (req, res, next) => {

    try {

        const {

            type,

            classification = "INTERNAL",

            format = "preview"

        } = req.body || {};

        if (
            typeof type !== "string" ||
            !Object.hasOwn(reportTypes, type) ||
            !classifications.includes(classification) ||
            !["preview", "json", "csv"].includes(format)
        ) {

            return res.status(400).json({

                success: false,

                message: "Invalid report configuration."

            });

        }

        db.exec("BEGIN IMMEDIATE");

        let report;

        try {

            const reference = createReference();

            const generatedAt =
                new Date().toISOString();

            const sections = collectSections(type);

            report = {

                platform: "VALTHERA",

                organization:
                    "VALTHERA Intelligence Division",

                motto:
                    "Power. Precision. Protection.",

                environment:
                    "EDUCATIONAL SIMULATION",

                reference,

                type,

                title: reportTypes[type],

                classification,

                generatedAt,

                preparedBy: {

                    id: req.user.id,

                    name: req.user.full_name,

                    role: req.user.role

                },

                sections

            };

            db.prepare(`
                INSERT INTO reports (
                    reference,
                    report_type,
                    classification,
                    prepared_by,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?)
            `).run(

                reference,

                type,

                classification,

                req.user.id,

                generatedAt

            );

            writeAudit({

                userId: req.user.id,

                role: req.user.role,

                module: "Reports",

                action:
                    "Report generated | " +
                    reportTypes[type] +
                    " | Format: " +
                    format,

                reference

            });

            db.exec("COMMIT");

        } catch (error) {

            db.exec("ROLLBACK");

            throw error;

        }

        sendReport(res, report, format);

    } catch (error) {

        next(error);

    }

});

module.exports = router;
