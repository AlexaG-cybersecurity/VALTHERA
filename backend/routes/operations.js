
const express = require("express");
const db = require("../database/operations-schema");
const authenticate = require("../middleware/auth");
const authorize = require("../middleware/rbac");
const writeAudit = require("../services/audit");

const router = express.Router();

router.use(authenticate);

const readRoles = [
    "Administrator",
    "Red Team Operator",
    "Blue Team Operator",
    "Security Manager",
    "Independent Auditor",
    "Chief Information Security Officer"
];

const scenarios = {

    "brute-force": {
        name: "Brute Force",
        severity: "HIGH",
        control: "auth",
        response: "Authentication protection activated."
    },

    "account-takeover": {
        name: "Account Takeover",
        severity: "CRITICAL",
        control: "mfa",
        response: "Simulated unauthorized access prevented."
    },

    "privilege-escalation": {
        name: "Privilege Escalation",
        severity: "CRITICAL",
        control: "access",
        response: "Simulated unauthorized privilege change prevented."
    },

    "phishing": {
        name: "Phishing Simulation",
        severity: "HIGH",
        control: "email",
        response: "Simulated suspicious message quarantined."
    },

    "financial-fraud": {
        name: "Financial Fraud",
        severity: "CRITICAL",
        control: "fraud",
        response: "Simulated suspicious transaction intercepted."
    }

};

const targets = [
    "Authentication Server",
    "Digital Banking System",
    "Administrative Portal",
    "Corporate Email System",
    "Financial Database"
];

const controlNames = [
    "auth",
    "mfa",
    "access",
    "email",
    "fraud"
];

function getDefenses() {

    const records = db.prepare(`
        SELECT name, enabled
        FROM security_defenses
    `).all();

    return Object.fromEntries(

        records.map(item => [
            item.name,
            item.enabled === 1
        ])

    );

}

function nextReference(table, prefix, digits) {

    const queries = {
        incidents: "SELECT reference FROM incidents",
        security_simulations:
            "SELECT reference FROM security_simulations"
    };

    if (!Object.hasOwn(queries, table)) {

        throw new Error("Invalid reference source.");

    }

    const records = db.prepare(
        queries[table]
    ).all();

    const maximum = records.reduce((max, record) => {

        const number = Number(
            record.reference.split("-").pop()
        );

        return Number.isSafeInteger(number)

            ? Math.max(max, number)

            : max;

    }, 0);

    return prefix +

        String(maximum + 1).padStart(digits, "0");

}

function atomic(operation) {

    db.exec("BEGIN IMMEDIATE");

    try {

        const result = operation();

        db.exec("COMMIT");

        return result;

    } catch (error) {

        db.exec("ROLLBACK");

        throw error;

    }

}

router.get(
    "/defenses",
    authorize(...readRoles),
    (req, res, next) => {

        try {

            res.set("Cache-Control", "no-store");

            res.json({
                success: true,
                defenses: getDefenses()
            });

        } catch (error) {

            next(error);

        }

    }
);

router.put(
    "/defenses",
    authorize("Blue Team Operator"),
    (req, res, next) => {

        try {

            const defenses = req.body?.defenses;

            if (
                !defenses ||
                typeof defenses !== "object" ||
                Array.isArray(defenses) ||
                Object.keys(defenses).length !== 5 ||
                !controlNames.every(name =>
                    Object.hasOwn(defenses, name) &&
                    typeof defenses[name] === "boolean"
                )
            ) {

                return res.status(400).json({
                    success: false,
                    message: "Invalid defense configuration."
                });

            }

            const result = atomic(() => {

                const statement = db.prepare(`
                    UPDATE security_defenses
                    SET enabled = ?, updated_at = ?
                    WHERE name = ?
                `);

                for (const name of controlNames) {

                    statement.run(
                        defenses[name] ? 1 : 0,
                        new Date().toISOString(),
                        name
                    );

                }

                const enabled = Object.values(
                    defenses
                ).filter(Boolean).length;

                writeAudit({
                    userId: req.user.id,
                    role: req.user.role,
                    module: "Red / Blue Team",
                    action:
                        "Defense configuration updated | " +
                        enabled + "/5 controls enabled"
                });

                return getDefenses();

            });

            res.json({
                success: true,
                message: "Defense configuration updated.",
                defenses: result
            });

        } catch (error) {

            next(error);

        }

    }
);

router.get(
    "/simulations",
    authorize(...readRoles),
    (req, res, next) => {

        try {

            const simulations = db.prepare(`
                SELECT
                    s.*,
                    i.reference AS incident_reference
                FROM security_simulations s
                LEFT JOIN incidents i
                    ON s.incident_id = i.id
                ORDER BY s.id DESC
            `).all();

            const detected = simulations.filter(
                item => [
                    "DETECTED",
                    "MITIGATED"
                ].includes(item.result)
            ).length;

            const mitigated = simulations.filter(
                item => item.result === "MITIGATED"
            ).length;

            res.set("Cache-Control", "no-store");

            res.json({
                success: true,
                total: simulations.length,
                detected,
                mitigated,
                detectionRate: simulations.length

                    ? Number(
                        (
                            detected /
                            simulations.length *
                            100
                        ).toFixed(1)
                    )

                    : 0,

                simulations
            });

        } catch (error) {

            next(error);

        }

    }
);

router.post(
    "/simulations",
    authorize("Red Team Operator"),
    (req, res, next) => {

        try {

            const {
                scenarioType,
                target
            } = req.body || {};

            if (
                typeof scenarioType !== "string" ||
                !Object.hasOwn(scenarios, scenarioType) ||
                !targets.includes(target)
            ) {

                return res.status(400).json({
                    success: false,
                    message: "Invalid simulation configuration."
                });

            }

            const scenario = scenarios[scenarioType];

            const result = atomic(() => {

                const defenses = getDefenses();

                const protection =
                    defenses[scenario.control] === true;

                const monitoring =
                    defenses.access === true;

                const outcome = protection

                    ? "MITIGATED"

                    : monitoring

                        ? "DETECTED"

                        : "UNDETECTED";

                const reference = nextReference(
                    "security_simulations",
                    "SIM-",
                    4
                );

                let incidentId = null;

                let incidentReference = null;

                if (
                    scenario.severity === "CRITICAL" ||
                    outcome === "DETECTED"
                ) {

                    incidentReference = nextReference(
                        "incidents",
                        "INC-",
                        3
                    );

                    const incident = db.prepare(`
                        INSERT INTO incidents (
                            reference,
                            title,
                            description,
                            severity,
                            department,
                            status,
                            created_by,
                            created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    `).run(
                        incidentReference,
                        scenario.name + " - Security Simulation",
                        "Authorized educational simulation | " +
                        "Simulation: " + reference +
                        " | Target: " + target +
                        " | Result: " + outcome,
                        scenario.severity,
                        "Cyber Defense",
                        "Registered",
                        req.user.id,
                        new Date().toISOString()
                    );

                    incidentId = Number(
                        incident.lastInsertRowid
                    );

                    writeAudit({
                        role: "SYSTEM",
                        module: "Incidents",
                        action:
                            "Lab simulation incident registered | " +
                            reference,
                        reference: incidentReference
                    });

                }

                db.prepare(`
                    INSERT INTO security_simulations (
                        reference,
                        scenario,
                        target,
                        severity,
                        result,
                        incident_id,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                `).run(
                    reference,
                    scenario.name,
                    target,
                    scenario.severity,
                    outcome,
                    incidentId,
                    new Date().toISOString()
                );

                writeAudit({
                    userId: req.user.id,
                    role: req.user.role,
                    module: "Red / Blue Team",
                    action:
                        "Simulation executed | " +
                        scenario.name +
                        " | Target: " + target,
                    reference
                });

                const response = outcome === "MITIGATED"

                    ? scenario.response

                    : outcome === "DETECTED"

                        ? "Simulated threat detected."

                        : "Simulated detection failure.";

                writeAudit({
                    role: "SYSTEM",
                    module: "Red / Blue Team",
                    action: response,
                    reference
                });

                return {
                    reference,
                    scenario: scenario.name,
                    target,
                    severity: scenario.severity,
                    result: outcome,
                    response,
                    incidentReference
                };

            });

            res.status(201).json({
                success: true,
                environment: "EDUCATIONAL SIMULATION",
                simulation: result
            });

        } catch (error) {

            next(error);

        }

    }
);

module.exports = router;
