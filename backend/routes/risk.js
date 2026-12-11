
const express = require("express");
const db = require("../database/db");
const authenticate = require("../middleware/auth");
const authorize = require("../middleware/rbac");
const writeAudit = require("../services/audit");

const {
    validRating,
    calculateRisk,
    enrichRisk
} = require("../services/risk");

const router = express.Router();

router.use(authenticate);

const readRoles = [
    "Administrator",
    "Risk Manager",
    "Financial Director",
    "Security Manager",
    "Independent Auditor",
    "Chief Information Security Officer"
];

const strategies = [
    "Mitigate",
    "Accept",
    "Transfer",
    "Avoid"
];

const statuses = [
    "OPEN",
    "UNDER TREATMENT",
    "MITIGATED",
    "ACCEPTED"
];

function validText(value, maxLength) {

    return typeof value === "string" &&
           value.trim().length > 0 &&
           value.length <= maxLength;

}

function validMoney(value) {

    return Number.isSafeInteger(value) &&
           value >= 0 &&
           value <= 100000000000;

}

function fail(message, status = 400) {

    const error = new Error(message);

    error.httpStatus = status;

    throw error;

}

function handleError(error, res, next) {

    if (error.httpStatus) {

        return res.status(error.httpStatus).json({
            success: false,
            message: error.message
        });

    }

    next(error);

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

function nextReference() {

    const risks = db.prepare(`
        SELECT reference
        FROM risks
    `).all();

    const maximum = risks.reduce((max, risk) => {

        const number = Number(
            risk.reference.split("-").pop()
        );

        return Number.isSafeInteger(number)

            ? Math.max(max, number)

            : max;

    }, 0);

    return "RSK-" +
        String(maximum + 1).padStart(4, "0");

}

function getRisk(reference) {

    const risk = db.prepare(`
        SELECT
            r.*,
            i.reference AS incident_reference
        FROM risks r
        LEFT JOIN incidents i
            ON r.incident_id = i.id
        WHERE r.reference = ?
    `).get(reference);

    return risk ? enrichRisk(risk) : null;

}

function getBudget() {

    const budget = db.prepare(`
        SELECT allocated_cents
        FROM security_budget
        WHERE id = 1
    `).get();

    const costs = db.prepare(`
        SELECT COALESCE(SUM(cost_cents), 0)
            AS planned
        FROM risks
    `).get();

    const allocated = budget.allocated_cents;

    const planned = costs.planned;

    const remaining = allocated - planned;

    return {

        allocatedCents: allocated,

        plannedCents: planned,

        remainingCents: remaining,

        allocationPercentage: allocated > 0

            ? Number(
                (
                    planned / allocated * 100
                ).toFixed(1)
            )

            : planned === 0 ? 0 : null,

        overBudget: remaining < 0

    };

}

router.get(
    "/",
    authorize(...readRoles),
    (req, res, next) => {

        try {

            const risks = db.prepare(`
                SELECT
                    r.*,
                    i.reference AS incident_reference
                FROM risks r
                LEFT JOIN incidents i
                    ON r.incident_id = i.id
                ORDER BY r.id DESC
            `).all().map(enrichRisk);

            const maximum = risks.reduce(
                (max, risk) =>
                    Math.max(max, risk.residualScore),
                0
            );

            const highest = risks.find(
                risk => risk.residualScore === maximum
            );

            res.set("Cache-Control", "no-store");

            res.json({

                success: true,

                total: risks.length,

                critical: risks.filter(
                    risk =>
                        risk.residualLevel === "CRITICAL"
                ).length,

                mitigated: risks.filter(
                    risk => risk.status === "MITIGATED"
                ).length,

                overallRisk: highest
                    ? highest.residualLevel
                    : "NONE",

                budget: getBudget(),

                risks

            });

        } catch (error) {

            next(error);

        }

    }
);

router.get(
    "/budget",
    authorize(...readRoles),
    (req, res, next) => {

        try {

            res.set("Cache-Control", "no-store");

            res.json({
                success: true,
                budget: getBudget()
            });

        } catch (error) {

            next(error);

        }

    }
);

router.get(
    "/available-incidents",
    authorize("Risk Manager"),
    (req, res, next) => {

        try {

            const incidents = db.prepare(`
                SELECT
                    i.reference,
                    i.title,
                    i.description,
                    i.severity,
                    i.department,
                    i.status
                FROM incidents i
                LEFT JOIN risks r
                    ON r.incident_id = i.id
                WHERE r.id IS NULL
                ORDER BY i.id DESC
            `).all();

            res.set("Cache-Control", "no-store");

            res.json({
                success: true,
                incidents
            });

        } catch (error) {

            next(error);

        }

    }
);

router.post(
    "/",
    authorize("Risk Manager"),
    (req, res, next) => {

        try {

            const {
                title,
                category,
                owner,
                description,
                likelihood,
                impact,
                treatment,
                strategy,
                costCents = 0,
                incidentReference = null
            } = req.body || {};

            if (
                !validText(title, 120) ||
                !validText(category, 100) ||
                !validText(owner, 120) ||
                !validText(description, 1000) ||
                !validText(treatment, 2000) ||
                !validRating(likelihood) ||
                !validRating(impact) ||
                !strategies.includes(strategy) ||
                !validMoney(costCents) ||
                (
                    incidentReference !== null &&
                    !validText(incidentReference, 30)
                )
            ) {

                fail("Invalid risk assessment data.");

            }

            const risk = atomic(() => {

                let incidentId = null;

                if (incidentReference !== null) {

                    const incident = db.prepare(`
                        SELECT id
                        FROM incidents
                        WHERE reference = ?
                    `).get(incidentReference);

                    if (!incident) {

                        fail("Incident not found.", 404);

                    }

                    const existing = db.prepare(`
                        SELECT reference
                        FROM risks
                        WHERE incident_id = ?
                    `).get(incident.id);

                    if (existing) {

                        fail(
                            "Incident already linked to a risk.",
                            409
                        );

                    }

                    incidentId = incident.id;

                }

                const reference = nextReference();

                db.prepare(`
                    INSERT INTO risks (
                        reference,
                        title,
                        category,
                        owner,
                        description,
                        likelihood,
                        impact,
                        residual_likelihood,
                        residual_impact,
                        treatment,
                        strategy,
                        cost_cents,
                        status,
                        incident_id,
                        created_at
                    )
                    VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?
                    )
                `).run(
                    reference,
                    title.trim(),
                    category.trim(),
                    owner.trim(),
                    description.trim(),
                    likelihood,
                    impact,
                    likelihood,
                    impact,
                    treatment.trim(),
                    strategy,
                    costCents,
                    "OPEN",
                    incidentId,
                    new Date().toISOString()
                );

                const assessment = calculateRisk(
                    likelihood,
                    impact
                );

                writeAudit({
                    userId: req.user.id,
                    role: req.user.role,
                    module: "Risk Management",
                    action:
                        "Risk registered | " +
                        assessment.level +
                        " | Score: " +
                        assessment.score +
                        "/25" +
                        (
                            incidentReference
                                ? " | Linked incident: " +
                                  incidentReference
                                : ""
                        ),
                    reference
                });

                return getRisk(reference);

            });

            res.status(201).json({
                success: true,
                message: "Risk registered successfully.",
                risk
            });

        } catch (error) {

            handleError(error, res, next);

        }

    }
);

router.patch(
    "/:reference/treatment",
    authorize("Risk Manager"),
    (req, res, next) => {

        try {

            const {
                status,
                residualLikelihood,
                residualImpact,
                notes = ""
            } = req.body || {};

            if (
                !statuses.includes(status) ||
                !validRating(residualLikelihood) ||
                !validRating(residualImpact) ||
                typeof notes !== "string" ||
                notes.length > 2000
            ) {

                fail("Invalid treatment assessment.");

            }

            if (
                ["MITIGATED", "ACCEPTED"].includes(status) &&
                !notes.trim()
            ) {

                fail(
                    "Assessment notes are required."
                );

            }

            const risk = atomic(() => {

                const current = getRisk(
                    req.params.reference
                );

                if (!current) {

                    fail("Risk not found.", 404);

                }

                const residual = calculateRisk(
                    residualLikelihood,
                    residualImpact
                );

                if (
                    status === "MITIGATED" &&
                    residual.score >= current.inherentScore
                ) {

                    fail(
                        "Mitigated risk must have a reduced score."
                    );

                }

                db.prepare(`
                    UPDATE risks
                    SET
                        residual_likelihood = ?,
                        residual_impact = ?,
                        status = ?,
                        notes = ?,
                        updated_at = ?
                    WHERE id = ?
                `).run(
                    residualLikelihood,
                    residualImpact,
                    status,
                    notes.trim(),
                    new Date().toISOString(),
                    current.id
                );

                writeAudit({
                    userId: req.user.id,
                    role: req.user.role,
                    module: "Risk Management",
                    action:
                        "Risk treatment updated | " +
                        status +
                        " | Score: " +
                        current.residualScore +
                        " -> " +
                        residual.score +
                        "/25",
                    reference: current.reference
                });

                return getRisk(current.reference);

            });

            res.json({
                success: true,
                message: "Risk assessment updated.",
                risk
            });

        } catch (error) {

            handleError(error, res, next);

        }

    }
);

router.put(
    "/budget",
    authorize("Financial Director"),
    (req, res, next) => {

        try {

            const allocatedCents =
                req.body?.allocatedCents;

            if (!validMoney(allocatedCents)) {

                fail("Invalid security budget.");

            }

            const budget = atomic(() => {

                const previous = getBudget();

                db.prepare(`
                    UPDATE security_budget
                    SET
                        allocated_cents = ?,
                        updated_at = ?
                    WHERE id = 1
                `).run(
                    allocatedCents,
                    new Date().toISOString()
                );

                writeAudit({
                    userId: req.user.id,
                    role: req.user.role,
                    module: "Risk Management",
                    action:
                        "Security budget updated | EUR " +
                        (
                            previous.allocatedCents / 100
                        ).toFixed(2) +
                        " -> EUR " +
                        (
                            allocatedCents / 100
                        ).toFixed(2)
                });

                return getBudget();

            });

            res.json({
                success: true,
                message: "Security budget updated.",
                budget
            });

        } catch (error) {

            handleError(error, res, next);

        }

    }
);

module.exports = router;
