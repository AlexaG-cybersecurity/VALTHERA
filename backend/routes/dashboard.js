
const express = require("express");
const db = require("../database/db");
const authenticate = require("../middleware/auth");
const authorize = require("../middleware/rbac");
const { enrichRisk } = require("../services/risk");

const router = express.Router();

router.use(authenticate);

router.use(authorize(
    "Administrator",
    "Independent Auditor",
    "Chief Information Security Officer"
));

function count(sql, ...parameters) {

    return db.prepare(sql).get(...parameters).total;

}

function financialSum(status) {

    return db.prepare(`
        SELECT COALESCE(SUM(amount_cents), 0) AS total
        FROM fraud_transactions
        WHERE status = ?
    `).get(status).total;

}

function getRiskOverview() {

    const risks = db.prepare(`
        SELECT
            r.*,
            i.reference AS incident_reference
        FROM risks r
        LEFT JOIN incidents i
            ON r.incident_id = i.id
        ORDER BY r.id DESC
    `).all().map(enrichRisk);

    const distribution = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0
    };

    for (const risk of risks) {

        distribution[risk.residualLevel]++;

    }

    const priority = risks.slice().sort(

        (a, b) => b.residualScore - a.residualScore

    );

    const allocated = db.prepare(`
        SELECT allocated_cents
        FROM security_budget
        WHERE id = 1
    `).get().allocated_cents;

    const planned = risks.reduce(

        (total, risk) => total + risk.cost_cents,

        0

    );

    return {

        total: risks.length,

        critical: distribution.CRITICAL,

        mitigated: risks.filter(
            risk => risk.status === "MITIGATED"
        ).length,

        overallRisk: priority.length

            ? priority[0].residualLevel

            : "NONE",

        distribution,

        budget: {

            allocatedCents: allocated,

            plannedCents: planned,

            remainingCents: allocated - planned,

            allocationPercentage: allocated > 0

                ? Number(
                    (planned / allocated * 100).toFixed(1)
                )

                : planned > 0 ? null : 0,

            overBudget: planned > allocated

        },

        linkedIncidents: risks.filter(
            risk => risk.incident_id !== null
        ).length,

        priorityRisks: priority.slice(0, 5)

    };

}

function getDashboard() {

    const activeIncidents = count(`
        SELECT COUNT(*) AS total
        FROM incidents
        WHERE status != 'Resolved'
    `);

    const resolvedIncidents = count(`
        SELECT COUNT(*) AS total
        FROM incidents
        WHERE status = 'Resolved'
    `);

    const incidentDistribution = {

        CRITICAL: 0,

        HIGH: 0,

        MEDIUM: 0,

        LOW: 0

    };

    const grouped = db.prepare(`
        SELECT
            severity,
            COUNT(*) AS total
        FROM incidents
        WHERE status != 'Resolved'
        GROUP BY severity
    `).all();

    for (const item of grouped) {

        if (Object.hasOwn(
            incidentDistribution,
            item.severity
        )) {

            incidentDistribution[item.severity] =
                item.total;

        }

    }

    const flaggedTransactions = count(`
        SELECT COUNT(*) AS total
        FROM fraud_transactions
        WHERE risk_score >= 30
    `);

    const blockedFunds = financialSum("BLOCKED");

    const heldFunds = financialSum("ON HOLD") + financialSum("VERIFIED") + financialSum("APPROVED FOR RELEASE");

    const releasedFunds = financialSum("RELEASED");

    const flaggedFunds = db.prepare(`
        SELECT COALESCE(SUM(amount_cents), 0) AS total
        FROM fraud_transactions
        WHERE risk_score >= 30
    `).get().total;

    const analyzedVolume = db.prepare(`
        SELECT COALESCE(SUM(amount_cents), 0) AS total
        FROM fraud_transactions
    `).get().total;

    const banking = {

        accounts: count(`
            SELECT COUNT(*) AS total
            FROM bank_accounts
        `),

        activeAccounts: count(`
            SELECT COUNT(*) AS total
            FROM bank_accounts
            WHERE status = 'ACTIVE'
        `),

        blockedAccounts: count(`
            SELECT COUNT(*) AS total
            FROM bank_accounts
            WHERE status = 'BLOCKED'
        `),

        totalBalanceCents: db.prepare(`
            SELECT COALESCE(SUM(balance_cents), 0)
                AS total
            FROM bank_accounts
        `).get().total,

        completedTransfers: count(`
            SELECT COUNT(*) AS total
            FROM bank_transactions
            WHERE operation_type = 'TRANSFER'
            AND status = 'COMPLETED'
        `),

        pendingTransfers: count(`
            SELECT COUNT(*) AS total
            FROM bank_transactions
            WHERE operation_type = 'TRANSFER'
            AND status = 'PENDING REVIEW'
        `)

    };

    const simulations = count(`
        SELECT COUNT(*) AS total
        FROM security_simulations
    `);

    const detected = count(`
        SELECT COUNT(*) AS total
        FROM security_simulations
        WHERE result IN ('DETECTED', 'MITIGATED')
    `);

    const mitigated = count(`
        SELECT COUNT(*) AS total
        FROM security_simulations
        WHERE result = 'MITIGATED'
    `);

    return {

        platform: "VALTHERA",

        environment: "EDUCATIONAL SIMULATION",

        generatedAt: new Date().toISOString(),

        metrics: {

            activeIncidents,

            resolvedIncidents,

            flaggedTransactions,

            blockedFundsCents: blockedFunds

        },

        incidentDistribution,

        financialExposure: {

            analyzedVolumeCents: analyzedVolume,

            flaggedFundsCents: flaggedFunds,

            blockedFundsCents: blockedFunds,

            heldFundsCents: heldFunds,

            releasedFundsCents: releasedFunds,

            totalExposureCents: blockedFunds + heldFunds

        },

        banking,

        securityOperations: {

            criticalActiveIncidents:
                incidentDistribution.CRITICAL,

            simulations,

            detected,

            mitigated,

            undetected: simulations - detected,

            detectionRate: simulations > 0

                ? Number(
                    (detected / simulations * 100)
                        .toFixed(1)
                )

                : 0

        },

        enterpriseRisk: getRiskOverview(),

        auditEvents: count(`
            SELECT COUNT(*) AS total
            FROM audit_logs
        `),

        recentIncidents: db.prepare(`
            SELECT *
            FROM incidents
            WHERE status != 'Resolved'
            ORDER BY created_at DESC, id DESC
            LIMIT 5
        `).all(),

        recentFlaggedTransactions: db.prepare(`
            SELECT *
            FROM fraud_transactions
            WHERE risk_score >= 30
            ORDER BY created_at DESC, id DESC
            LIMIT 5
        `).all(),

        recentBanking: db.prepare(`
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
            ORDER BY bt.created_at DESC, bt.id DESC
            LIMIT 5
        `).all(),

        recentSimulations: db.prepare(`
            SELECT
                s.*,
                i.reference AS incident_reference
            FROM security_simulations s
            LEFT JOIN incidents i
                ON s.incident_id = i.id
            ORDER BY s.created_at DESC, s.id DESC
            LIMIT 5
        `).all(),

        recentAudit: db.prepare(`
            SELECT
                a.id,
                a.role,
                a.module,
                a.action,
                a.record_reference,
                a.created_at
            FROM audit_logs a
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT 5
        `).all()

    };

}

router.get("/", (req, res, next) => {

    try {

        const dashboard = getDashboard();

        res.set("Cache-Control", "no-store");

        res.json({

            success: true,

            dashboard

        });

    } catch (error) {

        next(error);

    }

});

function searchRecords(sql, query) {

    return db.prepare(sql).all(query);

}

router.get("/search", (req, res, next) => {

    try {

        const query = req.query.q;

        if (
            typeof query !== "string" ||
            !query.trim() ||
            query.length > 200
        ) {

            return res.status(400).json({

                success: false,

                message: "Invalid search query."

            });

        }

        const q = query.trim().toLowerCase();

        const incidents = searchRecords(`
            SELECT *
            FROM incidents
            WHERE INSTR(LOWER(
                reference || ' ' ||
                title || ' ' ||
                description || ' ' ||
                severity || ' ' ||
                department || ' ' ||
                status
            ), ?) > 0
            ORDER BY id DESC
            LIMIT 100
        `, q);

        const fraud = searchRecords(`
            SELECT *
            FROM fraud_transactions
            WHERE INSTR(LOWER(
                reference || ' ' ||
                customer_reference || ' ' ||
                transaction_type || ' ' ||
                risk_level || ' ' ||
                status
            ), ?) > 0
            ORDER BY id DESC
            LIMIT 100
        `, q);

        const banking = searchRecords(`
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
            WHERE INSTR(LOWER(
                bt.reference || ' ' ||
                bt.operation_type || ' ' ||
                bt.status || ' ' ||
                COALESCE(source.reference, '') || ' ' ||
                COALESCE(destination.reference, '') || ' ' ||
                COALESCE(ft.reference, '')
            ), ?) > 0
            ORDER BY bt.id DESC
            LIMIT 100
        `, q);

        const simulations = searchRecords(`
            SELECT
                s.*,
                i.reference AS incident_reference
            FROM security_simulations s
            LEFT JOIN incidents i
                ON s.incident_id = i.id
            WHERE INSTR(LOWER(
                s.reference || ' ' ||
                s.scenario || ' ' ||
                s.target || ' ' ||
                s.severity || ' ' ||
                s.result || ' ' ||
                COALESCE(i.reference, '')
            ), ?) > 0
            ORDER BY s.id DESC
            LIMIT 100
        `, q);

        const risks = searchRecords(`
            SELECT
                r.*,
                i.reference AS incident_reference
            FROM risks r
            LEFT JOIN incidents i
                ON r.incident_id = i.id
            WHERE INSTR(LOWER(
                r.reference || ' ' ||
                r.title || ' ' ||
                r.description || ' ' ||
                r.category || ' ' ||
                r.owner || ' ' ||
                r.status || ' ' ||
                COALESCE(i.reference, '')
            ), ?) > 0
            ORDER BY r.id DESC
            LIMIT 100
        `, q).map(enrichRisk);

        const audit = searchRecords(`
            SELECT *
            FROM audit_logs
            WHERE INSTR(LOWER(
                role || ' ' ||
                module || ' ' ||
                action || ' ' ||
                COALESCE(record_reference, '')
            ), ?) > 0
            ORDER BY id DESC
            LIMIT 100
        `, q);

        res.set("Cache-Control", "no-store");

        res.json({

            success: true,

            query,

            returned:

                incidents.length +

                fraud.length +

                banking.length +

                simulations.length +

                risks.length +

                audit.length,

            limitPerModule: 100,

            results: {

                incidents,

                fraud,

                banking,

                simulations,

                risks,

                audit

            }

        });

    } catch (error) {

        next(error);

    }

});

module.exports = router;
