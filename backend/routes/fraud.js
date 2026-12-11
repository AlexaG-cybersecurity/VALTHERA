
const express = require("express");

const db = require("../database/db");

const authenticate = require("../middleware/auth");

const authorize = require("../middleware/rbac");

const writeAudit = require("../services/audit");

const analyzeTransaction = require("../services/fraud");

const router = express.Router();

router.use(authenticate);

const readRoles = [

    "Administrator",

    "Fraud Analyst",

    "Security Manager",

    "Financial Director",

    "Independent Auditor",

    "Chief Information Security Officer"

];

function nextReference(table, prefix) {

    const queries = {

        incidents: "SELECT reference FROM incidents",

        fraud_transactions:
            "SELECT reference FROM fraud_transactions"

    };

    if (!Object.hasOwn(queries, table)) {

        throw new Error("Invalid reference source.");

    }

    const records = db.prepare(queries[table]).all();

    const maximum = records.reduce((max, record) => {

        const number = Number(
            record.reference.split("-").pop()
        );

        return Number.isSafeInteger(number)

            ? Math.max(max, number)

            : max;

    }, 0);

    return prefix +

        String(maximum + 1).padStart(

            table === "incidents" ? 3 : 4,

            "0"

        );

}

router.get("/", authorize(...readRoles), (req, res, next) => {

    try {

        const transactions = db.prepare(`

            SELECT *

            FROM fraud_transactions

            ORDER BY id DESC

        `).all();

        res.set("Cache-Control", "no-store");

        res.json({

            success: true,

            total: transactions.length,

            transactions

        });

    } catch (error) {

        next(error);

    }

});

router.post(
    "/analyze",
    authorize("Fraud Analyst"),
    (req, res, next) => {

        try {

            const {

                customerReference,

                amountCents,

                transactionType,

                indicators = {}

            } = req.body || {};

            if (

                typeof customerReference !== "string" ||

                !customerReference.trim() ||

                customerReference.length > 100 ||

                !Number.isSafeInteger(amountCents) ||

                amountCents <= 0 ||

                amountCents > 100000000000 ||

                ![

                    "Bank Transfer",

                    "Card Payment",

                    "ATM Withdrawal",

                    "International Transfer"

                ].includes(transactionType) ||

                !indicators ||

                typeof indicators !== "object" ||

                Array.isArray(indicators)

            ) {

                return res.status(400).json({

                    success: false,

                    message: "Invalid transaction data."

                });

            }

            const allowedIndicators = [

                "unknownDevice",

                "unusualCountry",

                "multipleTransactions",

                "newRecipient",

                "failedAuthentication"

            ];

            if (

                Object.entries(indicators).some(

                    ([key, value]) =>

                        !allowedIndicators.includes(key) ||

                        typeof value !== "boolean"

                )

            ) {

                return res.status(400).json({

                    success: false,

                    message: "Invalid risk indicators."

                });

            }

            const risk = analyzeTransaction(

                amountCents,

                indicators

            );

            db.exec("BEGIN IMMEDIATE");

            let transaction;

            let incidentReference = null;

            try {

                const reference = nextReference(

                    "fraud_transactions",

                    "TX-"

                );

                let incidentId = null;

                if (risk.level === "CRITICAL") {

                    incidentReference = nextReference(

                        "incidents",

                        "INC-"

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

                        "Critical Financial Transaction",

                        "Transaction: " + reference +

                        " | Customer: " + customerReference +

                        " | Risk score: " + risk.score +

                        "/100 | Indicators: " +

                        risk.reasons.join(", "),

                        "CRITICAL",

                        "Financial Security",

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

                            "Financial incident automatically registered",

                        reference: incidentReference

                    });

                }

                const result = db.prepare(`

                    INSERT INTO fraud_transactions (

                        reference,

                        customer_reference,

                        amount_cents,

                        transaction_type,

                        risk_score,

                        risk_level,

                        status,

                        risk_indicators,

                        verification_stage,

                        incident_id,

                        created_at

                    )

                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

                `).run(

                    reference,

                    customerReference.trim(),

                    amountCents,

                    transactionType,

                    risk.score,

                    risk.level,

                    risk.status,

                    JSON.stringify(risk.reasons),

                    0,

                    incidentId,

                    new Date().toISOString()

                );

                writeAudit({

                    userId: req.user.id,

                    role: req.user.role,

                    module: "Fraud Detection",

                    action:

                        "Transaction analyzed | Risk: " +

                        risk.score +

                        "/100 | Status: " +

                        risk.status,

                    reference

                });

                transaction = db.prepare(`

                    SELECT *

                    FROM fraud_transactions

                    WHERE id = ?

                `).get(result.lastInsertRowid);

                db.exec("COMMIT");

            } catch (error) {

                db.exec("ROLLBACK");

                throw error;

            }

            res.status(201).json({

                success: true,

                transaction,

                incidentReference

            });

        } catch (error) {

            next(error);

        }

    }

);

module.exports = router;
