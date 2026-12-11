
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
    "Financial Director",
    "Fraud Analyst",
    "Independent Auditor",
    "Chief Information Security Officer"
];

function nextReference(table, prefix) {

    const queries = {
        bank_accounts: "SELECT reference FROM bank_accounts",
        bank_transactions: "SELECT reference FROM bank_transactions",
        fraud_transactions: "SELECT reference FROM fraud_transactions"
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

    return prefix + String(maximum + 1).padStart(
        table === "fraud_transactions" ? 4 : 6,
        "0"
    );

}

function validAmount(amount, allowZero = false) {

    return Number.isSafeInteger(amount) &&
        amount <= 100000000000 &&
        (allowZero ? amount >= 0 : amount > 0);

}

function fail(message, status = 400) {

    const error = new Error(message);

    error.httpStatus = status;

    throw error;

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

function handleError(error, res, next) {

    if (error.httpStatus) {

        return res.status(error.httpStatus).json({
            success: false,
            message: error.message
        });

    }

    next(error);

}

function getAccount(reference) {

    return db.prepare(`
        SELECT *
        FROM bank_accounts
        WHERE reference = ?
    `).get(reference);

}

function recordTransaction({
    source = null,
    destination = null,
    type,
    amount,
    user
}) {

    const reference = nextReference(
        "bank_transactions",
        "BNK-TX-"
    );

    db.prepare(`
        INSERT INTO bank_transactions (
            reference,
            source_account,
            destination_account,
            operation_type,
            amount_cents,
            status,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
        reference,
        source,
        destination,
        type,
        amount,
        "COMPLETED",
        new Date().toISOString()
    );

    writeAudit({
        userId: user.id,
        role: user.role,
        module: "Digital Banking",
        action:
            type + " | EUR " +
            (amount / 100).toFixed(2),
        reference
    });

    return reference;

}

router.get(
    "/accounts",
    authorize(...readRoles),
    (req, res, next) => {

        try {

            const accounts = db.prepare(`
                SELECT *
                FROM bank_accounts
                ORDER BY id DESC
            `).all();

            res.set("Cache-Control", "no-store");

            res.json({
                success: true,
                total: accounts.length,
                accounts
            });

        } catch (error) {

            next(error);

        }

    }
);

router.get(
    "/transactions",
    authorize(...readRoles),
    (req, res, next) => {

        try {

            const transactions = db.prepare(`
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

    }
);

router.post(
    "/accounts",
    authorize("Financial Director"),
    (req, res, next) => {

        try {

            const {
                customerName,
                accountType,
                initialBalanceCents = 0
            } = req.body || {};

            if (
                typeof customerName !== "string" ||
                !customerName.trim() ||
                customerName.length > 100 ||
                ![
                    "Personal",
                    "Business",
                    "Savings",
                    "Corporate"
                ].includes(accountType) ||
                !validAmount(initialBalanceCents, true)
            ) {

                fail("Invalid account data.");

            }

            const account = atomic(() => {

                const reference = nextReference(
                    "bank_accounts",
                    "ACC-"
                );

                const iban = "DEMO-VLTH-" +
                    reference.split("-").pop().padStart(12, "0");

                const result = db.prepare(`
                    INSERT INTO bank_accounts (
                        reference,
                        customer_name,
                        iban,
                        account_type,
                        balance_cents,
                        status,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                `).run(
                    reference,
                    customerName.trim(),
                    iban,
                    accountType,
                    initialBalanceCents,
                    "ACTIVE",
                    new Date().toISOString()
                );

                writeAudit({
                    userId: req.user.id,
                    role: req.user.role,
                    module: "Digital Banking",
                    action: "Bank account created",
                    reference
                });

                if (initialBalanceCents > 0) {

                    recordTransaction({
                        destination: Number(result.lastInsertRowid),
                        type: "INITIAL FUNDING",
                        amount: initialBalanceCents,
                        user: req.user
                    });

                }

                return getAccount(reference);

            });

            res.status(201).json({
                success: true,
                account
            });

        } catch (error) {

            handleError(error, res, next);

        }

    }
);

router.patch(
    "/accounts/:reference/status",
    authorize("Financial Director"),
    (req, res, next) => {

        try {

            const status = req.body?.status;

            if (!["ACTIVE", "BLOCKED"].includes(status)) {

                fail("Invalid account status.");

            }

            const account = atomic(() => {

                const current = getAccount(
                    req.params.reference
                );

                if (!current) {

                    fail("Account not found.", 404);

                }

                db.prepare(`
                    UPDATE bank_accounts
                    SET status = ?
                    WHERE id = ?
                `).run(status, current.id);

                writeAudit({
                    userId: req.user.id,
                    role: req.user.role,
                    module: "Digital Banking",
                    action: "Account status changed to " + status,
                    reference: current.reference
                });

                return getAccount(current.reference);

            });

            res.json({
                success: true,
                account
            });

        } catch (error) {

            handleError(error, res, next);

        }

    }
);

router.post(
    "/operations",
    authorize("Financial Director"),
    (req, res, next) => {

        try {

            const {
                sourceReference,
                destinationReference,
                operationType,
                amountCents
            } = req.body || {};

            if (
                typeof sourceReference !== "string" ||
                !["DEPOSIT", "WITHDRAWAL", "TRANSFER"]
                    .includes(operationType) ||
                !validAmount(amountCents)
            ) {

                fail("Invalid financial operation.");

            }

            const result = atomic(() => {

                const source = getAccount(sourceReference);

                if (!source) {

                    fail("Account not found.", 404);

                }

                if (source.status !== "ACTIVE") {

                    fail("Account is blocked.", 409);

                }

                if (operationType === "DEPOSIT") {

                    if (!Number.isSafeInteger(
                        source.balance_cents + amountCents
                    )) {

                        fail("Balance limit exceeded.");

                    }

                    db.prepare(`
                        UPDATE bank_accounts
                        SET balance_cents = balance_cents + ?
                        WHERE id = ?
                    `).run(amountCents, source.id);

                    return {
                        status: "COMPLETED",
                        reference: recordTransaction({
                            destination: source.id,
                            type: "DEPOSIT",
                            amount: amountCents,
                            user: req.user
                        })
                    };

                }

                if (source.balance_cents < amountCents) {

                    fail("Insufficient funds.", 409);

                }

                if (operationType === "WITHDRAWAL") {

                    db.prepare(`
                        UPDATE bank_accounts
                        SET balance_cents = balance_cents - ?
                        WHERE id = ?
                    `).run(amountCents, source.id);

                    return {
                        status: "COMPLETED",
                        reference: recordTransaction({
                            source: source.id,
                            type: "WITHDRAWAL",
                            amount: amountCents,
                            user: req.user
                        })
                    };

                }

                if (typeof destinationReference !== "string") {

                    fail("Destination account required.");

                }

                const destination = getAccount(
                    destinationReference
                );

                if (!destination) {

                    fail("Destination account not found.", 404);

                }

                if (source.id === destination.id) {

                    fail("Accounts must be different.");

                }

                if (destination.status !== "ACTIVE") {

                    fail("Destination account is blocked.", 409);

                }

                if (!Number.isSafeInteger(
                    destination.balance_cents + amountCents
                )) {

                    fail("Balance limit exceeded.");

                }

                const previousTransfer = db.prepare(`
                    SELECT id
                    FROM bank_transactions
                    WHERE source_account = ?
                    AND destination_account = ?
                    AND operation_type = 'TRANSFER'
                    AND status = 'COMPLETED'
                    LIMIT 1
                `).get(source.id, destination.id);

                const risk = analyzeTransaction(
                    amountCents,
                    {
                        newRecipient: !previousTransfer
                    }
                );

                if (risk.score >= 50) {

                    const reference = nextReference(
                        "fraud_transactions",
                        "TX-"
                    );

                    const fraud = db.prepare(`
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
                            created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    `).run(
                        reference,
                        source.reference,
                        amountCents,
                        "Internal Bank Transfer",
                        risk.score,
                        risk.level,
                        risk.status,
                        JSON.stringify(risk.reasons),
                        0,
                        new Date().toISOString()
                    );

                    const bankReference = nextReference(
                        "bank_transactions",
                        "BNK-TX-"
                    );

                    db.prepare(`
                        INSERT INTO bank_transactions (
                            reference,
                            source_account,
                            destination_account,
                            operation_type,
                            amount_cents,
                            status,
                            fraud_transaction_id,
                            created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    `).run(
                        bankReference,
                        source.id,
                        destination.id,
                        "TRANSFER",
                        amountCents,
                        "PENDING REVIEW",
                        Number(fraud.lastInsertRowid),
                        new Date().toISOString()
                    );

                    writeAudit({
                        userId: req.user.id,
                        role: req.user.role,
                        module: "Fraud Detection",
                        action:
                            "Bank transfer held for review | Risk: " +
                            risk.score,
                        reference
                    });

                    writeAudit({
                        userId: req.user.id,
                        role: req.user.role,
                        module: "Digital Banking",
                        action: "Transfer pending fraud review",
                        reference: bankReference
                    });

                    return {
                        status: "PENDING REVIEW",
                        reference: bankReference,
                        fraudReference: reference,
                        risk
                    };

                }

                if (
                    risk.status === "WARNING" &&
                    req.body.confirmRiskWarning !== true
                ) {

                    return {
                        status: "WARNING",
                        risk,
                        message: "Risk warning confirmation required."
                    };

                }

                db.prepare(`
                    UPDATE bank_accounts
                    SET balance_cents = balance_cents - ?
                    WHERE id = ?
                `).run(amountCents, source.id);

                db.prepare(`
                    UPDATE bank_accounts
                    SET balance_cents = balance_cents + ?
                    WHERE id = ?
                `).run(amountCents, destination.id);

                return {
                    status: "COMPLETED",
                    reference: recordTransaction({
                        source: source.id,
                        destination: destination.id,
                        type: "TRANSFER",
                        amount: amountCents,
                        user: req.user
                    }),
                    risk
                };

            });

            res.status(
                result.status === "PENDING REVIEW"
                    ? 202
                    : result.status === "WARNING"
                        ? 409
                        : 201
            ).json({
                success: result.status !== "WARNING",
                ...result
            });

        } catch (error) {

            if (error.httpStatus) {

                try {

                    writeAudit({
                        userId: req.user.id,
                        role: req.user.role,
                        module: "Digital Banking",
                        action: "Operation rejected | " + error.message
                    });

                } catch {

                    console.error("[VALTHERA] Audit logging failed.");

                }

            }

            handleError(error, res, next);

        }

    }
);

module.exports = router;
