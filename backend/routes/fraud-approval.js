
const express = require("express");
const db = require("../database/db");
const authenticate = require("../middleware/auth");
const writeAudit = require("../services/audit");

const router = express.Router();

router.use(authenticate);

const workflow = [

    {
        role: "Fraud Analyst",
        action: "VERIFY",
        status: "VERIFIED"
    },

    {
        role: "Security Manager",
        action: "APPROVE",
        status: "APPROVED FOR RELEASE"
    },

    {
        role: "Financial Director",
        action: "RELEASE",
        status: "RELEASED"
    }

];

function fail(message, status = 400) {

    const error = new Error(message);

    error.httpStatus = status;

    throw error;

}

function settleTransfer(transaction) {

    const bank = db.prepare(`
        SELECT *
        FROM bank_transactions
        WHERE fraud_transaction_id = ?
    `).get(transaction.id);

    if (!bank) {

        if (
            transaction.transaction_type ===
            "Internal Bank Transfer"
        ) {

            fail("Linked bank transfer not found.", 409);

        }

        return null;

    }

    if (
        bank.status !== "PENDING REVIEW" ||
        bank.operation_type !== "TRANSFER" ||
        bank.amount_cents !== transaction.amount_cents
    ) {

        fail("Invalid settlement state.", 409);

    }

    const source = db.prepare(`
        SELECT *
        FROM bank_accounts
        WHERE id = ?
    `).get(bank.source_account);

    const destination = db.prepare(`
        SELECT *
        FROM bank_accounts
        WHERE id = ?
    `).get(bank.destination_account);

    if (
        !source ||
        !destination ||
        source.id === destination.id
    ) {

        fail("Invalid settlement accounts.", 409);

    }

    if (
        source.status !== "ACTIVE" ||
        destination.status !== "ACTIVE"
    ) {

        fail("Settlement account is blocked.", 409);

    }

    if (
        !Number.isSafeInteger(bank.amount_cents) ||
        bank.amount_cents <= 0 ||
        source.balance_cents < bank.amount_cents
    ) {

        fail("Insufficient funds for settlement.", 409);

    }

    if (!Number.isSafeInteger(
        destination.balance_cents + bank.amount_cents
    )) {

        fail("Balance limit exceeded.", 409);

    }

    db.prepare(`
        UPDATE bank_accounts
        SET balance_cents = balance_cents - ?
        WHERE id = ?
    `).run(bank.amount_cents, source.id);

    db.prepare(`
        UPDATE bank_accounts
        SET balance_cents = balance_cents + ?
        WHERE id = ?
    `).run(bank.amount_cents, destination.id);

    const updated = db.prepare(`
        UPDATE bank_transactions
        SET status = 'COMPLETED'
        WHERE id = ?
        AND status = 'PENDING REVIEW'
    `).run(bank.id);

    if (updated.changes !== 1) {

        fail("Settlement already processed.", 409);

    }

    return bank.reference;

}

router.patch(
    "/:reference/approval",
    (req, res, next) => {

        let started = false;

        try {

            const roles = [
                "Fraud Analyst",
                "Security Manager",
                "Financial Director"
            ];

            if (!roles.includes(req.user.role)) {

                fail("Insufficient permissions.", 403);

            }

            const action = req.body?.action;

            if (
                !["VERIFY", "APPROVE", "RELEASE", "REJECT"]
                    .includes(action)
            ) {

                fail("Invalid approval action.");

            }

            db.exec("BEGIN IMMEDIATE");

            started = true;

            const transaction = db.prepare(`
                SELECT *
                FROM fraud_transactions
                WHERE reference = ?
            `).get(req.params.reference);

            if (!transaction) {

                fail("Transaction not found.", 404);

            }

            if (
                ["RELEASED", "REJECTED"]
                    .includes(transaction.status)
            ) {

                fail(
                    "Transaction already finalized.",
                    409
                );

            }

            const expectedStatuses = [
                ["BLOCKED", "ON HOLD"],
                ["VERIFIED"],
                ["APPROVED FOR RELEASE"]
            ];

            const stage = transaction.verification_stage;

            if (
                !Number.isInteger(stage) ||
                stage < 0 ||
                stage >= workflow.length ||
                !expectedStatuses[stage]
                    .includes(transaction.status)
            ) {

                fail("Invalid approval stage.", 409);

            }

            let newStatus;

            let newStage;

            let bankReference = null;

            if (action === "REJECT") {

                if (req.user.role !== "Fraud Analyst") {

                    fail(
                        "Insufficient permissions.",
                        403
                    );

                }

                newStatus = "REJECTED";

                newStage = stage;

                db.prepare(`
                    UPDATE bank_transactions
                    SET status = 'REJECTED'
                    WHERE fraud_transaction_id = ?
                    AND status = 'PENDING REVIEW'
                `).run(transaction.id);

            } else {

                const step = workflow[stage];

                if (req.user.role !== step.role) {

                    fail(
                        "Insufficient permissions.",
                        403
                    );

                }

                if (action !== step.action) {

                    fail(
                        "Invalid workflow action.",
                        409
                    );

                }

                newStatus = step.status;

                newStage = stage + 1;

                if (action === "RELEASE") {

                    bankReference =
                        settleTransfer(transaction);

                }

            }

            db.prepare(`
                UPDATE fraud_transactions
                SET
                    status = ?,
                    verification_stage = ?
                WHERE id = ?
            `).run(
                newStatus,
                newStage,
                transaction.id
            );

            writeAudit({
                userId: req.user.id,
                role: req.user.role,
                module: "Fraud Detection",
                action:
                    action + " | " + newStatus,
                reference: transaction.reference
            });

            if (bankReference) {

                writeAudit({
                    userId: req.user.id,
                    role: req.user.role,
                    module: "Digital Banking",
                    action:
                        "Approved fraud settlement | " +
                        transaction.reference,
                    reference: bankReference
                });

            }

            db.exec("COMMIT");

            started = false;

            res.json({
                success: true,
                reference: transaction.reference,
                status: newStatus,
                verificationStage: newStage,
                bankReference,
                settlementCompleted:
                    bankReference !== null
            });

        } catch (error) {

            if (started) {

                db.exec("ROLLBACK");

            }

            if (error.httpStatus) {

                if (error.httpStatus === 403) {

                    try {

                        writeAudit({
                            userId: req.user.id,
                            role: req.user.role,
                            module: "Access Control",
                            action:
                                "Unauthorized fraud approval attempt",
                            reference: req.params.reference
                        });

                    } catch {

                        console.error(
                            "Audit logging failed."
                        );

                    }

                }

                return res.status(
                    error.httpStatus
                ).json({
                    success: false,
                    message: error.message
                });

            }

            next(error);

        }

    }
);

module.exports = router;
