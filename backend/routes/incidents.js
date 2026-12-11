
const express = require("express");
const db = require("../database/db");
const authenticate = require("../middleware/auth");
const authorize = require("../middleware/rbac");
const writeAudit = require("../services/audit");

const router = express.Router();

router.use(authenticate);

const readRoles = [
    "Administrator",
    "Junior Analyst",
    "Senior Analyst",
    "Independent Auditor",
    "Security Manager",
    "Chief Information Security Officer"
];

router.get("/", authorize(...readRoles), (req, res, next) => {

    try {

        const incidents = db.prepare(`
            SELECT *
            FROM incidents
            ORDER BY id DESC
        `).all();

        res.set("Cache-Control", "no-store");

        res.json({
            success: true,
            total: incidents.length,
            incidents
        });

    } catch (error) {

        next(error);

    }

});

router.post("/", authorize("Junior Analyst"), (req, res, next) => {

    try {

        const {
            title,
            description,
            severity,
            department
        } = req.body || {};

        if (
            typeof title !== "string" ||
            typeof description !== "string" ||
            typeof department !== "string" ||
            !title.trim() ||
            !description.trim() ||
            !department.trim() ||
            title.length > 200 ||
            description.length > 4000 ||
            department.length > 100 ||
            !["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(severity)
        ) {

            return res.status(400).json({
                success: false,
                message: "Invalid incident data."
            });

        }

        db.exec("BEGIN IMMEDIATE");

        let incident;

        try {

            const latest = db.prepare(`
                SELECT COALESCE(MAX(id), 0) AS last_id
                FROM incidents
            `).get();

            let number = latest.last_id + 1;

            let reference;

            do {

                reference =
                    "INC-" + String(number++).padStart(3, "0");

            } while (

                db.prepare(`
                    SELECT id FROM incidents
                    WHERE reference = ?
                `).get(reference)

            );

            const result = db.prepare(`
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
                reference,
                title.trim(),
                description.trim(),
                severity,
                department.trim(),
                "Registered",
                req.user.id,
                new Date().toISOString()
            );

            writeAudit({
                userId: req.user.id,
                role: req.user.role,
                module: "Incidents",
                action: "Incident registered",
                reference
            });

            incident = db.prepare(`
                SELECT * FROM incidents
                WHERE id = ?
            `).get(result.lastInsertRowid);

            db.exec("COMMIT");

        } catch (error) {

            db.exec("ROLLBACK");

            throw error;

        }

        res.status(201).json({
            success: true,
            message: "Incident registered successfully.",
            incident
        });

    } catch (error) {

        next(error);

    }

});

const workflow = {

    "Registered": {
        role: "Senior Analyst",
        next: "Under Investigation",
        action: "Start Investigation"
    },

    "Under Investigation": {
        role: "Senior Analyst",
        next: "Awaiting Verification",
        action: "Submit Remediation"
    },

    "Awaiting Verification": {
        role: "Independent Auditor",
        next: "Awaiting Manager Approval",
        action: "Verify Remediation"
    },

    "Awaiting Manager Approval": {
        role: "Security Manager",
        next: "Awaiting CISO Approval",
        action: "Approve Remediation"
    },

    "Awaiting CISO Approval": {
        role: "Chief Information Security Officer",
        next: "Resolved",
        action: "Resolve Incident"
    }

};

router.patch("/:reference/status", (req, res, next) => {

    try {

        const incident = db.prepare(`
            SELECT * FROM incidents
            WHERE reference = ?
        `).get(req.params.reference);

        if (!readRoles.includes(req.user.role)) {

            writeAudit({
                userId: req.user.id,
                role: req.user.role,
                module: "Access Control",
                action: "Unauthorized incident modification attempt"
            });

            return res.status(403).json({
                success: false,
                message: "Insufficient permissions."
            });

        }

        if (!incident) {

            return res.status(404).json({
                success: false,
                message: "Incident not found."
            });

        }

        const step = workflow[incident.status];

        if (!step || !Object.hasOwn(workflow, incident.status)) {

            return res.status(409).json({
                success: false,
                message: "Incident cannot be advanced."
            });

        }

        if (req.user.role !== step.role) {

            writeAudit({
                userId: req.user.id,
                role: req.user.role,
                module: "Access Control",
                action: "Unauthorized workflow action",
                reference: incident.reference
            });

            return res.status(403).json({
                success: false,
                message: "Insufficient permissions."
            });

        }

        if (req.body?.action !== step.action) {

            return res.status(400).json({
                success: false,
                message: "Invalid workflow action."
            });

        }

        db.exec("BEGIN IMMEDIATE");

        try {

            const updated = db.prepare(`
                UPDATE incidents
                SET status = ?, updated_at = ?
                WHERE id = ? AND status = ?
            `).run(
                step.next,
                new Date().toISOString(),
                incident.id,
                incident.status
            );

            if (updated.changes !== 1) {

                db.exec("ROLLBACK");

                return res.status(409).json({
                    success: false,
                    message: "Incident status has changed."
                });

            }

            writeAudit({
                userId: req.user.id,
                role: req.user.role,
                module: "Incidents",
                action: step.action + " | " + step.next,
                reference: incident.reference
            });

            db.exec("COMMIT");

        } catch (error) {

            db.exec("ROLLBACK");

            throw error;

        }

        res.json({
            success: true,
            reference: incident.reference,
            status: step.next,
            message: "Incident status updated."
        });

    } catch (error) {

        next(error);

    }

});

module.exports = router;
