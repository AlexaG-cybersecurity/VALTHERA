
const path = require("node:path");

require("dotenv").config({
    path: path.join(__dirname, ".env")
});

const express = require("express");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");

if (
    !process.env.JWT_SECRET ||
    !/^[a-f0-9]{128}$/i.test(process.env.JWT_SECRET)
) {

    console.error("[VALTHERA] Invalid JWT configuration.");

    process.exit(1);

}

const db = require("./database/db");

const authRoutes = require("./routes/auth");
const incidentRoutes = require("./routes/incidents");
const fraudRoutes = require("./routes/fraud");
const bankingRoutes = require("./routes/banking");
const operationsRoutes = require("./routes/operations");
const riskRoutes = require("./routes/risk");
const auditRoutes = require("./routes/audit");
const dashboardRoutes = require("./routes/dashboard");
const reportRoutes = require("./routes/reports");

const app = express();
app.get("/", (req,res) => res.redirect("/index.html"));
if (process.env.RAILWAY_ENVIRONMENT) app.set("trust proxy", 1);

const PORT = Number(process.env.PORT || 3000);

const HOST = process.env.HOST || "127.0.0.1";

app.disable("x-powered-by");

app.use(helmet());

app.use(express.json({
    limit: "100kb"
}));

app.use(rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 300,

    standardHeaders: true,

    legacyHeaders: false,

    message: {

        success: false,

        message: "Too many requests."

    }

}));

app.use("/api", (req, res, next) => {

    res.set("Cache-Control", "no-store");

    next();

});

app.get("/api", (req, res) => {

    res.json({

        success: true,

        platform: "VALTHERA",

        service:
            "Intelligence & Financial Crime Operations",

        motto:
            "Power. Precision. Protection.",

        version: "1.0.0",

        environment:
            "Local Educational Simulation",

        status: "ONLINE"

    });

});

app.get("/api/health", (req, res) => {

    try {

        db.prepare("SELECT 1 AS health").get();

        res.json({

            success: true,

            server: "ONLINE",

            database: "CONNECTED",

            engine: "SQLite",

            authentication: "ENABLED",

            timestamp: new Date().toISOString()

        });

    } catch {

        res.status(503).json({

            success: false,

            server: "ONLINE",

            database: "UNAVAILABLE"

        });

    }

});

app.get("/api/version", (req, res) => {

    res.json({

        platform: "VALTHERA",

        backendVersion: "1.0.0",

        apiVersion: "v1",

        mode: "DEMONSTRATION"

    });

});

app.use("/api/auth", authRoutes);

app.use("/api/incidents", incidentRoutes);

app.use("/api/fraud", fraudRoutes);
app.use("/api/fraud", require("./routes/fraud-approval"));

app.use("/api/banking", bankingRoutes);

app.use("/api/operations", operationsRoutes);

app.use("/api/risk", riskRoutes);

app.use("/api/audit", auditRoutes);

app.use("/api/dashboard", dashboardRoutes);

app.use("/api/reports", reportRoutes);
app.use(require("./routes/frontend"));

app.use((req, res) => {

    res.status(404).json({

        success: false,

        message: "Endpoint not found."

    });

});

app.use((error, req, res, next) => {

    if (res.headersSent) {

        return next(error);

    }

    console.error(
        "[VALTHERA] Request processing failed."
    );

    const status = error.status === 400

        ? 400

        : error.status === 413

            ? 413

            : 500;

    res.status(status).json({

        success: false,

        message: status === 400

            ? "Invalid request."

            : status === 413

                ? "Request too large."

                : "Internal server error."

    });

});

const server = app.listen(PORT, HOST, () => {

    console.log("");

    console.log(
        "========================================"
    );

    console.log(
        "              V A L T H E R A"
    );

    console.log(
        "     POWER. PRECISION. PROTECTION."
    );

    console.log(
        "========================================"
    );

    console.log("Backend Server: ONLINE");

    console.log("Database: SQLite CONNECTED");

    console.log("Authentication: ENABLED");

    console.log("RBAC Middleware: ENABLED");

    console.log("");

    console.log("REGISTERED API MODULES");

    console.log("[+] Authentication");

    console.log("[+] Incident Management");

    console.log("[+] Fraud Detection");

    console.log("[+] Digital Banking");

    console.log("[+] Security Operations");

    console.log("[+] Enterprise Risk");

    console.log("[+] Centralized Audit");

    console.log("[+] Executive Dashboard");

    console.log("[+] Reports & Export");

    console.log("");

    console.log(
        `Server: http://${HOST}:${PORT}`
    );

    console.log(
        `Health: http://${HOST}:${PORT}/api/health`
    );

    console.log(
        "========================================"
    );

    console.log("");

});

server.on("error", () => {

    console.error(
        "[VALTHERA] Server startup failed."
    );

    db.close();

    process.exit(1);

});

let shuttingDown = false;

function shutdown() {

    if (shuttingDown) {

        return;

    }

    shuttingDown = true;

    server.close(() => {

        db.close();

        process.exit(0);

    });

}

process.on("SIGINT", shutdown);

process.on("SIGTERM", shutdown);
