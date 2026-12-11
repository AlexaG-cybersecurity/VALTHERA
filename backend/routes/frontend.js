
const express = require("express");
const path = require("node:path");

const router = express.Router();

const root = path.resolve(__dirname, "../..");

const publicFiles = [
    "index.html",
    "about.html",
    "solutions.html",
    "labs.html",
    "finance.html",
    "pricing.html",
    "contact.html",
    "login.html",
    "style.css",
    "main.css",
    "script.js",
    "main.js",
    "contact.js",
    "login.js"
];

const platformFiles = [
    "session.js",
    "dashboard.html",
    "dashboard.js",
    "incidents.html",
    "incidents.js",
    "fraud.html",
    "fraud.js",
    "analytics.html",
    "analytics.js",
    "banking.html",
    "banking.js",
    "banking-risk.js",
    "operations.html",
    "operations.js",
    "risk.html",
    "risk.js",
    "risk.css",
    "audit.html",
    "audit.js",
    "reports.html",
    "reports.js",
    "reports.css",
    "platform.css",
    "workspace.js",
    "world-map.svg"
];

for (const file of publicFiles) {

    router.get("/" + file, (req, res) => {

        res.sendFile(file, {
            root,
            dotfiles: "deny"
        });

    });

}

for (const file of platformFiles) {

    router.get("/platform/" + file, (req, res) => {

        res.set("Cache-Control", "no-store");

        res.sendFile(file, {

            root: path.join(root, "platform"),

            dotfiles: "deny"

        });

    });

}

router.use(

    "/assets",

    express.static(path.join(root, "assets"), {

        dotfiles: "deny",

        index: false,

        redirect: false

    })

);

module.exports = router;

