
(() => {

    const el = id => document.getElementById(id);

    const fraudForm = el("fraud-form");

    const history = el("transaction-history");

    const audit = el("fraud-audit");

    let user = null;

    let transactions = [];

    let busy = false;

    let selectedReference = null;

    const currency = new Intl.NumberFormat("en-IE", {
        style: "currency",
        currency: "EUR"
    });

    const colors = {
        LOW: "#71bf96",
        MEDIUM: "#d0ae60",
        HIGH: "#d99550",
        CRITICAL: "#e15c73"
    };

    const descriptions = {

        "Administrator":
            "Authorized oversight of financial risk records.",

        "Fraud Analyst":
            "Analyzes suspicious transactions and performs verification.",

        "Security Manager":
            "Reviews verified transactions and authorizes release.",

        "Financial Director":
            "Provides final financial approval and settlement.",

        "Independent Auditor":
            "Independent oversight of financial activity and audit records.",

        "Chief Information Security Officer":
            "Executive oversight of financial security operations."

    };

    const workflow = [

        {
            role: "Fraud Analyst",
            action: "VERIFY",
            label: "Fraud Investigation",
            button: "Verify Transaction"
        },

        {
            role: "Security Manager",
            action: "APPROVE",
            label: "Security Manager Approval",
            button: "Approve Transaction"
        },

        {
            role: "Financial Director",
            action: "RELEASE",
            label: "Financial Director Approval",
            button: "Release Transaction"
        }

    ];

    function createElement(tag, text, className) {

        const element = document.createElement(tag);

        if (text !== undefined) {

            element.textContent = text;

        }

        if (className) {

            element.className = className;

        }

        return element;

    }

    function money(cents) {

        return currency.format(Number(cents) / 100);

    }

    function formatTime(value) {

        if (!value) return "—";

        const date = new Date(value);

        return Number.isNaN(date.getTime())

            ? String(value)

            : date.toLocaleString("en-GB");

    }

    function showMessage(message, success = false) {

        let status = el("fraud-status");

        if (!status) {

            status = createElement(
                "p",
                "",
                "form-notice"
            );

            status.id = "fraud-status";

            status.setAttribute("role", "status");

            fraudForm.append(status);

        }

        status.textContent = message;

        status.style.color = success

            ? "#71bf96"

            : "#e15c73";

    }

    function updateRole() {

        const role = el("fraud-role");

        role.replaceChildren();

        const option = createElement(
            "option",
            user.role
        );

        option.value = user.role;

        role.append(option);

        role.disabled = true;

        el("fraud-role-description").textContent =

            descriptions[user.role] ||

            "Read-only access.";

        fraudForm.querySelectorAll(
            "input, select, button"
        ).forEach(field => {

            field.disabled =

                user.role !== "Fraud Analyst" ||

                busy;

        });

    }

    function updateCounters() {

        const suspicious = transactions.filter(
            item => Number(item.risk_score) >= 30
        );

        const blocked = transactions.filter(
            item => item.status === "BLOCKED"
        );

        const restricted = transactions.filter(
            item => [
                "BLOCKED",
                "ON HOLD",
                "VERIFIED",
                "APPROVED FOR RELEASE"
            ].includes(item.status)
        );

        const restrictedFunds = restricted.reduce(

            (total, item) =>

                total + Number(item.amount_cents),

            0

        );

        el("total-transactions").textContent =

            transactions.length;

        el("suspicious-transactions").textContent =

            suspicious.length;

        el("blocked-transactions").textContent =

            blocked.length;

        el("protected-funds").textContent =

            money(restrictedFunds);

    }

    function displayRisk(item) {

        if (!item) return;

        selectedReference = item.reference;

        const color = colors[item.risk_level] ||

            "#a6a6a6";

        el("fraud-score").textContent =

            item.risk_score + " / 100";

        el("fraud-score").style.color = color;

        el("fraud-level").textContent =

            item.risk_level + " RISK - " + item.status;

        el("fraud-level").style.color = color;

        el("risk-progress").style.width =

            Math.max(
                0,
                Math.min(100, Number(item.risk_score))
            ) + "%";

        el("risk-progress").style.background = color;

        const messages = {

            "APPROVED":
                "No significant risk indicators detected.",

            "WARNING":
                "Transaction requires additional security awareness.",

            "ON HOLD":
                "Transaction held for investigation.",

            "BLOCKED":
                "Transaction blocked by the fraud detection engine.",

            "VERIFIED":
                "Fraud verification completed. Awaiting management approval.",

            "APPROVED FOR RELEASE":
                "Awaiting final financial authorization.",

            "RELEASED":
                "Transaction release authorized by the server.",

            "REJECTED":
                "Transaction rejected. Release denied."

        };

        el("fraud-decision").textContent =

            messages[item.status] ||

            "Server transaction status: " + item.status;

    }

    function getIndicators(item) {

        try {

            const indicators =

                typeof item.risk_indicators === "string"

                    ? JSON.parse(item.risk_indicators)

                    : item.risk_indicators;

            if (!Array.isArray(indicators)) {

                return "Unavailable";

            }

            return indicators.map(value =>

                typeof value === "string"

                    ? value

                    : JSON.stringify(value)

            ).join(", ") || "None";

        } catch {

            return "Unavailable";

        }

    }

    function addWorkflow(card, item) {

        const supported = [

            "BLOCKED",

            "ON HOLD",

            "VERIFIED",

            "APPROVED FOR RELEASE",

            "RELEASED",

            "REJECTED"

        ];

        if (!supported.includes(item.status)) {

            return;

        }

        const stage = Number(
            item.verification_stage || 0
        );

        const panel = createElement("div");

        workflow.forEach((step, index) => {

            const completed = index < stage;

            const label = completed

                ? "COMPLETED | "

                : item.status === "REJECTED"

                    ? "CLOSED | "

                    : "PENDING | ";

            const row = createElement(

                "div",

                label + step.label,

                "verification-step"

            );

            row.style.color = completed

                ? "#71bf96"

                : "#a6a6a6";

            panel.append(row);

        });

        card.append(panel);

        if (item.status === "RELEASED") {

            const message = createElement(

                "p",

                "Transaction successfully released."

            );

            message.style.color = "#71bf96";

            card.append(message);

            return;

        }

        if (item.status === "REJECTED") {

            card.append(

                createElement(

                    "p",

                    "Investigation closed. Transaction rejected."

                )

            );

            return;

        }

        const step = workflow[stage];

        const validStage =

            (
                stage === 0 &&
                ["BLOCKED", "ON HOLD"].includes(item.status)
            ) ||

            (
                stage === 1 &&
                item.status === "VERIFIED"
            ) ||

            (
                stage === 2 &&
                item.status === "APPROVED FOR RELEASE"
            );

        if (!step || !validStage) return;

        const actions = createElement(

            "div",

            undefined,

            "fraud-actions"

        );

        const button = createElement(
            "button",
            step.button
        );

        button.type = "button";

        button.disabled =

            user.role !== step.role || busy;

        button.addEventListener("click", () => {

            processAction(
                item.reference,
                step.action
            );

        });

        actions.append(button);

        if (
            stage === 0 &&
            user.role === "Fraud Analyst"
        ) {

            const reject = createElement(

                "button",

                "Reject Transaction",

                "reject-button"

            );

            reject.type = "button";

            reject.disabled = busy;

            reject.addEventListener("click", () => {

                processAction(
                    item.reference,
                    "REJECT"
                );

            });

            actions.append(reject);

        }

        card.append(actions);

        if (user.role !== step.role) {

            card.append(

                createElement(

                    "p",

                    "Required role: " + step.role

                )

            );

        }

    }

    function renderTransactions() {

        history.replaceChildren();

        if (!transactions.length) {

            history.textContent =

                "No transactions analyzed yet.";

            return;

        }

        for (const item of transactions) {

            const card = createElement(

                "article",

                undefined,

                "transaction-card"

            );

            card.append(

                createElement(
                    "h4",
                    item.reference
                ),

                createElement(
                    "p",
                    "Customer: " +
                    item.customer_reference
                ),

                createElement(
                    "p",
                    "Amount: " +
                    money(item.amount_cents)
                ),

                createElement(
                    "p",
                    "Type: " +
                    item.transaction_type
                ),

                createElement(
                    "p",
                    "Risk Score: " +
                    item.risk_score + "/100"
                ),

                createElement(
                    "p",
                    "Risk Indicators: " +
                    getIndicators(item)
                ),

                createElement(
                    "p",
                    "Created: " +
                    formatTime(item.created_at)
                )

            );

            const status = createElement(

                "strong",

                item.risk_level +
                " - " +
                item.status

            );

            status.style.color =

                colors[item.risk_level] ||

                "#a6a6a6";

            card.append(status);

            if (item.incident_id) {

                card.append(

                    createElement(

                        "p",

                        "Linked cybersecurity incident: " +

                        (
                            item.incident_reference ||

                            item.incident_id
                        )

                    )

                );

            }

            addWorkflow(card, item);

            history.append(card);

        }

    }

    async function loadAudit() {

        audit.replaceChildren();

        if (!Valthera.canAccess(
            "audit.html",
            user.role
        )) {

            audit.textContent =

                "Centralized investigation logs are restricted to authorized oversight roles.";

            return;

        }

        try {

            const data = await Valthera.api(

                "/api/audit?module=Fraud%20Detection&limit=100"

            );

            if (
                !Array.isArray(data.logs) ||
                !data.logs.length
            ) {

                audit.textContent =

                    "No activity recorded yet.";

                return;

            }

            for (const log of data.logs) {

                audit.append(

                    createElement(

                        "div",

                        formatTime(log.created_at) +

                        " | " +

                        log.role +

                        " | " +

                        (log.record_reference || "—") +

                        " | " +

                        log.action,

                        "audit-entry"

                    )

                );

            }

        } catch (error) {

            audit.textContent = error.message;

        }

    }

    async function refresh(reference) {

        const data = await Valthera.api(
            "/api/fraud"
        );

        if (!Array.isArray(data.transactions)) {

            throw new Error(
                "Invalid transaction response."
            );

        }

        transactions = data.transactions;

        updateCounters();

        renderTransactions();

        const selected = transactions.find(

            item => item.reference ===
                (reference || selectedReference)

        ) || transactions[0];

        if (selected) {

            displayRisk(selected);

        }

        await loadAudit();

    }

    async function processAction(reference, action) {

        if (busy) return;

        if (
            ["RELEASE", "REJECT"].includes(action) &&
            !window.confirm(action + " " + reference + "?")
        ) {

            return;

        }

        busy = true;

        updateRole();

        renderTransactions();

        try {

            const result = await Valthera.api(

                "/api/fraud/" +

                encodeURIComponent(reference) +

                "/approval",

                {

                    method: "PATCH",

                    body: JSON.stringify({ action })

                }

            );

            const message =

                result.settlementCompleted === true

                    ? reference +
                      " | Bank settlement completed."

                    : reference +
                      " | Operation completed.";

            showMessage(message, true);

            try {

                await refresh(reference);

            } catch {

                showMessage(

                    "Operation completed. Refresh the page to reload records."

                );

            }

        } catch (error) {

            showMessage(error.message);

        } finally {

            busy = false;

            updateRole();

            renderTransactions();

        }

    }

    fraudForm.addEventListener(

        "submit",

        async event => {

            event.preventDefault();

            if (
                !user ||
                user.role !== "Fraud Analyst" ||
                busy
            ) {

                showMessage(
                    "Insufficient permissions."
                );

                return;

            }

            const customer = el("customer-id")
                .value.trim();

            const rawAmount = el("transaction-amount")
                .value.trim();

            if (
                !customer ||
                !/^\d+(?:\.\d{1,2})?$/.test(rawAmount)
            ) {

                showMessage(
                    "Please enter valid transaction data."
                );

                return;

            }

            const amountCents = Math.round(
                Number(rawAmount) * 100
            );

            if (

                !Number.isSafeInteger(amountCents) ||

                amountCents <= 0 ||

                amountCents > 100000000000

            ) {

                showMessage(
                    "Invalid transaction amount."
                );

                return;

            }

            const payload = {

                customerReference: customer,

                amountCents,

                transactionType:
                    el("transaction-type").value,

                indicators: {

                    unknownDevice:
                        el("unknown-device").checked,

                    unusualCountry:
                        el("unusual-country").checked,

                    multipleTransactions:
                        el("multiple-transactions").checked,

                    newRecipient:
                        el("new-recipient").checked,

                    failedAuthentication:
                        el("failed-authentication").checked

                }

            };

            busy = true;

            updateRole();

            renderTransactions();

            try {

                const result = await Valthera.api(

                    "/api/fraud/analyze",

                    {

                        method: "POST",

                        body: JSON.stringify(payload)

                    }

                );

                fraudForm.reset();

                showMessage(

                    "Transaction successfully analyzed by the server.",

                    true

                );

                try {

                    await refresh(
                        result.transaction?.reference
                    );

                } catch {

                    showMessage(

                        "Transaction analyzed. Refresh the page to reload records."

                    );

                }

            } catch (error) {

                showMessage(error.message);

            } finally {

                busy = false;

                updateRole();

                renderTransactions();

            }

        }

    );

    async function initialize() {

        user = await Valthera.ready;

        if (!user) return;

        updateRole();

        try {

            await refresh();

        } catch (error) {

            history.textContent =

                "Unable to load transaction records.";

            showMessage(error.message);

            for (const id of [

                "total-transactions",

                "suspicious-transactions",

                "blocked-transactions",

                "protected-funds"

            ]) {

                el(id).textContent = "—";

            }

        }

    }

    initialize();

})();
