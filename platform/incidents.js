
(() => {

    const el = id => document.getElementById(id);

    const incidentForm = el("incident-form");
    const incidentList = el("incident-list");
    const incidentAudit = el("incident-audit");
    const incidentStatus = el("incident-status");
    const roleDescription = el("role-description");

    let user = null;
    let incidents = [];
    let linkedRisks = [];
    let risksAvailable = false;
    let busy = false;

    const descriptions = {

        "Administrator":
            "Authorized access to incident records.",

        "Junior Analyst":
            "Registers and reports cybersecurity incidents.",

        "Senior Analyst":
            "Investigates incidents and submits remediation.",

        "Independent Auditor":
            "Performs independent verification.",

        "Security Manager":
            "Reviews and approves verified incidents.",

        "Chief Information Security Officer":
            "Provides final security approval."

    };

    const workflow = {

        "Registered": {
            role: "Senior Analyst",
            action: "Start Investigation",
            next: "Under Investigation"
        },

        "Under Investigation": {
            role: "Senior Analyst",
            action: "Submit Remediation",
            next: "Awaiting Verification"
        },

        "Awaiting Verification": {
            role: "Independent Auditor",
            action: "Verify Remediation",
            next: "Awaiting Manager Approval"
        },

        "Awaiting Manager Approval": {
            role: "Security Manager",
            action: "Approve Remediation",
            next: "Awaiting CISO Approval"
        },

        "Awaiting CISO Approval": {
            role: "Chief Information Security Officer",
            action: "Resolve Incident",
            next: "Resolved"
        }

    };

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

    function formatTime(value) {

        if (!value) return "—";

        const date = new Date(value);

        return Number.isNaN(date.getTime())

            ? String(value)

            : date.toLocaleString("en-GB");

    }

    function showStatus(message, success = false) {

        incidentStatus.textContent = message;

        incidentStatus.style.color = success

            ? "#71bf96"

            : "#e15c73";

    }

    function updateCounters() {

        const active = incidents.filter(
            item => item.status !== "Resolved"
        );

        el("active-count").textContent = active.length;

        el("critical-count").textContent = active.filter(
            item => item.severity === "CRITICAL"
        ).length;

        el("pending-count").textContent = active.filter(
            item => [
                "Awaiting Manager Approval",
                "Awaiting CISO Approval"
            ].includes(item.status)
        ).length;

        el("resolved-count").textContent = incidents.filter(
            item => item.status === "Resolved"
        ).length;

    }

    function updateRole() {

        const roleInput = el("current-role");

        roleInput.replaceChildren();

        const option = createElement(
            "option",
            user.role
        );

        option.value = user.role;

        roleInput.append(option);

        roleInput.disabled = true;

        roleDescription.textContent =
            descriptions[user.role] ||
            "Read-only access.";

        incidentForm.querySelectorAll(
            "input, select, textarea, button"
        ).forEach(field => {

            field.disabled =
                user.role !== "Junior Analyst" ||
                busy;

        });

    }

    async function loadAudit() {

        incidentAudit.replaceChildren();

        if (!Valthera.canAccess(
            "audit.html",
            user.role
        )) {

            incidentAudit.textContent =
                "Centralized audit records are restricted to authorized oversight roles.";

            return;

        }

        try {

            const response = await Valthera.api(
                "/api/audit?module=Incidents&limit=100"
            );

            if (!response.logs.length) {

                incidentAudit.textContent =
                    "No activity recorded yet.";

                return;

            }

            for (const log of response.logs) {

                const entry = createElement(
                    "div",

                    formatTime(log.created_at) +
                    " | " +
                    log.role +
                    " | " +
                    (log.record_reference || "—") +
                    " | " +
                    log.action,

                    "audit-entry"
                );

                incidentAudit.append(entry);

            }

        } catch (error) {

            incidentAudit.textContent = error.message;

        }

    }

    async function loadRisks() {

        linkedRisks = [];

        risksAvailable = false;

        if (!Valthera.canAccess(
            "risk.html",
            user.role
        )) {

            return;

        }

        try {

            const response = await Valthera.api(
                "/api/risk"
            );

            linkedRisks = response.risks;

            risksAvailable = true;

        } catch {

            risksAvailable = false;

        }

    }

    function renderIncidents() {

        incidentList.replaceChildren();

        if (!incidents.length) {

            incidentList.textContent =
                "No incidents registered yet.";

            return;

        }

        const requested = new URLSearchParams(
            location.search
        ).get("incident");

        const ordered = incidents.slice();

        if (requested) {

            ordered.sort(
                (a, b) =>
                    Number(b.reference === requested) -
                    Number(a.reference === requested)
            );

        }

        for (const incident of ordered) {

            const card = createElement(
                "article",
                undefined,
                "incident-card"
            );

            const header = createElement(
                "div",
                undefined,
                "incident-card-header"
            );

            header.append(

                createElement(
                    "span",
                    incident.reference
                ),

                createElement(
                    "strong",
                    incident.severity,
                    "severity-" +
                    incident.severity.toLowerCase()
                )

            );

            card.append(

                header,

                createElement(
                    "h4",
                    incident.title
                ),

                createElement(
                    "p",
                    "Department: " +
                    incident.department
                ),

                createElement(
                    "p",
                    "Description: " +
                    incident.description
                ),

                createElement(
                    "p",
                    "Status: " +
                    incident.status
                ),

                createElement(
                    "p",
                    "Created: " +
                    formatTime(incident.created_at)
                )

            );

            if (incident.updated_at) {

                card.append(

                    createElement(
                        "p",
                        "Last updated: " +
                        formatTime(incident.updated_at)
                    )

                );

            }

            if (risksAvailable) {

                const risk = linkedRisks.find(
                    item =>
                        item.incident_id === incident.id
                );

                if (risk) {

                    card.append(

                        createElement(
                            "p",
                            "Linked Risk: " +
                            risk.reference
                        )

                    );

                }

            }

            const step = workflow[incident.status];

            if (step) {

                const actions = createElement(
                    "div",
                    undefined,
                    "incident-actions"
                );

                const button = createElement(
                    "button",
                    step.action
                );

                button.type = "button";

                button.disabled =
                    user.role !== step.role || busy;

                if (
                    incident.status ===
                    "Awaiting Verification"
                ) {

                    button.classList.add(
                        "verify-button"
                    );

                }

                button.addEventListener(
                    "click",
                    () => changeStatus(
                        incident.reference,
                        step.action
                    )
                );

                actions.append(button);

                card.append(actions);

                if (user.role !== step.role) {

                    card.append(

                        createElement(
                            "p",
                            "Required role: " +
                            step.role
                        )

                    );

                }

            } else if (incident.status === "Resolved") {

                card.append(

                    createElement(
                        "strong",
                        "Incident successfully resolved.",
                        "severity-low"
                    )

                );

            }

            incidentList.append(card);

        }

    }

    async function refresh() {

        const response = await Valthera.api(
            "/api/incidents"
        );

        incidents = response.incidents;

        await loadRisks();

        updateCounters();

        renderIncidents();

        await loadAudit();

    }

    async function changeStatus(reference, action) {

        if (busy) return;

        busy = true;

        renderIncidents();

        updateRole();

        try {

            const response = await Valthera.api(

                "/api/incidents/" +
                encodeURIComponent(reference) +
                "/status",

                {
                    method: "PATCH",
                    body: JSON.stringify({ action })
                }

            );

            showStatus(
                reference + " | " + response.status,
                true
            );

            try {

                await refresh();

            } catch {

                showStatus(
                    "Incident updated. Refresh the page to reload records."
                );

            }

        } catch (error) {

            showStatus(error.message);

        } finally {

            busy = false;

            updateRole();

            renderIncidents();

        }

    }

    incidentForm.addEventListener(
        "submit",
        async event => {

            event.preventDefault();

            if (
                !user ||
                user.role !== "Junior Analyst" ||
                busy
            ) {

                showStatus(
                    "Insufficient permissions."
                );

                return;

            }

            const payload = {

                title:
                    el("incident-title").value.trim(),

                description:
                    el("incident-description").value.trim(),

                severity:
                    el("incident-severity").value,

                department:
                    el("incident-department").value

            };

            if (
                !payload.title ||
                !payload.description
            ) {

                showStatus(
                    "Please complete all required fields."
                );

                return;

            }

            busy = true;

            updateRole();

            try {

                const response = await Valthera.api(

                    "/api/incidents",

                    {
                        method: "POST",
                        body: JSON.stringify(payload)
                    }

                );

                incidentForm.reset();

                showStatus(

                    response.incident.reference +
                    " successfully registered.",

                    true

                );

                try {

                    await refresh();

                } catch {

                    showStatus(
                        "Incident registered. Refresh the page to reload records."
                    );

                }

            } catch (error) {

                showStatus(error.message);

            } finally {

                busy = false;

                updateRole();

                renderIncidents();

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

            incidentList.textContent =
                "Unable to load server records.";

            showStatus(error.message);

            for (const id of [
                "active-count",
                "critical-count",
                "pending-count",
                "resolved-count"
            ]) {

                el(id).textContent = "—";

            }

        }

    }

    initialize();

})();
