
const securityEvents = [
    {
        name: "Successful authentication",
        risk: "LOW"
    },
    {
        name: "Five failed login attempts",
        risk: "MEDIUM"
    },
    {
        name: "Unknown device detected",
        risk: "HIGH"
    },
    {
        name: "Unauthorized administrator privilege change",
        risk: "CRITICAL"
    },
    {
        name: "Unusual financial transaction - €50,000",
        risk: "CRITICAL"
    }
];

let totalEvents = 0;
let suspiciousEvents = 0;
let criticalEvents = 0;
let overallRisk = "LOW";

const riskPriority = {
    LOW: 1,
    MEDIUM: 2,
    HIGH: 3,
    CRITICAL: 4
};

const scanButton = document.getElementById("scan-button");
const eventLog = document.getElementById("event-log");

function runSecurityScan() {

    const randomIndex = Math.floor(
        Math.random() * securityEvents.length
    );

    const event = securityEvents[randomIndex];

    totalEvents++;

    if (event.risk !== "LOW") {
        suspiciousEvents++;
    }

    if (event.risk === "CRITICAL") {
        criticalEvents++;
    }

    if (riskPriority[event.risk] > riskPriority[overallRisk]) {
        overallRisk = event.risk;
    }

    if (totalEvents === 1) {
        eventLog.textContent = "";
    }

    const eventRow = document.createElement("div");
    eventRow.className = "event-row";

    const eventName = document.createElement("span");
    eventName.textContent =
        new Date().toLocaleTimeString() + " | " + event.name;

    const eventRisk = document.createElement("strong");
    eventRisk.textContent = event.risk;
    eventRisk.className = event.risk.toLowerCase();

    eventRow.append(eventName, eventRisk);
    eventLog.prepend(eventRow);

    document.getElementById("total-events").textContent =
        totalEvents;

    document.getElementById("suspicious-events").textContent =
        suspiciousEvents;

    document.getElementById("critical-events").textContent =
        criticalEvents;

    const riskDisplay = document.getElementById("risk-level");

    riskDisplay.textContent = overallRisk;
    riskDisplay.className = overallRisk.toLowerCase();
}

scanButton.addEventListener("click", runSecurityScan);
