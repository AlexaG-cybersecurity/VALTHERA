
window.ValtheraBankRisk = {

    analyze(amount, indicators = {}) {

        let score = 0;

        const reasons = [];

        function addRisk(points, reason) {

            score += points;

            reasons.push(reason);

        }

        if (amount > 20000) {

            addRisk(40, "Large transaction amount");

        } else if (amount > 5000) {

            addRisk(25, "Elevated transaction amount");

        }

        if (indicators.unknownDevice) {

            addRisk(30, "Unknown device");

        }

        if (indicators.unusualCountry) {

            addRisk(25, "Unusual country");

        }

        if (indicators.multipleTransactions) {

            addRisk(20, "Multiple transactions");

        }

        if (indicators.newRecipient) {

            addRisk(15, "New recipient");

        }

        if (indicators.failedAuthentication) {

            addRisk(40, "Failed authentication");

        }

        score = Math.min(score, 100);

        let level = "LOW";

        let status = "APPROVED";

        let color = "#71bf96";

        if (score >= 75) {

            level = "CRITICAL";

            status = "BLOCKED";

            color = "#e15c73";

        } else if (score >= 50) {

            level = "HIGH";

            status = "ON HOLD";

            color = "#d99550";

        } else if (score >= 30) {

            level = "MEDIUM";

            status = "WARNING";

            color = "#d0ae60";

        }

        return {

            score,

            level,

            status,

            color,

            reasons

        };

    }

};

window.ValtheraBankRisk.registerTransaction = function (
    source,
    destination,
    amount,
    risk
) {

    const transactions = JSON.parse(
        localStorage.getItem("valtheraTransactions") || "[]"
    );

    const logs = JSON.parse(
        localStorage.getItem("valtheraFraudLogs") || "[]"
    );

    let nextId = Number(
        localStorage.getItem("valtheraNextTransactionId") || "1"
    );

    let id;

    do {

        id = "TX-" + String(nextId++).padStart(4, "0");

    } while (transactions.some(t => t.id === id));

    const transaction = {

        id: id,

        customer: source.id,

        amount: amount / 100,

        type: "Internal Bank Transfer",

        score: risk.score,

        reasons: risk.reasons,

        level: risk.level,

        status: risk.status,

        color: risk.color,

        message: "Bank transfer stopped before execution.",

        createdAt: new Date().toISOString(),

        verificationStage: 0,

        origin: "DIGITAL_BANKING",

        sourceAccount: source.id,

        destinationAccount: destination.id,

        amountCents: amount,

        settlementStatus: "NOT_EXECUTED"

    };

    transactions.push(transaction);

    logs.unshift({

        time: new Date().toISOString(),

        role: "VALTHERA Automated System",

        message:
            id +
            " | Bank transfer intercepted" +
            " | Risk: " + risk.score +
            " | Status: " + risk.status

    });

    localStorage.setItem(
        "valtheraNextTransactionId",
        String(nextId)
    );

    localStorage.setItem(
        "valtheraTransactions",
        JSON.stringify(transactions)
    );

    localStorage.setItem(
        "valtheraFraudLogs",
        JSON.stringify(logs)
    );

    return transaction;

};
