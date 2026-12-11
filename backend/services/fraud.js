
function analyzeTransaction(amountCents, indicators = {}) {

    if (
        !Number.isSafeInteger(amountCents) ||
        amountCents <= 0 ||
        amountCents > 100000000000
    ) {

        throw new Error("Invalid transaction amount.");

    }

    let score = 0;

    const reasons = [];

    if (amountCents > 2000000) {

        score += 40;

        reasons.push("Very high transaction amount");

    } else if (amountCents > 500000) {

        score += 25;

        reasons.push("High transaction amount");

    }

    const rules = [

        ["unknownDevice", 30, "Unknown device"],

        ["unusualCountry", 25, "Unusual country"],

        ["multipleTransactions", 20, "Multiple transactions"],

        ["newRecipient", 15, "New recipient"],

        ["failedAuthentication", 40, "Failed authentication"]

    ];

    for (const [key, points, reason] of rules) {

        if (indicators[key] === true) {

            score += points;

            reasons.push(reason);

        }

    }

    score = Math.min(score, 100);

    let level;

    let status;

    if (score >= 75) {

        level = "CRITICAL";
        status = "BLOCKED";

    } else if (score >= 50) {

        level = "HIGH";
        status = "ON HOLD";

    } else if (score >= 30) {

        level = "MEDIUM";
        status = "WARNING";

    } else {

        level = "LOW";
        status = "APPROVED";

    }

    return {

        score,
        level,
        status,
        reasons

    };

}

module.exports = analyzeTransaction;
