
function validRating(value) {

    return Number.isInteger(value) &&
           value >= 1 &&
           value <= 5;

}

function calculateRisk(likelihood, impact) {

    if (
        !validRating(likelihood) ||
        !validRating(impact)
    ) {

        throw new Error("Invalid risk rating.");

    }

    const score = likelihood * impact;

    let level;

    if (score >= 20) {

        level = "CRITICAL";

    } else if (score >= 12) {

        level = "HIGH";

    } else if (score >= 5) {

        level = "MEDIUM";

    } else {

        level = "LOW";

    }

    return {
        score,
        level
    };

}

function enrichRisk(risk) {

    const inherent = calculateRisk(
        risk.likelihood,
        risk.impact
    );

    const residual = calculateRisk(
        risk.residual_likelihood,
        risk.residual_impact
    );

    return {

        ...risk,

        inherentScore: inherent.score,

        inherentLevel: inherent.level,

        residualScore: residual.score,

        residualLevel: residual.level,

        scoreReduction: Number(
            (
                (inherent.score - residual.score) /
                inherent.score * 100
            ).toFixed(1)
        )

    };

}

module.exports = {
    validRating,
    calculateRisk,
    enrichRisk
};
