const eur = new Intl.NumberFormat("en-IE", {
    style: "currency",
    currency: "EUR"
});

const el = id => document.getElementById(id);
const sum = rows => rows.reduce(
    (total, transaction) =>
        total + Math.round(Number(transaction.amount) * 100),
    0
) / 100;

function addRow(target, values) {

    const row = document.createElement("tr");

    for (const value of values) {

        const cell = document.createElement("td");

        cell.textContent = value;

        row.append(cell);
    }

    target.append(row);
}

async function refreshAnalytics() {
    if (!await Valthera.ready) return;
    let rows;
    try {const d=await Valthera.api('/api/fraud'); rows=d.transactions.map(x=>({id:x.reference,amount:x.amount_cents/100,score:x.risk_score,level:x.risk_level,status:x.status}));}
    catch(e){el('analytics-status').textContent=e.message;return;}
    const n = rows.length;

    const by = status =>
        rows.filter(transaction =>
            transaction.status === status
        );

    const flagged = rows.filter(
        transaction => transaction.score >= 30
    );

    const blocked = sum(by("BLOCKED"));

    const held = sum(rows.filter(x=>["ON HOLD","VERIFIED","APPROVED FOR RELEASE"].includes(x.status)));

    const released = sum(by("RELEASED"));

    el("volume").textContent =
        eur.format(sum(rows));

    el("blocked").textContent =
        eur.format(blocked);

    el("released").textContent =
        eur.format(released);

    el("exposure").textContent =
        eur.format(blocked + held);

    el("rate").textContent = n
        ? (flagged.length / n * 100).toFixed(1) + "%"
        : "0%";

    el("average").textContent = n
        ? (
            rows.reduce(
                (total, transaction) =>
                    total + Number(transaction.score),
                0
            ) / n
        ).toFixed(1)
        : "—";

    el("analytics-status").textContent =
        n + " transactions";

    const chart = el("volume-chart");

    chart.replaceChildren();

    const statuses = [
        "APPROVED",
        "WARNING",
        "ON HOLD",
        "BLOCKED",
        "VERIFIED",
        "APPROVED FOR RELEASE",
        "REJECTED",
        "RELEASED"
    ];

    const colors = [
        "#4a9e80",
        "#d0ae60",
        "#c78b51",
        "#b63a50",
        "#7794b9", "#8db4e3", "#777777", "#71bf96"
    ];

    const max = Math.max(
        1,
        ...statuses.map(status => sum(by(status)))
    );

    statuses.forEach((status, index) => {

        const amount = sum(by(status));

        const label = document.createElement("p");

        label.textContent =
            status + " · " + eur.format(amount);

        label.style.margin = "12px 0 5px";

        label.style.fontSize = "12px";


        const track = document.createElement("div");

        track.style.cssText =
            "height:9px;" +
            "background:#303238;" +
            "border-radius:2px;";


        const bar = document.createElement("div");

        bar.style.cssText =
            "height:100%;" +
            "background:" + colors[index] + ";" +
            "width:" + amount / max * 100 + "%;";


        track.append(bar);

        chart.append(label, track);

    });

    const groups = [

        [
            "Critical",
            "#b63a50",
            rows.filter(t => t.score >= 75).length
        ],

        [
            "High",
            "#c78b51",
            rows.filter(
                t => t.score >= 50 && t.score < 75
            ).length
        ],

        [
            "Medium",
            "#d0ae60",
            rows.filter(
                t => t.score >= 30 && t.score < 50
            ).length
        ],

        [
            "Low",
            "#4a9e80",
            rows.filter(t => t.score < 30).length
        ]

    ];

    let position = 0;

    const segments = [];

    el("risk-legend").replaceChildren();

    groups.forEach(([name, color, count]) => {

        const end = position + (
            n ? count / n * 100 : 0
        );

        if (count) {

            segments.push(
                `${color} ${position}% ${end}%`
            );
        }

        position = end;

        const item = document.createElement("span");

        item.textContent = name + " " + count;

        item.style.color = color;

        el("risk-legend").append(item);

    });

    el("risk-chart").style.background =
        segments.length
            ? "conic-gradient(" + segments.join(",") + ")"
            : "#333";

    el("risk-total").textContent = n;


    const report = el("financial-report");

    report.replaceChildren();

    const financialData = [

        ["Transaction count", n],

        ["Flagged volume", eur.format(sum(flagged))],

        ["On hold", eur.format(held)],

        ["Released volume", eur.format(released)],

        ["Approved volume", eur.format(sum(by("APPROVED")))]

    ];

    financialData.forEach(row => {

        addRow(report, row);

    });

    const list = el("analytics-transactions");

    list.replaceChildren();

    rows.slice().reverse().forEach(transaction => {

        addRow(list, [

            transaction.id,

            eur.format(Number(transaction.amount)),

            transaction.score + "/100",

            transaction.status

        ]);

    });

    if (!n) {

        addRow(list, [

            "No transactions",
            "—",
            "—",
            "—"

        ]);

    }

}


// ========================================
// AUTOMATIC REFRESH
// ========================================

refreshAnalytics();

window.addEventListener(
    "pageshow",
    refreshAnalytics
);

window.addEventListener(
    "storage",
    refreshAnalytics
);
