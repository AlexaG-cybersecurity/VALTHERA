
(() => {

    const executive = [
        "Administrator",
        "Independent Auditor",
        "Chief Information Security Officer"
    ];

    const permissions = {

        "dashboard.html": executive,

        "incidents.html": [
            ...executive,
            "Junior Analyst",
            "Senior Analyst",
            "Security Manager"
        ],

        "fraud.html": [
            ...executive,
            "Fraud Analyst",
            "Security Manager",
            "Financial Director"
        ],

        "analytics.html": [
            ...executive,
            "Fraud Analyst",
            "Security Manager",
            "Financial Director"
        ],

        "banking.html": [
            ...executive,
            "Financial Director",
            "Fraud Analyst"
        ],

        "operations.html": [
            ...executive,
            "Red Team Operator",
            "Blue Team Operator",
            "Security Manager"
        ],

        "risk.html": [
            ...executive,
            "Risk Manager",
            "Financial Director",
            "Security Manager"
        ],

        "audit.html": executive,

        "reports.html": executive

    };

    const homePages = {

        "Administrator": "dashboard.html",

        "Junior Analyst": "incidents.html",

        "Senior Analyst": "incidents.html",

        "Independent Auditor": "dashboard.html",

        "Security Manager": "incidents.html",

        "Chief Information Security Officer": "dashboard.html",

        "Fraud Analyst": "fraud.html",

        "Financial Director": "banking.html",

        "Risk Manager": "risk.html",

        "Red Team Operator": "operations.html",

        "Blue Team Operator": "operations.html"

    };

    let currentUser = null;

    function clearSession() {

        sessionStorage.removeItem("valtheraToken");

        sessionStorage.removeItem("valtheraUser");

        currentUser = null;

    }

    function logout() {

        document.documentElement.classList.remove(
            "session-ready"
        );

        clearSession();

        location.replace("/login.html");

    }

    function canAccess(page, role) {

        return Object.hasOwn(permissions, page) &&
            permissions[page].includes(role);

    }

    async function request(endpoint, options = {}) {

        const url = new URL(endpoint, location.origin);

        if (
            url.origin !== location.origin ||
            !url.pathname.startsWith("/api/")
        ) {

            throw new Error("Invalid API destination.");

        }

        const token = sessionStorage.getItem(
            "valtheraToken"
        );

        if (!token) {

            logout();

            throw new Error("Authentication required.");

        }

        const headers = new Headers(
            options.headers || {}
        );

        headers.set(
            "Authorization",
            "Bearer " + token
        );

        if (options.body && !headers.has("Content-Type")) {

            headers.set(
                "Content-Type",
                "application/json"
            );

        }

        const response = await fetch(url.href, {

            ...options,

            headers,

            cache: "no-store",

            redirect: "error"

        });

        if (response.status === 401) {

            logout();

            throw new Error("Session expired.");

        }

        if (response.status === 403) {

            throw new Error("Insufficient permissions.");

        }

        return response;

    }

    async function api(endpoint, options = {}) {

        const response = await request(
            endpoint,
            options
        );

        const data = await response.json();

        if (!response.ok || data.success === false) {

            throw new Error(
                data.message || "Request failed."
            );

        }

        return data;

    }

    function updateInterface(user) {

        const tools = document.querySelector(
            ".head-tools, .top-tools"
        );

        if (tools) {

            const avatar = tools.querySelector(".avatar");

            if (avatar) {

                avatar.textContent = user.fullName
                    .split(/\s+/)
                    .filter(Boolean)
                    .slice(0, 2)
                    .map(word => word[0])
                    .join("")
                    .toUpperCase();

            }

            const profile = document.createElement("div");

            profile.className = "session-profile";

            const name = document.createElement("strong");

            name.textContent = user.fullName;

            const role = document.createElement("small");

            role.textContent = user.role;

            profile.append(name, role);

            const previous = avatar?.nextElementSibling;

            if (
                previous &&
                previous.tagName === "SPAN"
            ) {

                previous.replaceWith(profile);

            } else {

                tools.append(profile);

            }

            const tag = tools.querySelector(".demo-tag");

            if (tag) {

                tag.textContent = "AUTHENTICATED";

                tag.classList.add("session-tag");

            }

        }

        const home = homePages[user.role];

        document.querySelectorAll("a[href]").forEach(link => {

            const url = new URL(
                link.getAttribute("href"),
                location.href
            );

            if (
                url.origin !== location.origin ||
                !url.pathname.startsWith("/platform/")
            ) {

                return;

            }

            const page = url.pathname.split("/").pop();

            if (
                Object.hasOwn(permissions, page) &&
                !canAccess(page, user.role)
            ) {

                if (link.closest(".head-brand")) {

                    link.href = home;

                } else {

                    link.hidden = true;

                }

            }

        });

        const search = document.querySelector(
            ".global-search"
        );

        if (search) {

            search.hidden = !canAccess(
                "dashboard.html",
                user.role
            );

        }

        const seen = new Set();

        document.querySelectorAll(
            ".sidebar a[href]"
        ).forEach(link => {

            const address = link.href;

            if (seen.has(address)) {

                link.remove();

            } else {

                seen.add(address);

            }

        });

        document.querySelectorAll(".exit-button")
            .forEach(button => {

                button.textContent = "Logout";

                button.href = "/login.html";

                button.addEventListener(
                    "click",
                    event => {

                        event.preventDefault();

                        logout();

                    }
                );

            });

        const status = document.querySelector(
            ".system-status"
        );

        if (status) {

            status.textContent =
                "AUTHENTICATED · SIMULATION";

        }

    }

    async function initialize() {

        try {

            const token = sessionStorage.getItem(
                "valtheraToken"
            );

            if (!token) {

                logout();

                return null;

            }

            const data = await api("/api/auth/me");

            const user = data.user;

            if (
                !user ||
                !Object.hasOwn(homePages, user.role)
            ) {

                logout();

                return null;

            }

            currentUser = Object.freeze(user);

            const page = location.pathname
                .split("/")
                .pop();

            if (!canAccess(page, user.role)) {

                location.replace(
                    "/platform/" + homePages[user.role]
                );

                return null;

            }

            sessionStorage.setItem(
                "valtheraUser",
                JSON.stringify(user)
            );

            updateInterface(user);

            document.documentElement.classList.add(
                "session-ready"
            );

            window.dispatchEvent(
                new CustomEvent("valthera:ready", {
                    detail: user
                })
            );

            return user;

        } catch {

            logout();

            return null;

        }

    }

    window.Valthera = {

        api,

        request,

        logout,

        canAccess,

        getUser: () => currentUser,

        ready: null

    };

    window.Valthera.ready = initialize();

    window.addEventListener("pageshow", async event => {

        if (event.persisted) {

            document.documentElement.classList.remove(
                "session-ready"
            );

            try {

                await api("/api/auth/me");

                document.documentElement.classList.add(
                    "session-ready"
                );

            } catch {

                logout();

            }

        }

    });

    setInterval(async () => {

        if (currentUser) {

            try {

                const data = await api("/api/auth/me");

                if (
                    data.user.id !== currentUser.id ||
                    data.user.role !== currentUser.role
                ) {

                    logout();

                }

            } catch {

                logout();

            }

        }

    }, 60000);

})();
