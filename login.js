
const loginForm = document.getElementById("login-form");

const loginEmail = document.getElementById("login-email");

const loginPassword = document.getElementById("login-password");

const showPassword = document.getElementById("show-password");

const loginStatus = document.getElementById("login-status");

const loginSubmit = document.getElementById("login-submit");

const rolePages = {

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

function setStatus(message, success = false) {

    loginStatus.textContent = message;

    loginStatus.style.color = success

        ? "#71bf96"

        : "#e15c73";

}

showPassword.addEventListener("change", function () {

    loginPassword.type = showPassword.checked

        ? "text"

        : "password";

});

loginForm.addEventListener("submit", async function (event) {

    event.preventDefault();

    sessionStorage.removeItem("valtheraToken");

    sessionStorage.removeItem("valtheraUser");

    loginSubmit.disabled = true;

    loginSubmit.textContent = "Authenticating...";

    loginStatus.textContent = "";

    try {

        const response = await fetch("/api/auth/login", {

            method: "POST",

            headers: {

                "Content-Type": "application/json"

            },

            body: JSON.stringify({

                email: loginEmail.value.trim().toLowerCase(),

                password: loginPassword.value

            })

        });

        const data = await response.json();

        if (!response.ok || !data.success) {

            throw new Error(

                data.message || "Authentication failed."

            );

        }

        if (!data.token || !data.user) {

            throw new Error("Invalid authentication response.");

        }

        const verification = await fetch("/api/auth/me", {

            headers: {

                Authorization: "Bearer " + data.token

            },

            cache: "no-store"

        });

        const identity = await verification.json();

        if (!verification.ok || !identity.success) {

            throw new Error("Session verification failed.");

        }

        const user = identity.user;

        if (!Object.hasOwn(rolePages, user.role)) {

            throw new Error(

                "Your account portal is not available yet."

            );

        }

        sessionStorage.setItem(

            "valtheraToken",

            data.token

        );

        sessionStorage.setItem(

            "valtheraUser",

            JSON.stringify(user)

        );

        setStatus("Authentication successful.", true);

        window.location.replace(

            "/platform/" + rolePages[user.role]

        );

    } catch (error) {

        sessionStorage.removeItem("valtheraToken");

        sessionStorage.removeItem("valtheraUser");

        setStatus(

            error instanceof TypeError

                ? "Unable to connect to the VALTHERA server."

                : error.message

        );

    } finally {

        loginPassword.value = "";

        showPassword.checked = false;

        loginPassword.type = "password";

        loginSubmit.disabled = false;

        loginSubmit.textContent = "Access Platform";

    }

});

