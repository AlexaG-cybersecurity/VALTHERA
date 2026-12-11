const contactForm = document.getElementById("contact-form");
const formStatus = document.getElementById("form-status");

contactForm.addEventListener("submit", function (event) {

    event.preventDefault();

    formStatus.textContent =
        "Demo successful. No information has been transmitted.";

    contactForm.reset();

});