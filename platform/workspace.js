
(() => {

    async function initialize() {

        if (!window.Valthera) {

            return;

        }

        const user = await window.Valthera.ready;

        if (!user) {

            return;

        }

        const search = document.querySelector(
            ".record-search"
        );

        const records = document.querySelector(
            "#incident-list, #transaction-history"
        );

        if (!search || !records) {

            return;

        }

        function filterRecords() {

            const query = search.value
                .trim()
                .toLowerCase();

            records.querySelectorAll("article")
                .forEach(item => {

                    item.hidden = !item.textContent
                        .toLowerCase()
                        .includes(query);

                });

        }

        search.addEventListener(
            "input",
            filterRecords
        );

        const observer = new MutationObserver(
            filterRecords
        );

        observer.observe(records, {
            childList: true
        });

        filterRecords();

    }

    initialize();

})();
