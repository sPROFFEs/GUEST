"use strict";

const menu = document.querySelector(".menu-btn");
if (menu) {
    menu.hidden = false;
    menu.addEventListener("click", () => {
        menu.setAttribute("aria-expanded", String(menu.getAttribute("aria-expanded") !== "true"));
    });
}

const dialog = document.getElementById("confirm-modal");
const scrollKey = "panel_scroll:" + location.pathname;
let confirmedForm;

if (dialog?.showModal) {
    document.getElementById("confirm-modal-cancel").addEventListener("click", () => dialog.close());
    document.getElementById("confirm-modal-ok").addEventListener("click", () => {
        const form = confirmedForm;
        dialog.close();
        form.requestSubmit();
    });
    dialog.addEventListener("close", () => { confirmedForm = undefined; });
}
document.addEventListener("submit", (event) => {
    const form = event.target;
    if (form.method !== "post") return;
    if (form.dataset.confirm && form !== confirmedForm) {
        if (dialog?.showModal) {
            event.preventDefault();
            confirmedForm = form;
            document.getElementById("confirm-modal-msg").textContent = form.dataset.confirm;
            dialog.showModal();
            return;
        }
        if (!window.confirm(form.dataset.confirm)) {
            event.preventDefault();
            return;
        }
    }
    try { sessionStorage.setItem(scrollKey, String(window.scrollY)); } catch {}
    if (event.submitter && !event.submitter.name) event.submitter.disabled = true;
});
try {
    const previous = sessionStorage.getItem(scrollKey);
    if (previous !== null) {
        window.scrollTo(0, Number(previous));
        sessionStorage.removeItem(scrollKey);
    }
} catch {}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
document.querySelectorAll("[data-sort]").forEach((button) => {
    button.addEventListener("click", () => {
        const header = button.closest("th");
        const tbody = header.closest("table").tBodies[0];
        const index = header.cellIndex;
        const ascending = header.getAttribute("aria-sort") !== "ascending";
        const value = (row) => {
            const cell = row.cells[index];
            return cell.dataset.sortValue ?? cell.querySelector("input")?.value ?? cell.textContent.trim();
        };
        const sorted = Array.from(tbody.rows).sort((a, b) => {
            const result = collator.compare(value(a), value(b));
            return ascending ? result : -result;
        });
        header.parentElement.querySelector("[aria-sort]")?.removeAttribute("aria-sort");
        header.setAttribute("aria-sort", ascending ? "ascending" : "descending");
        tbody.append(...sorted);
    });
});

document.querySelectorAll("[data-validate]").forEach((input) => {
    input.addEventListener("input", () => {
        const value = input.value.trim();
        const kind = input.dataset.validate;
        let message = "";
        if (value && kind === "port" && (!/^\d+$/.test(value) || +value < 1 || +value > 65535)) {
            message = "Enter a port from 1 to 65535.";
        }
        if (value && (kind === "ip" || kind === "cidr")) {
            const [ip, prefix, extra] = value.split("/");
            const octets = ip.split(".");
            const validIp = octets.length === 4 && octets.every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && +n <= 255);
            const validPrefix = prefix === undefined || (kind === "cidr" && /^\d{1,2}$/.test(prefix) && +prefix <= 32);
            if (!validIp || !validPrefix || extra !== undefined) {
                message = kind === "ip" ? "Enter an IPv4 address." : "Enter an IPv4 address or subnet.";
            }
        }
        input.setCustomValidity(message);
    });
});

const svgNS = "http://www.w3.org/2000/svg";
document.querySelectorAll("svg[data-sparkline]").forEach((svg) => {
    const samples = svg.dataset.points.split(",").map(Number).filter(Number.isFinite);
    if (samples.length < 2) return;
    const { width, height } = svg.viewBox.baseVal;
    const maximum = Math.max(...samples, 1);
    const points = samples.map((value, i) => {
        const x = i * width / (samples.length - 1);
        const y = 2 + (height - 4) * (1 - value / maximum);
        return x.toFixed(2) + "," + y.toFixed(2);
    }).join(" ");
    const area = document.createElementNS(svgNS, "polygon");
    area.setAttribute("points", "0," + height + " " + points + " " + width + "," + height);
    area.setAttribute("fill", "#e7effe");
    const line = document.createElementNS(svgNS, "polyline");
    line.setAttribute("points", points);
    line.setAttribute("fill", "none");
    line.setAttribute("stroke", "#356bd1");
    line.setAttribute("stroke-width", "1.5");
    svg.append(area, line);
});

document.querySelectorAll("[data-filter-table]").forEach((input) => {
    const toolbar = input.closest(".table-toolbar");
    const rows = Array.from(document.getElementById(input.dataset.filterTable).tBodies[0].rows);
    toolbar.hidden = false;
    input.addEventListener("input", () => {
        const query = input.value.trim().toLowerCase();
        let visible = 0;
        for (const row of rows) {
            const values = Array.from(row.querySelectorAll("input:not([type=hidden])"), (field) => field.value);
            row.hidden = ![row.textContent, ...values].some((value) => value.toLowerCase().includes(query));
            if (!row.hidden) visible++;
        }
        toolbar.querySelector("[data-filter-count]").textContent = query ? visible + " of " + rows.length : "";
    });
});
