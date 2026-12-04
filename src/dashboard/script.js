
const API_URL = "http://localhost:8080/api/events";

let trafficChart = null;
let allEvents = [];
let latestData = {};

// PAGE NAVIGATION

const pageDetails = {
    dashboard: {
        title: "Security Dashboard",
        description: "Real-time network security monitoring and threat detection."
    },
    network: {
        title: "Network Activity",
        description: "Monitor incoming network requests and traffic patterns."
    },
    threats: {
        title: "Threat Analysis",
        description: "Identify and monitor suspicious network activity."
    },
    logs: {
        title: "Security Event Logs",
        description: "Review and search recorded network security events."
    }
};

function showPage(pageName) {

    if (!pageDetails[pageName]) return;

    document.querySelectorAll(".page").forEach(page => {
        page.classList.remove("active");
    });

    document.getElementById(pageName).classList.add("active");

    document.querySelectorAll(".nav-link").forEach(link => {
        link.classList.toggle(
            "active",
            link.dataset.page === pageName
        );
    });

    document.getElementById("pageTitle").textContent =
        pageDetails[pageName].title;

    document.getElementById("pageDescription").textContent =
        pageDetails[pageName].description;

    document.getElementById("breadcrumbPage").textContent =
        pageName.toUpperCase();

    if (pageName === "network" && trafficChart) {
        setTimeout(() => trafficChart.resize(), 50);
    }

    window.scrollTo({ top: 0, behavior: "smooth" });
}

document.querySelectorAll(".nav-link").forEach(link => {
    link.addEventListener("click", event => {
        event.preventDefault();
        const page = link.dataset.page;
        showPage(page);
        history.replaceState(null, "", "#" + page);
    });
});

document.querySelectorAll("[data-go]").forEach(button => {
    button.addEventListener("click", () => {
        const page = button.dataset.go;
        showPage(page);
        history.replaceState(null, "", "#" + page);
    });
});

const initialPage = location.hash.replace("#", "");
showPage(pageDetails[initialPage] ? initialPage : "dashboard");


// CLOCK

function updateClock() {
    document.getElementById("clock").textContent =
        new Date().toLocaleTimeString();
}

updateClock();
setInterval(updateClock, 1000);


// CHART

function createTrafficChart() {

    const canvas = document.getElementById("trafficChart");

    if (typeof Chart === "undefined") {
        console.error("Chart.js could not be loaded");
        return;
    }

    trafficChart = new Chart(canvas, {
        type: "line",
        data: {
            labels: [],
            datasets: [{
                label: "Network Requests",
                data: [],
                borderColor: "#38bdf8",
                backgroundColor: "rgba(56,189,248,0.12)",
                borderWidth: 2,
                fill: true,
                tension: 0.4,
                pointRadius: 3,
                pointBackgroundColor: "#38bdf8"
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: {
                intersect: false,
                mode: "index"
            },
            plugins: {
                legend: {
                    labels: { color: "#94a3b8" }
                }
            },
            scales: {
                x: {
                    ticks: { color: "#8494ab" },
                    grid: { color: "#24334b" }
                },
                y: {
                    beginAtZero: true,
                    ticks: {
                        precision: 0,
                        color: "#8494ab"
                    },
                    grid: { color: "#24334b" }
                }
            }
        }
    });
}

function updateTrafficChart(events) {

    if (!trafficChart) return;

    const requestEvents = events.filter(
        event => event.type === "REQUEST"
    );

    const buckets = {};

    requestEvents.forEach(event => {

        const timestamp = new Date(event.time);

        if (isNaN(timestamp.getTime())) return;

        timestamp.setSeconds(0, 0);

        const label = timestamp.toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit"
        });

        buckets[label] = (buckets[label] || 0) + 1;
    });

    const labels = Object.keys(buckets).slice(-10);

    trafficChart.data.labels = labels;
    trafficChart.data.datasets[0].data =
        labels.map(label => buckets[label]);

    trafficChart.update("none");
}


// EVENT TABLE

function renderTable(tableId, events) {

    const table = document.getElementById(tableId);
    table.replaceChildren();

    if (!events.length) {
        const row = table.insertRow();
        const cell = row.insertCell();
        cell.colSpan = 3;
        cell.textContent = "No security events available";
        cell.className = "empty";
        return;
    }

    events.forEach(event => {

        const row = table.insertRow();

        const timeCell = row.insertCell();
        const date = new Date(event.time);

        timeCell.textContent = isNaN(date.getTime())
            ? event.time
            : date.toLocaleString();

        const typeCell = row.insertCell();
        typeCell.textContent = event.type;
        typeCell.className = event.type;

        const detailsCell = row.insertCell();
        detailsCell.textContent = event.details;
    });
}


// EVENT LOG SEARCH AND FILTER

function updateLogTable() {

    const search = document.getElementById("logSearch")
        .value.toLowerCase();

    const filter = document.getElementById("eventFilter").value;

    const filtered = allEvents.filter(event => {

        const matchesType =
            filter === "ALL" || event.type === filter;

        const matchesSearch =
            String(event.details || "").toLowerCase().includes(search) ||
            String(event.time || "").toLowerCase().includes(search);

        return matchesType && matchesSearch;
    });

    renderTable("eventTable", filtered.slice(-100).reverse());

    document.getElementById("logCount").textContent =
        `Showing ${Math.min(filtered.length, 100)} of ${filtered.length} matching events`;
}

document.getElementById("logSearch")
    .addEventListener("input", updateLogTable);

document.getElementById("eventFilter")
    .addEventListener("change", updateLogTable);


// UPDATE ALL STATISTICS

function setText(id, value) {
    const element = document.getElementById(id);
    if (element) element.textContent = value;
}

function updateDashboard(data) {

    const events = data.events || [];

    allEvents = events;
    latestData = data;

    const requests = data.totalRequests || 0;
    const alerts = data.totalAlerts || 0;
    const invalid = data.invalidMessages || 0;

    const malwareCount = events.filter(event =>
        event.type === "ALERT" &&
        String(event.details).toLowerCase().includes("suspicious keyword")
    ).length;

    const rateCount = events.filter(event =>
        event.type === "ALERT" &&
        String(event.details).toLowerCase().includes("rate")
    ).length;

    // Dashboard statistics
    setText("totalRequests", requests);
    setText("safeRequests", requests);
    setText("totalAlerts", alerts);
    setText("invalidMessages", invalid);

    // Network page statistics
    setText("networkRequests", requests);
    setText("networkProcessed", requests);
    setText("networkInvalid", invalid);

    // Threat page statistics
    setText("threatTotalAlerts", alerts);
    setText("threatInvalid", invalid);
    setText("threatMalware", malwareCount);

    // Threat breakdown
    setText("malwareCount", malwareCount);
    setText("rateCount", rateCount);
    setText("malformedCount", invalid);

    // Dashboard summary
    setText("dashboardMalware", malwareCount);
    setText("dashboardRate", rateCount);
    setText("dashboardMalformed", invalid);

    // Event logs statistics
    setText("logTotal", events.length);
    setText("logAlerts", events.filter(e => e.type === "ALERT").length);
    setText("logInvalid", events.filter(e => e.type === "INVALID").length);

    // Event tables
    renderTable("dashboardRecentEvents",
        events.slice(-5).reverse());

    renderTable("threatEventTable",
        events.filter(e => e.type === "ALERT").slice(-10).reverse());

    updateLogTable();
    updateTrafficChart(events);
}


// API CONNECTION

async function loadDashboard() {

    const status = document.getElementById("connectionStatus");
    const sidebarStatus = document.getElementById("sidebarStatus");

    try {

        const response = await fetch(API_URL);

        if (!response.ok) {
            throw new Error("HTTP " + response.status);
        }

        const data = await response.json();

        updateDashboard(data);

        status.textContent = "● API CONNECTED";
        status.style.color = "#4ade80";

        sidebarStatus.textContent = "API Connected";

        setText("apiStatusText", "Connected");

    } catch (error) {

        status.textContent = "● API DISCONNECTED";
        status.style.color = "#fb7185";

        sidebarStatus.textContent = "API Disconnected";

        setText("apiStatusText", "Disconnected");

        console.error("Dashboard error:", error);
    }
}


// START APPLICATION

createTrafficChart();
loadDashboard();

setInterval(loadDashboard, 3000);
