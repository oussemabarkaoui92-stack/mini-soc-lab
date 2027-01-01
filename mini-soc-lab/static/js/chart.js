// ==============================
// MINI SOC DASHBOARD
// ==============================


// ==============================
// LOGIN PIE CHART
// ==============================

const chartElement = document.getElementById("loginChart");

if (chartElement) {
    const successLogins = Number(chartElement.dataset.success) || 0;
    const failedLogins = Number(chartElement.dataset.failed) || 0;

    new Chart(chartElement, {
        type: "pie",
        data: {
            labels: [
                "Successful Logins",
                "Failed Logins"
            ],
            datasets: [{
                data: [
                    successLogins,
                    failedLogins
                ],
                backgroundColor: [
                    "#22c55e",
                    "#ef4444"
                ],
                borderColor: "#0f172a",
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: "bottom",
                    labels: {
                        color: "white",
                        font: {
                            size: 14
                        }
                    }
                }
            }
        }
    });
}


// ==============================
// AUTO REFRESH
// ==============================

// Refresh dashboard every 60 seconds.

setTimeout(function () {
    window.location.reload();
}, 60000);
