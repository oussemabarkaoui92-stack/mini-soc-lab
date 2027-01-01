document.addEventListener("DOMContentLoaded", function () {

    const runButton = document.getElementById("run-ai-analysis");

    if (!runButton) {
        return;
    }

    const loadingContainer = document.getElementById("ai-loading");
    const errorContainer = document.getElementById("ai-error");
    const resultsContainer = document.getElementById("ai-results");

    runButton.addEventListener("click", function () {

        loadingContainer.style.display = "block";
        errorContainer.style.display = "none";
        resultsContainer.innerHTML = "";

        fetch("/api/ai/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({})
        })
        .then(function (response) {
            if (!response.ok) {
                throw new Error("Network response was not ok");
            }

            return response.json();
        })
        .then(function (data) {

            loadingContainer.style.display = "none";

            renderAnalysis(data);
        })
        .catch(function (error) {

            loadingContainer.style.display = "none";

            errorContainer.style.display = "block";

            console.error("AI analysis error:", error);
        });
    });


    function renderAnalysis(data) {

        if (!data || !resultsContainer) {
            return;
        }

        const overallRisk = data.overall_risk || "UNKNOWN";

        const riskScore = data.risk_score != null
            ? data.risk_score
            : "-";

        const summary = data.summary || "No summary available.";

        const analysisMode = data.analysis_mode || "unknown";

        const findings = Array.isArray(data.findings)
            ? data.findings
            : [];


        let html = "";


        // =========================
        // ANALYSIS HEADER
        // =========================

        html += "<div class=\"ai-analysis-header\">";

        html += "<div class=\"ai-risk-badge ai-risk-" +
            overallRisk.toLowerCase() +
            "\">";

        html += "Overall Risk: " + overallRisk;

        html += "</div>";

        html += "<div class=\"ai-risk-score\">";

        html += "Score: " + riskScore;

        html += "</div>";

        html += "<div class=\"ai-analysis-mode\">";

        html += "Mode: " + analysisMode;

        html += "</div>";

        html += "</div>";


        // =========================
        // SUMMARY
        // =========================

        html += "<div class=\"ai-summary\">";

        html += summary;

        html += "</div>";


        // =========================
        // FINDINGS
        // =========================

        if (findings.length > 0) {

            html += "<div class=\"ai-findings-list\">";

            html += "<h3>Findings</h3>";


            findings.forEach(function (finding) {

                const pattern =
                    finding.pattern || "Unknown Pattern";

                const risk =
                    finding.risk || "LOW";

                const affectedIp =
                    finding.affected_ip || "N/A";

                const explanation =
                    finding.explanation || "";

                const recommendation =
                    finding.recommendation || "";


                html += "<div class=\"ai-finding-card ai-risk-" +
                    risk.toLowerCase() +
                    "\">";


                // =========================
                // FINDING TITLE
                // =========================

                html += "<div class=\"ai-finding-header\">";

                html += "<div class=\"ai-finding-pattern\">";

                html += pattern;

                html += "</div>";

                html += "<div class=\"ai-finding-risk\">";

                html += "Risk: ";

                html += "<span class=\"ai-risk-badge ai-risk-" +
                    risk.toLowerCase() +
                    "\">";

                html += risk;

                html += "</span>";

                html += "</div>";

                html += "</div>";


                // =========================
                // AFFECTED IP
                // =========================

                if (affectedIp && affectedIp !== "N/A") {

                    html +=
                        "<div class=\"ai-finding-field\">";

                    html +=
                        "<strong>Affected IP:</strong> " +
                        affectedIp;

                    html += "</div>";
                }


                // =========================
                // EXPLANATION
                // =========================

                if (explanation) {

                    html +=
                        "<div class=\"ai-finding-field\">";

                    html +=
                        "<strong>Explanation:</strong> " +
                        explanation;

                    html += "</div>";
                }


                // =========================
                // RECOMMENDATION
                // =========================

                if (recommendation) {

                    html +=
                        "<div class=\"ai-finding-field\">";

                    html +=
                        "<strong>Recommendation:</strong> " +
                        recommendation;

                    html += "</div>";
                }


                html += "</div>";

            });


            html += "</div>";

        } else {

            html +=
                "<div class=\"no-bruteforce\">";

            html += "No findings detected.";

            html += "</div>";
        }


        resultsContainer.innerHTML = html;
    }

});
