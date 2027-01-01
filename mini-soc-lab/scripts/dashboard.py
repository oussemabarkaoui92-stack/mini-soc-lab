from flask import Flask, render_template, request, Response, jsonify, redirect
import sqlite3
import csv
import io
import os

from ai_analyzer import analyze_logs


# ==========================================
# PATHS
# ==========================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

DATABASE = os.path.join(
    BASE_DIR,
    "database",
    "soc.db"
)

TEMPLATES = os.path.join(
    BASE_DIR,
    "templates"
)

STATIC = os.path.join(
    BASE_DIR,
    "static"
)


# ==========================================
# FLASK
# ==========================================

app = Flask(
    __name__,
    template_folder=TEMPLATES,
    static_folder=STATIC
)


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_connection():

    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    return connection


def make_risk_label(attempts):

    if attempts >= 10:
        return "🔴 HIGH"

    if attempts >= 5:
        return "🟠 MEDIUM"

    if attempts >= 3:
        return "🟡 LOW"

    return "🟢 NORMAL"

def get_security_status(alerts_count):

    if alerts_count == 0:
        return "🟢 NORMAL"

    if alerts_count < 3:
        return "🟡 SUSPICIOUS"

    return "🔴 BRUTE FORCE DETECTED"


def get_base_metrics():

    connection = get_connection()

    cursor = connection.cursor()


    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE status = 'Success'
    """)

    success = cursor.fetchone()[0]


    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE status = 'Failed'
    """)

    failed = cursor.fetchone()[0]


    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
    """)

    total_logs = cursor.fetchone()[0]


    cursor.execute("""
        SELECT ip, COUNT(*) AS attempts
        FROM logs
        WHERE status = 'Failed'
        GROUP BY ip
        ORDER BY attempts DESC
        LIMIT 1
    """)

    row = cursor.fetchone()

    top_attacker = row["ip"] if row else "None"


    cursor.execute("""
        SELECT
            ip,
            COUNT(*) AS attempts,
            MAX(date) AS last_attempt
        FROM logs
        WHERE status = 'Failed'
        GROUP BY ip
        HAVING attempts >= 3
        ORDER BY attempts DESC
    """)

    brute_force_data = cursor.fetchall()


    bruteforce_alerts = []

    for alert in brute_force_data:

        attempts = alert["attempts"]

        last_attempt = alert["last_attempt"]


        if attempts >= 10:

            risk = "🔴 HIGH"

        elif attempts >= 5:

            risk = "🟠 MEDIUM"

        else:

            risk = "🟡 LOW"


        bruteforce_alerts.append(
            {
                "ip": alert["ip"],
                "attempts": attempts,
                "last_attempt": last_attempt,
                "risk": risk
            }
        )


    alerts_count = len(
        bruteforce_alerts
    )


    if alerts_count == 0:

        security_status = "🟢 NORMAL"

    elif alerts_count < 3:

        security_status = "🟡 SUSPICIOUS"

    else:

        security_status = "🔴 BRUTE FORCE DETECTED"


    cursor.execute("""
        SELECT
            ip,
            COUNT(*) AS attempts
        FROM logs
        WHERE status = 'Failed'
        GROUP BY ip
        ORDER BY attempts DESC
        LIMIT 5
    """)

    attackers_data = cursor.fetchall()


    risk_attackers = []

    for attacker in attackers_data:

        attempts = attacker["attempts"]


        if attempts >= 10:

            risk = "🔴 HIGH"

        elif attempts >= 5:

            risk = "🟠 MEDIUM"

        elif attempts >= 3:

            risk = "🟡 LOW"

        else:

            risk = "🟢 NORMAL"


        risk_attackers.append(
            {
                "ip": attacker["ip"],
                "attempts": attempts,
                "risk": risk
            }
        )


    connection.close()


    return {
        "success": success,
        "failed": failed,
        "total_logs": total_logs,
        "top_attacker": top_attacker,
        "alerts_count": alerts_count,
        "security_status": security_status,
        "bruteforce_alerts": bruteforce_alerts,
        "risk_attackers": risk_attackers
    }


# ==========================================
# HOME / OVERVIEW
# ==========================================

@app.route("/")
def home():

    data = get_base_metrics()


    return render_template(
        "overview.html",
        **data
    )


# ==========================================
# OVERVIEW
# ==========================================

@app.route("/overview")
def overview():

    data = get_base_metrics()


    return render_template(
        "overview.html",
        **data
    )


# ==========================================
# DASHBOARD (LEGACY)
# ==========================================

@app.route("/dashboard")
def legacy_dashboard():

    data = get_base_metrics()

    connection = get_connection()

    cursor = connection.cursor()


    search = request.args.get(
        "search",
        ""
    ).strip()


    if search:

        cursor.execute("""
            SELECT ip, status, date
            FROM logs
            WHERE CAST(ip AS TEXT) LIKE ?
            ORDER BY id DESC
            LIMIT 20
        """, (
            "%" + search + "%",
        ))

    else:

        cursor.execute("""
            SELECT ip, status, date
            FROM logs
            ORDER BY id DESC
            LIMIT 20
        """)


    recent_logs = cursor.fetchall()

    connection.close()


    return render_template(
        "dashboard.html",

        success=data["success"],

        failed=data["failed"],

        top_attacker=data["top_attacker"],

        alerts_count=data["alerts_count"],

        security_status=data["security_status"],

        logs=recent_logs,

        attackers=data["risk_attackers"],

        alerts=data["bruteforce_alerts"],

        search=search,

        search_count=len(
            recent_logs
        )
    )


# ==========================================
# ALERTS
# ==========================================

@app.route("/alerts")
def alerts_page():

    data = get_base_metrics()


    return render_template(
        "alerts.html",
        alerts=data["bruteforce_alerts"]
    )


# ==========================================
# ATTACKERS
# ==========================================

@app.route("/attackers")
def attackers_page():

    connection = get_connection()

    cursor = connection.cursor()


    cursor.execute("""
        SELECT
            ip,
            COUNT(*) AS attempts,
            MAX(date) AS last_attempt
        FROM logs
        WHERE status = 'Failed'
        GROUP BY ip
        ORDER BY attempts DESC
    """)

    attackers_data = cursor.fetchall()


    attackers = []

    for attacker in attackers_data:

        attempts = attacker["attempts"]

        last_attempt = attacker["last_attempt"]


        if attempts >= 10:

            risk = "🔴 HIGH"

        elif attempts >= 5:

            risk = "🟠 MEDIUM"

        elif attempts >= 3:

            risk = "🟡 LOW"

        else:

            risk = "🟢 NORMAL"


        attackers.append(
            {
                "ip": attacker["ip"],
                "attempts": attempts,
                "last_attempt": last_attempt,
                "risk": risk
            }
        )


    connection.close()


    return render_template(
        "attackers.html",
        attackers=attackers
    )


# ==========================================
# LOGS
# ==========================================

@app.route("/logs")
def logs_page():

    connection = get_connection()

    cursor = connection.cursor()


    search = request.args.get(
        "search",
        ""
    ).strip()

    status = request.args.get(
        "status",
        "All"
    )


    query = """
        SELECT ip, status, date
        FROM logs
        WHERE 1=1
    """

    params = []


    if search:

        query += " AND CAST(ip AS TEXT) LIKE ?"

        params.append(
            "%" + search + "%"
        )


    if status != "All":

        query += " AND status = ?"

        params.append(
            status
        )


    query += " ORDER BY id DESC LIMIT 100"


    cursor.execute(
        query,
        params
    )

    logs = cursor.fetchall()

    search_count = len(
        logs
    )

    connection.close()


    return render_template(
        "logs.html",
        logs=logs,
        search=search,
        status=status,
        search_count=search_count
    )


# ==========================================
# REPORTS
# ==========================================

@app.route("/reports")
def reports_page():

    data = get_base_metrics()


    return render_template(
        "reports.html",
        **data
    )


# ==========================================
# SYSTEMS
# ==========================================

@app.route("/systems", methods=["GET", "POST"])
def systems_page():

    from database import get_systems, add_system

    error = None

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        ip = request.form.get("ip", "").strip()
        role = request.form.get("role", "Unknown").strip()

        if not name or not ip:
            error = "Device name and IP address are required."
        else:
            try:
                add_system(name, ip, role or "Unknown")
                return redirect("/systems")
            except sqlite3.IntegrityError:
                error = "This IP address is already registered."

    systems = get_systems()

    return render_template(
        "systems.html",
        systems=systems,
        error=error
    )
# ==========================================
# AI ANALYZER
# ==========================================

@app.route("/ai-analyzer")
def ai_analyzer_page():

    data = get_base_metrics()


    return render_template(
        "ai_analyzer.html",
        **data
    )


@app.route("/api/ai/analyze", methods=["POST"])
def api_ai_analyze():

    result = analyze_logs()


    return jsonify(result)


# ==========================================
# EXPORT CSV
# ==========================================

@app.route("/export")
def export_csv():

    connection = get_connection()

    cursor = connection.cursor()


    cursor.execute("""
        SELECT
            id,
            ip,
            status,
            date
        FROM logs
        ORDER BY id DESC
    """)


    logs = cursor.fetchall()


    connection.close()


    # ======================================
    # CREATE CSV
    # ======================================

    output = io.StringIO(
        newline=""
    )


    writer = csv.writer(
        output
    )


    # HEADER

    writer.writerow([
        "ID",
        "IP",
        "Status",
        "Date"
    ])


    # DATA

    for log in logs:

        writer.writerow([
            log["id"],
            log["ip"],
            log["status"],
            log["date"]
        ])


    csv_data = output.getvalue()


    output.close()


    # ======================================
    # DOWNLOAD
    # ======================================

    return Response(

        csv_data,

        mimetype="text/csv",

        headers={
            "Content-Disposition":
            "attachment; filename=mini_soc_logs.csv"
        }
    )


# ==========================================
# RUN
# ==========================================

if __name__ == "__main__":

    print()
    print("===================================")
    print("      MINI SOC LAB")
    print("===================================")
    print()
    print("Database:")
    print(DATABASE)
    print()

    print("Dashboard:")
    print("http://127.0.0.1:5000")
    print()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )