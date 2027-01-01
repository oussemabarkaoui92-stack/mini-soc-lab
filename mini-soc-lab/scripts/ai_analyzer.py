import os
import sqlite3
import json
import requests
from datetime import datetime, timezone

try:
    from openai import OpenAI

    _OPENAI_AVAILABLE = True

except ImportError:

    _OPENAI_AVAILABLE = False


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "..", "database", "soc.db")


def get_connection():

    connection = sqlite3.connect(DATABASE_PATH)

    connection.row_factory = sqlite3.Row

    return connection


def get_log_summary():

    connection = get_connection()
    cursor = connection.cursor()
    summary = {}

    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
    """)

    summary["total_logs"] = cursor.fetchone()[0]


    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE status = 'Success'
    """)

    summary["success_logins"] = cursor.fetchone()[0]


    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE status = 'Failed'
    """)

    summary["failed_logins"] = cursor.fetchone()[0]


    cursor.execute("""
        SELECT COUNT(DISTINCT ip)
        FROM logs
        WHERE status = 'Failed'
    """)

    summary["unique_failed_ips"] = cursor.fetchone()[0]


    cursor.execute("""
        SELECT ip, COUNT(*) AS attempts, MAX(date) AS last_attempt
        FROM logs
        WHERE status = 'Failed'
        GROUP BY ip
        ORDER BY attempts DESC
    """)

    top_failed_ips = []

    for row in cursor.fetchall():

        top_failed_ips.append(
            {
                "ip": row["ip"],
                "attempts": row["attempts"],
                "last_attempt": row["last_attempt"]
            }
        )

    summary["top_failed_ips"] = top_failed_ips


    cursor.execute("""
        SELECT ip, COUNT(*) AS attempts, MAX(date) AS last_attempt
        FROM logs
        WHERE status = 'Failed'
        GROUP BY ip
        HAVING attempts >= 3
        ORDER BY attempts DESC
    """)

    bruteforce_alerts = []

    for row in cursor.fetchall():

        attempts = row["attempts"]

        if attempts >= 10:

            risk = "HIGH"

        elif attempts >= 5:

            risk = "MEDIUM"

        else:

            risk = "LOW"


        bruteforce_alerts.append(
            {
                "ip": row["ip"],
                "attempts": attempts,
                "last_attempt": row["last_attempt"],
                "risk": risk
            }
        )

    summary["bruteforce_alerts"] = bruteforce_alerts


    summary["alerts_count"] = len(
        bruteforce_alerts
    )


    if summary["total_logs"] > 0:

        summary["failure_ratio"] = round(
            summary["failed_logins"] / summary["total_logs"],
            2
        )

    else:

        summary["failure_ratio"] = 0.0


    cursor.execute("""
        SELECT MIN(date), MAX(date)
        FROM logs
    """)

    time_row = cursor.fetchone()

    summary["time_range"] = {
        "earliest": time_row[0] if time_row else None,
        "latest": time_row[1] if time_row else None
    }


    connection.close()

    return summary


def get_local_analysis(summary):

    findings = []

    risk_score = 0

    overall_risk = "LOW"


    failed = summary.get("failed_logins", 0)

    total = summary.get("total_logs", 0)

    ratio = summary.get("failure_ratio", 0.0)

    unique_failed = summary.get("unique_failed_ips", 0)

    bruteforce_alerts = summary.get("bruteforce_alerts", [])


    for alert in bruteforce_alerts:

        attempts = alert["attempts"]

        ip = alert["ip"]


        if attempts >= 10:

            findings.append(
                {
                    "pattern": "Brute Force Attack",
                    "risk": "HIGH",
                    "affected_ip": ip,
                    "explanation": (
                        f"IP {ip} had {attempts} failed login attempts, "
                        "exceeding the brute-force threshold."
                    ),
                    "recommendation": (
                        "Block the IP temporarily and monitor "
                        "for continued attempts."
                    )
                }
            )

            risk_score += 3


        elif attempts >= 5:

            findings.append(
                {
                    "pattern": "Repeated Failed Logins",
                    "risk": "MEDIUM",
                    "affected_ip": ip,
                    "explanation": (
                        f"IP {ip} had {attempts} failed login attempts, "
                        "which is suspicious."
                    ),
                    "recommendation": (
                        "Monitor the IP closely and consider rate limiting."
                    )
                }
            )

            risk_score += 2


        elif attempts >= 3:

            findings.append(
                {
                    "pattern": "Multiple Failed Logins",
                    "risk": "LOW",
                    "affected_ip": ip,
                    "explanation": (
                        f"IP {ip} had {attempts} failed login attempts."
                    ),
                    "recommendation": "Keep under observation."
                }
            )

            risk_score += 1


    if total > 10 and ratio >= 0.8:

        findings.append(
            {
                "pattern": "High Failure Ratio",
                "risk": "HIGH",
                "affected_ip": None,
                "explanation": (
                    f"{round(ratio * 100)}% of all logins failed "
                    f"({failed}/{total})."
                ),
                "recommendation": (
                    "Review authentication policies and consider "
                    "rate limiting or account lockout mechanisms."
                )
            }
        )

        risk_score += 3


    elif total > 10 and ratio >= 0.5:

        findings.append(
            {
                "pattern": "Elevated Failure Ratio",
                "risk": "MEDIUM",
                "affected_ip": None,
                "explanation": (
                    f"{round(ratio * 100)}% of all logins failed "
                    f"({failed}/{total})."
                ),
                "recommendation": (
                    "Investigate recent authentication failures and "
                    "check for credential stuffing."
                )
            }
        )

        risk_score += 2


    if unique_failed >= 5 and failed >= 10:

        findings.append(
            {
                "pattern": "Distributed Attack Pattern",
                "risk": "MEDIUM",
                "affected_ip": None,
                "explanation": (
                    f"{unique_failed} unique IPs generated {failed} failed logins, "
                    "suggesting a distributed attack."
                ),
                "recommendation": (
                    "Enable geo-blocking if applicable and review firewall rules."
                )
            }
        )

        risk_score += 2


    if not findings:

        findings.append(
            {
                "pattern": "Normal Activity",
                "risk": "LOW",
                "affected_ip": None,
                "explanation": (
                    "No suspicious patterns detected in the current log data."
                ),
                "recommendation": "Continue standard monitoring."
            }
        )


    if risk_score >= 9:

        overall_risk = "CRITICAL"

    elif risk_score >= 6:

        overall_risk = "HIGH"

    elif risk_score >= 3:

        overall_risk = "MEDIUM"

    else:

        overall_risk = "LOW"


    result = {
        "overall_risk": overall_risk,
        "risk_score": min(risk_score, 10),
        "summary": (
            f"Analyzed {total} logs. {failed} failed logins detected "
            f"from {unique_failed} unique IPs."
        ),
        "findings": findings,
        "analysis_mode": "local",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


    return result


def call_openai_ai(summary):

    if not _OPENAI_AVAILABLE:

        return None


    api_key = os.environ.get("OPENAI_API_KEY")

    if not api_key:

        return None


    client = OpenAI(
        api_key=api_key
    )


    prompt = (
        "You are a security analyst. Analyze the following aggregated "
        "security log summary and return ONLY a valid JSON object with "
        "exactly these fields:\n"
        "{\n"
        '  "overall_risk": "LOW|MEDIUM|HIGH|CRITICAL",\n'
        '  "risk_score": 0-10,\n'
        '  "summary": "brief summary string",\n'
        '  "findings": [\n'
        "    {\n"
        '      "pattern": "string",\n'
        '      "risk": "LOW|MEDIUM|HIGH|CRITICAL",\n'
        '      "affected_ip": "IP or null",\n'
        '      "explanation": "string",\n'
        '      "recommendation": "string"\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "Summary data:\n"
    )


    prompt += json.dumps(
        summary,
        indent=2,
        default=str
    )


    try:

        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            temperature=0.2,
            max_tokens=1000,
            response_format={
                "type": "json_object"
            }
        )


        content = response.choices[0].message.content.strip()

        result = json.loads(content)


        required = [
            "overall_risk",
            "risk_score",
            "summary",
            "findings"
        ]


        if not all(key in result for key in required):

            return None


        if not isinstance(result["findings"], list):

            return None


        try:

            result["risk_score"] = int(result["risk_score"])

        except (ValueError, TypeError):

            result["risk_score"] = 0


        result["analysis_mode"] = "ai"

        result["timestamp"] = datetime.now(
            timezone.utc
        ).isoformat()


        return result


    except Exception:

        return None


def call_ollama_ai(summary):

    prompt = (
        "You are a cybersecurity analyst.\n"
        "Analyze the following security log summary.\n\n"
        "IMPORTANT:\n"
        "Return ONLY valid JSON.\n"
        "Do not use Markdown.\n"
        "Do not use ```.\n"
                "Do not add explanations outside the JSON.\n"
        "Each finding must have a clean 'pattern' without risk words.\n"
        "The 'risk' field must contain ONLY LOW, MEDIUM, HIGH, or CRITICAL.\n"
        "Do not repeat the risk level inside the pattern, explanation, or recommendation.\n\n"

        "The JSON must contain exactly these fields:\n"
        "The JSON must contain exactly these fields:\n"
        "{\n"
        '  "overall_risk": "LOW|MEDIUM|HIGH|CRITICAL",\n'
        '  "risk_score": 0-10,\n'
        '  "summary": "brief security summary",\n'
        '  "findings": [\n'
        "    {\n"
        '      "pattern": "string",\n'
        '      "risk": "LOW|MEDIUM|HIGH|CRITICAL",\n'
        '      "affected_ip": "IP or null",\n'
        '      "explanation": "string",\n'
        '      "recommendation": "string"\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "Security log summary:\n"
    )


    prompt += json.dumps(
        summary,
        indent=2,
        default=str
    )


    try:

        response = requests.post(
            "http://localhost:11434/api/generate",

            json={
                "model": "qwen2.5:3b",
                "prompt": prompt,
                "stream": False
            },

            timeout=120
        )


        response.raise_for_status()


        data = response.json()


        content = data.get(
            "response",
            ""
        ).strip()


        if not content:

            return None


        result = json.loads(content)


        required = [
            "overall_risk",
            "risk_score",
            "summary",
            "findings"
        ]


        if not all(
            key in result
            for key in required
        ):

            return None


        if not isinstance(
            result["findings"],
            list
        ):

            return None


        try:

            result["risk_score"] = int(
                result["risk_score"]
            )

        except (ValueError, TypeError):

            result["risk_score"] = 0


        result["analysis_mode"] = "ollama"


        result["timestamp"] = datetime.now(
            timezone.utc
        ).isoformat()


        return result


    except Exception:

        return None


def analyze_logs():

    summary = get_log_summary()


    # 1. Try OpenAI

    ai_result = call_openai_ai(summary)


    if ai_result:

        return ai_result


    # 2. Try Ollama

    ollama_result = call_ollama_ai(summary)


    if ollama_result:

        return ollama_result


    # 3. Local rule-based fallback

    result = get_local_analysis(summary)


    return result