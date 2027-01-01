# 🛡️ Mini SOC Lab

A lightweight Security Operations Center (SOC) dashboard built with Python, Flask, SQLite, HTML, CSS and JavaScript.

The project monitors authentication logs, detects suspicious activity and provides a simple security dashboard for analyzing failed login attempts and potential brute-force attacks.

---

## 🎯 Project Objective

The goal of this project is to build a small SOC environment capable of:

- Monitoring authentication logs
- Detecting failed login attempts
- Identifying suspicious IP addresses
- Detecting potential brute-force attacks
- Classifying attacker risk levels
- Searching logs by IP address
- Exporting logs to CSV
- Visualizing login statistics

---

## 🚀 Features

### 📊 Login Statistics

The dashboard displays:

- Successful logins
- Failed logins
- Login statistics using a pie chart

### 🚨 Top Attackers

The system identifies the IP addresses generating the highest number of failed login attempts.

### ⚠️ Brute Force Detection

An IP is considered suspicious when it generates at least 3 failed login attempts.

Each alert displays:

- Attacker IP
- Number of failed attempts
- Last attempt
- Risk level

### 🔴 Risk Classification

The system classifies suspicious IP addresses:

| Attempts | Risk |
|---|---|
| 1–2 | 🟢 NORMAL |
| 3–4 | 🟡 LOW |
| 5–9 | 🟠 MEDIUM |
| 10+ | 🔴 HIGH |

### 🔍 Search by IP

The dashboard allows the analyst to search authentication logs using an IP address.

Example:

```text
192.168.1.20