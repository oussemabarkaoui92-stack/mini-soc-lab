import os
from database import insert_log
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "..", "logs", "auth.log")

def analyze_logs():

    success = 0
    failed = 0

    failed_ips = []
    ip_counter = {}

    with open(LOG_FILE, "r") as file:

        for line in file:

            if "Accepted password" in line:

                success += 1

                ip = line.split("from")[1].strip()

                current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                insert_log(ip, "Success", current_time)

            elif "Failed password" in line:

                failed += 1

                ip = line.split("from")[1].strip()

                current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                insert_log(ip, "Failed", current_time)

                failed_ips.append(ip)

                if ip not in ip_counter:
                    ip_counter[ip] = 1
                else:
                    ip_counter[ip] += 1

    return success, failed, failed_ips, ip_counter