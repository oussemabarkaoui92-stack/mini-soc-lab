from database import create_database
from parser import analyze_logs
from alerts import detect_bruteforce

create_database()

success, failed, failed_ips, ip_counter = analyze_logs()

print("===================================")
print("         MINI SOC REPORT")
print("===================================")

print(f"Successful logins : {success}")
print(f"Failed logins     : {failed}")

print("\nSuspicious IPs:")

for ip in failed_ips:
    print("-", ip)

detect_bruteforce(ip_counter)