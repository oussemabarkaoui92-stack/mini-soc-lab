def detect_bruteforce(ip_counter):

    print("\nBRUTE FORCE CHECK")

    for ip, attempts in ip_counter.items():

        if attempts >= 3:
            print(f"⚠️ BRUTE FORCE DETECTED -> {ip} ({attempts} attempts)")