import json
from datetime import datetime, timedelta
from collections import Counter, defaultdict

with open("sample_event_logs.json", "r") as f:
    logs = json.load(f)

failed_logins = 0
suspicious_logins = []
repeated_failed_logins = []
failed_by_ip = defaultdict(list)
brute_force_alerts = []


for log in logs:
    event_id = log.get("EventID")
    time_str = log.get("TimeCreated")
    user = log.get("TargetUserName")
    ip = log.get("IpAddress", "N/A")

    time_obj = datetime.fromisoformat(time_str)
    hour = time_obj.hour


    if event_id == 4625:
        failed_logins += 1
        repeated_failed_logins.append(ip)
        failed_by_ip[ip].append(time_obj)
        if hour < 8 or hour > 20:
            suspicious_logins.append((user, ip, time_str))


ip_count = Counter(repeated_failed_logins)
duplicates = [ip for ip, count in ip_count.items() if count > 1 ]

for ip, timestamps in failed_by_ip.items():
    timestamps.sort()
    for i in range(len(timestamps)):
        window = [t for t in timestamps if timestamps[i] <= t <= timestamps[i] + timedelta(minutes=10)]
        if len(window) >= 5:
            brute_force_alerts.append((ip, len(window)))
            # print(f"IP {ip} had {len(window)} failed attempts within 10 minutes (possible brute-force).")
            # for w in window:
            #     print(f"   - {w}")

alerts = {
    "total_failed_logins": failed_logins,
    "suspicious_logins": suspicious_logins,
    "repeated_failed_ips": duplicates,
    "brute_force_alerts": brute_force_alerts,
}

print(json.dumps(alerts, indent=4))
