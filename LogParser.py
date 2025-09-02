import json
from datetime import datetime
from collections import Counter

with open("sample_event_logs.json", "r") as f:
    logs = json.load(f)

failed_logins = 0
suspicious_logins = []
repeated_failed_logins = []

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
        if hour < 8 or hour > 20:
            suspicious_logins.append((user, ip, time_str))


ip_count = Counter(repeated_failed_logins)
duplicates = [ip for ip, count in ip_count.items() if count > 1 ]

alerts = {
    "total_failed_logins": failed_logins,
    "suspicious_logins": suspicious_logins,
    "repeated_failed_ips": duplicates
}

print(json.dumps(alerts, indent=4))