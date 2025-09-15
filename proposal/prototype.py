import time
import random
import json
from datetime import datetime, timedelta, timezone as tz
from collections import defaultdict


LOG_FILE = "./enterprise_logs.jsonl"
EVENTS = ["LOGIN", "LOGOUT", "PURCHASE", "ERROR", "ACCESS"]
USERS = ["johan", "bob", "mike", "alfred", "sarah"]

def generate_log_entry():
    return {
        "timestamp": datetime.now(tz.utc).isoformat(),
        "user": random.choice(USERS),
        "event": random.choice(EVENTS),
        "details": {
            "ip": f"192.168.1.{random.randint(1, 254)}",
            "amount:": round(random.uniform(10, 500), 2) if random.random() < 0.3 else None,
        }
    }

def write_logs(n=50):
    with open(LOG_FILE, "a") as f:
        for _ in range(n):
            entry = generate_log_entry()
            f.write(json.dumps(entry) + "\n")
            time.sleep(0.05)

def analyze_logs():
    counts = defaultdict(int)
    errors = []
    login_activity = defaultdict(list)

    with open(LOG_FILE, "r") as f:
        for line in f:
            entry = json.loads(line)
            event = entry["event"]
            user = entry["user"]
            ts = datetime.fromisoformat(entry["timestamp"])

            counts[event] += 1
            if event == "ERROR":
                errors.append(entry)
            if event == "LOGIN":
                login_activity[user].append(ts)

    print("=== Event Counts ===")
    for k, v in counts.items():
        print(f"{k}: {v}")

    print("\n=== Errors ===")
    for e in errors:
        print(e)

    print("\n=== Anomaly Detection (too many logins in 10s) ===")
    for user, timestamps in login_activity.items():
        timestamps.sort()
        for i in range(1, len(timestamps)):
            if (timestamps[i] - timestamps[i-1]) < timedelta(seconds=10):
                print(f"⚠️ Suspicious login burst by {user} at {timestamps[i]}")

if __name__ == "__main__":
    print("Generating logs...")
    write_logs(100)  # generate 100 logs

    print("\nAnalyzing logs...")
    analyze_logs()