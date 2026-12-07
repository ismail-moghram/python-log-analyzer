import re 
from collections import defaultdict 
import argparse

FAILED_PATTERN = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?Failed password.*?from\s+(\d+\.\d+\.\d+\.\d+)"
)
def parse_log(logfile, threshold):
    ip_data = defaultdict(lambda: {"count": 0, "first_seen": None, "last_seen": None})
    with open(logfile, 'r', encoding="utf-8") as file: 

        for line in file:
            match = FAILED_PATTERN.search(line)
            if match:
                timestamp = match.group(1)
                ip_address = match.group(2)
                ip_data[ip_address]["count"] +=1  

                if ip_data[ip_address]["first_seen"] is None:
                 ip_data[ip_address]["first_seen"] = timestamp
                ip_data[ip_address]["last_seen"] = timestamp
         
    print(f"\n--- Security Log Analysis Report (Threshold >= {threshold}) ---") 
    found_suspicious = False
    for ip, data in ip_data.items():
        if data["count"] >= threshold:
            found_suspicious = True
            print(f"IP Address: {ip:<15} | Failed Attempts: {data['count']:<3} | First_Seen: {data['first_seen']} | Last_Seen: {data['last_seen']}")

    if not found_suspicious:
       print("No IP addresses exceeded the threshold.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze SSH auth logs for failed login attempts")
    parser.add_argument("logfile", help="Path to the SSH auth log file")

    parser.add_argument("--threshold", type=int, default=5, help="Minimum failed attempts to flag an IP (default: 5)")

    args = parser.parse_args()
    parse_log(args.logfile, args.threshold)