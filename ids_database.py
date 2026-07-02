import sqlite3
import re
from datetime import datetime

# Connect to SQLite database
conn = sqlite3.connect("ids_alerts.db")
cursor = conn.cursor()

# Create alerts table
cursor.execute("""
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_type TEXT,
    source_ip TEXT,
    destination_ip TEXT,
    protocol TEXT,
    port TEXT,
    timestamp TEXT
)
""")

# Open Snort alert file
with open("snort_alerts.txt", "r") as file:
    for line in file:

        # Detect attack type
        if "PING DETECTED" in line:
            attack_type = "PING ATTACK"
            protocol = "ICMP"

        elif "TCP CONNECTION DETECTED" in line:
            attack_type = "TCP ATTACK"
            protocol = "TCP"

        else:
            continue

        # Extract IP addresses
        ip_match = re.search(
            r'(\d+\.\d+\.\d+\.\d+):?\d*\s*->\s*(\d+\.\d+\.\d+\.\d+):?(\d*)',
            line
        )

        if ip_match:
            source_ip = ip_match.group(1)
            destination_ip = ip_match.group(2)

            if protocol == "TCP":
                port = ip_match.group(3)
                if port == "":
                    port = "N/A"
            else:
                port = "N/A"
        else:
            source_ip = "Unknown"
            destination_ip = "Unknown"
            port = "N/A"

        # Extract timestamp
        time_match = re.search(
            r'(\d{2}/\d{2}-\d{2}:\d{2}:\d{2})',
            line
        )

        if time_match:
            timestamp = time_match.group(1)
        else:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Insert into database
        cursor.execute("""
        INSERT INTO alerts
        (attack_type, source_ip, destination_ip, protocol, port, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
        """, (
            attack_type,
            source_ip,
            destination_ip,
            protocol,
            port,
            timestamp
        ))

# Save changes
conn.commit()

# Close database connection
conn.close()

print("Advanced alert details saved successfully!")
