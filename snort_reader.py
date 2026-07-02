file = open("snort_alerts.txt", "r")

for line in file:
    if "PING DETECTED" in line:
        print("🚨 Alert: Ping attack detected")

    elif "TCP CONNECTION DETECTED" in line:
        print("🚨 Alert: TCP connection detected")

file.close()
