from flask import Flask, render_template, request, send_file
import sqlite3
import csv
import os

# Flask application
app = Flask(__name__, template_folder="Templates")


# Home Dashboard
@app.route("/")
def index():

    conn = sqlite3.connect("ids_alerts.db")
    cursor = conn.cursor()

    search = request.args.get("search")

    if search:
        cursor.execute("""
            SELECT id,
                   attack_type,
                   source_ip,
                   destination_ip,
                   protocol,
                   timestamp
            FROM alerts
            WHERE attack_type LIKE ?
            OR source_ip LIKE ?
            OR destination_ip LIKE ?
            OR protocol LIKE ?
            ORDER BY id DESC
            LIMIT 100
        """, (
            '%' + search + '%',
            '%' + search + '%',
            '%' + search + '%',
            '%' + search + '%'
        ))

    else:
        cursor.execute("""
            SELECT id,
                   attack_type,
                   source_ip,
                   destination_ip,
                   protocol,
                   timestamp
            FROM alerts
            ORDER BY id DESC
            LIMIT 100
        """)

    attacks = cursor.fetchall()


    # Total attack count
    cursor.execute("SELECT COUNT(*) FROM alerts")
    total_attacks = cursor.fetchone()[0]


    conn.close()


    return render_template(
        "index.html",
        attacks=attacks,
        total_attacks=total_attacks
    )


# Download CSV report
@app.route("/download")
def download_csv():

    conn = sqlite3.connect("ids_alerts.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM alerts
    """)

    rows = cursor.fetchall()

    conn.close()


    filename = "ids_report.csv"

    with open(filename, "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "ID",
            "Attack Type",
            "Source IP",
            "Destination IP",
            "Protocol",
            "Port",
            "Timestamp"
        ])

        writer.writerows(rows)


    return send_file(
        filename,
        as_attachment=True
    )


# Download Snort logs
@app.route("/download_logs")
def download_logs():

    logfile = "snort_alerts.txt"

    if os.path.exists(logfile):

        return send_file(
            logfile,
            as_attachment=True
        )

    return "Snort log file not found!"


# Start Flask server
if __name__ == "__main__":

    app.run(
        debug=True,
        host="0.0.0.0",
        port=5000
    )
