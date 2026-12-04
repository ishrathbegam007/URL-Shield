from flask import Flask, render_template, request
import mysql.connector
from urllib.parse import urlparse
import ipaddress
import os
from dotenv import load_dotenv

load_dotenv()
print("DB Password Loaded:", bool(os.getenv("DB_PASSWORD")))
app = Flask(__name__)
def check_url(url):
    parsed = urlparse(url)

    # Check valid URL
    if not parsed.scheme or not parsed.netloc:
        return "Suspicious"

    # Check IP address
    try:
        ipaddress.ip_address(parsed.hostname)
        return "Suspicious"
    except ValueError:
        pass

    # Check suspicious patterns
    suspicious_words = [
        "login",
        "verify",
        "update",
        "free",
        "password",
        "bank"
    ]

    if any(word in url.lower() for word in suspicious_words):
        return "Suspicious"

    # Check HTTPS
    if parsed.scheme != "https":
        return "Suspicious"

    return "Safe"

@app.route('/')
def welcome():
    return render_template('welcome.html')

@app.route('/home')
def home():
    mydb = mysql.connector.connect(
        host="localhost",
        user="root",
        password=os.getenv("DB_PASSWORD"),
        database="phishing_detector"
    )

    cursor = mydb.cursor(buffered=True)
    cursor.execute("SELECT url, result, scanned_at FROM url_scans ORDER BY id DESC")
    history = cursor.fetchall()

    cursor.close()
    mydb.close()

    return render_template('index.html', history=history)
@app.route('/history')
def history_page():
    mydb = mysql.connector.connect(
        host="localhost",
        user="root",
        password=os.getenv("DB_PASSWORD"),
        database="phishing_detector"
    )

    cursor = mydb.cursor(buffered=True)
    cursor.execute("SELECT url, result, scanned_at FROM url_scans ORDER BY id DESC")
    history = cursor.fetchall()

    cursor.close()
    mydb.close()

    return render_template('history.html', history=history)
@app.route('/scan', methods=['POST'])
def scan():
    url = request.form.get('url', '').strip()

    if not url:
        return render_template(
            'index.html',
            result="Invalid URL",
            url=""
        )

    mydb = mysql.connector.connect(
        host="localhost",
        user="root",
        password=os.getenv("DB_PASSWORD"),
        database="phishing_detector"
    )

    cursor = mydb.cursor(buffered=True)

    cursor.execute(
        "SELECT result FROM url_scans WHERE url = %s",
        (url,)
    )

    data = cursor.fetchone()

    if data:
        result = data[0]
    else:
        result = check_url(url)

    # Save scan result in database
    cursor.execute(
        "INSERT INTO url_scans (url, result) VALUES (%s, %s)",
        (url, result)
    )

    mydb.commit()

    cursor.close()
    mydb.close()

    return render_template(
        'index.html',
        result=result,
        url=url
    )
mydb = mysql.connector.connect(
    host="localhost",
    user="root",
    password=os.getenv("DB_PASSWORD"),
    database="phishing_detector"
)

print("MySQL Connected Successfully!")

mydb.close()
if __name__ == '__main__':
    app.run(debug=True)