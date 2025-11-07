# app.py - ZeroGate Network Vulnerability Scanner (Final)
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from werkzeug.security import generate_password_hash, check_password_hash
import nmap
import socket
import requests
import re
import sqlite3
from datetime import datetime
import random
import ftplib
import operator
import io
app = Flask(__name__)
app.secret_key = "supersecretkey"
try:
    google_search  # This variable is provided globally by the execution environment.
except NameError:
    # If not defined by the runtime, create a simple stub to prevent the static error.
    class GoogleSearchStub:
        def search(self, queries):
            # This logic will only run if the actual tool isn't available.
            return [[{'results': [
                {'title': 'Search Tool Unavailable', 'snippet': 'External search is not supported in this runtime.',
                 'url': '#'}]}]]
    google_search = GoogleSearchStub()

def is_strong(password):
    """Checks if a password meets complexity requirements."""
    return bool(re.match(r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$', password))


def create_user_table():
    """Initializes the SQLite database for user storage."""
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        email TEXT UNIQUE,
        password TEXT
    )''')
    conn.commit()
    conn.close()


create_user_table()

known_exploits = {
    "vsftpd 2.3.4": "CRITICAL: Patch Latency (Configuration Debt). Metasploit backdoor exploit available.",
    "Apache httpd 2.4.49": "Path traversal - CVE-2021-41773 known (MEDIUM).",
    "OpenSSH 7.2p2": "Credential leak via outdated keys (MEDIUM)."
}
SEVERITY_MAPPING = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}


def calculate_severity(service, version, cves, custom_check_risk, custom_reason, custom_mitigation):
    """
    Determines the risk severity based on service version, CVE data, and custom check results.
    Returns: (severity_string, reason_string, mitigation_string)
    """
    # 1. Custom Check Risk (Highest priority - handles CRITICAL contextual checks like FTP)
    if custom_check_risk != "NONE":
        return custom_check_risk, custom_reason, custom_mitigation

    full_version_str = f"{service} {version}"

    # 2. Known Critical Exploits (Promoted to CRITICAL for extreme latency)
    if full_version_str in known_exploits:
        reason_detail = known_exploits[full_version_str]

        # Check if the reason starts with CRITICAL (our flag for patch latency/extreme risk)
        if reason_detail.startswith("CRITICAL"):
            reason = reason_detail
            mitigation = "IMMEDIATELY patch or disable the vulnerable service. Review patch management process history."
            return "CRITICAL", reason, mitigation

        # Default HIGH/MEDIUM from hardcoded list
        reason = reason_detail
        mitigation = "IMMEDIATELY patch or disable the vulnerable service."
        return "HIGH", reason, mitigation  # Default to HIGH if specific severity isn't flagged

    # 3. Live CVEs Detected
    if cves:
        reason = f"{len(cves)} live CVEs found via Vulners.com."
        mitigation = "Consult CVE details and apply vendor security patches."
        return "MEDIUM", reason, mitigation

    # 4. Insecure Protocols (Handled by custom checks, skipping the old simple check here)
    # The dedicated check_ftp_context handles FTP/Telnet logic now.

    # 5. Outdated Software Heuristic
    # Simple check: flag if version starts with 1. (e.g. Apache 1.3)
    if version and version != "unknown" and version.startswith("1."):
        reason = "Service version is potentially old or end-of-life (EOL)."
        mitigation = "Verify service support status and update to a current, stable branch."
        return "LOW", reason, mitigation

    # 6. Default Safe
    return "NONE", "No known vulnerabilities, misconfigurations, or EOL versions detected.", "Maintain regular patch cycles and monitoring."

def check_ftp_context(ip, open_ports):
    """
    Checks for anonymous login on FTP (Port 21) AND provides contextual risk based on
    the presence of a secure alternative (SSH/SFTP on 22).
    """
    is_ftp_open = 21 in open_ports
    is_ssh_open = 22 in open_ports

    if is_ftp_open:
        # 1. Check for Anonymous Login (EXTREME RISK)
        try:
            ftp = ftplib.FTP(timeout=3)
            ftp.connect(ip, 21)
            ftp.login('anonymous', 'guest@')
            ftp.quit()
            return "CRITICAL", "FTP Anonymous Login Successful - EXTREME RISK", "Disable anonymous access immediately and enforce strong user credentials."
        except ftplib.error_perm:

            pass
        except Exception:
            pass

        # 2. Check Protocol Security Context (Risk adjusted by SSH presence)
        if is_ssh_open:
            reason = "Insecure protocol (FTP) detected, but secure SSH/SFTP alternative (Port 22) is available."
            mitigation = "Disable FTP (Port 21) immediately and enforce SFTP for all transfers."
            return "MEDIUM", reason, mitigation
        else:

            reason = "Insecure protocol (FTP) detected and no secure alternative (SSH/SFTP) is open on this host."
            mitigation = "IMMEDIATELY migrate all file transfer needs to SFTP/FTPS, then disable FTP (Port 21)."
            return "HIGH", reason, mitigation

    return "NONE", None, None


def check_web_misconfigurations(ip, port):
    """Checks common web server default paths."""
    common_paths = ["/admin/", "/phpmyadmin/"]
    for path in common_paths:
        try:
            url = f"http://{ip}:{port}{path}"
            r = requests.get(url, timeout=2)
            if r.status_code == 200:
                return "MEDIUM", f"Sensitive web path found: {path} returned 200 OK.", "Restrict access to sensitive administrative paths using firewalls or authentication."
        except:
            continue
    return "NONE", None, None

COMPLEX_PROTOCOLS = ["msrpc", "microsoft-ds", "netbios-ssn", "smb", "ldap"]


def grab_banner(ip, port, service_name):
    """
    Grabs raw service banner, avoiding complex protocols that don't banner.
    """
    if service_name in COMPLEX_PROTOCOLS:
        return "N/A (Complex Protocol - Banner not expected)"

    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect((ip, int(port)))
        # Receive the first chunk of data
        banner = s.recv(1024).decode(errors='ignore').strip()
        s.close()
        return banner.split('\n')[0] if banner else f"No banner from port {port}"
    except socket.timeout:
        return f"Timeout – no immediate banner response on port {port}"
    except Exception:
        return "Banner not available (connection or decode error)"

def get_geolocation(ip):
    """Fetches approximate geographical location of the IP."""
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=2).json()
        if r.get("status") == "success":
            return f"{r.get('city')}, {r.get('country')}"
        return "Untraceable - location not available"
    except Exception:
        return "Untraceable - geo lookup failed"


def fetch_live_cves(query):
    """Searches vulners.com API for live CVEs related to service version."""
    try:
        r = requests.get(f"https://vulners.com/api/v3/search/lucene/?query={query}", timeout=3)
        data = r.json()
        if data.get("data", {}).get("search"):
            return [item["id"] for item in data["data"]["search"][:3]]
        return []
    except Exception:
        return []

def fetch_security_news(query):
    """Fetches external security news related to the target IP/Domain."""
    try:
        search_query = f"{query} security breach vulnerability news"
        results = google_search.search(queries=[search_query])
        news_items = []
        for result in results[0]['results'][:5]:  # Take top 5 results
            news_items.append({
                "title": result.get('title', 'No Title'),
                "snippet": result.get('snippet', 'No snippet available.'),
                "url": result.get('url', '#')
            })

        return news_items
    except Exception:
        return [{"title": "News Lookup Failed", "snippet": "External service may be unreachable.", "url": "#"}]

def detect_os(open_ports):
    """Guess the OS based on common port signatures."""
    ports = set(open_ports)
    if 135 in ports or 445 in ports:
        return "Likely Windows - RPC/SMB signatures detected"
    elif 22 in ports or 80 in ports:
        return "Likely Unix/Linux - SSH or Web server detected"
    return "OS signature inconclusive or host appears stealthy"


def save_history(ip, ports, geo, results):
    """Appends scan results to a simple text history file."""
    geo_clean = ''.join(c for c in geo if ord(c) < 128)
    with open("scan_history.txt", "a", encoding="utf-8") as f:
        f.write(f"Scan for {ip} ({ports}) at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Location: {geo_clean}\n")
        for r in results:
            if "error" in r:
                f.write(f"  [ERROR] {r['error']}\n")
            else:
                cves = ', '.join(r['cves']) if r['cves'] else 'None'
                f.write(
                    f"  Port {r['port']} | State: {r['state']} | Service: {r['service']} {r['version']} | Severity: {r['severity']} | Reason: {r['reason']} | Mitigation: {r['mitigation']} | CVEs: {cves}\n")
        f.write("-" * 60 + "\n")


def run_scan(ip, ports):
    """Main scanning logic using Nmap and custom checks."""
    results = []
    open_ports = []

    try:
        scanner = nmap.PortScanner()
        scanner.scan(ip, ports, arguments='-sV -T4')
    except nmap.PortScannerError as e:
        results.append({"error": f"Nmap error: {e}. Check if Nmap is installed and target is valid."})
        return results, "OS undetected", open_ports
    except Exception:
        results.append({"error": f"An unknown error occurred during the Nmap scan."})
        return results, "OS undetected", open_ports

    if ip not in scanner.all_hosts():
        results.append({"error": f"No scan results returned for {ip}. Host may be unreachable or blocked."})
        return results, "OS undetected", open_ports

    if 'tcp' in scanner[ip]:
        # First pass to collect ALL open ports for contextual checks
        for port in scanner[ip]['tcp']:
            port_info = scanner[ip]['tcp'][port]
            if port_info.get("state") == "open":
                open_ports.append(port)


        # 1. FTP/SSH Contextual Check
        ftp_risk, ftp_reason, ftp_mitigation = check_ftp_context(ip, open_ports)

        for port in scanner[ip]['tcp']:
            port_info = scanner[ip]['tcp'][port]
            service = port_info.get("name", "unknown")
            version = port_info.get("version", "unknown")

            custom_risk, custom_reason, custom_mitigation = "NONE", None, None
            if port == 21 and port_info.get("state") == "open":
                custom_risk, custom_reason, custom_mitigation = ftp_risk, ftp_reason, ftp_mitigation

            elif port in [80, 443] and port_info.get("state") == "open":
                custom_risk, custom_reason, custom_mitigation = check_web_misconfigurations(ip, port)

            cves = []
            if service != "unknown" or version != "unknown":
                cves = fetch_live_cves(f"{service} {version}")

            severity, reason, mitigation = calculate_severity(
                service,
                version,
                cves,
                custom_risk,
                custom_reason,
                custom_mitigation
            )

            banner = grab_banner(ip, port, service)

            results.append({
                "port": port,
                "state": port_info.get("state", "unknown"),
                "service": service,
                "version": version,
                "banner": banner,
                "cves": cves,
                "severity": severity,
                "reason": reason,
                "mitigation": mitigation
            })
    else:
        results.append({"error": "No open TCP ports detected."})

    results.sort(key=lambda x: SEVERITY_MAPPING.get(x.get('severity', 'NONE'), 0), reverse=True)

    return results, detect_os(open_ports), open_ports


@app.route("/")
def home():
    return redirect(url_for("login"))


@app.route("/welcome")
def welcome():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("welcome.html")

def format_report_for_download(ip, ports, geo, results, news):
    """Formats the specific scan results into a plain text string."""
    report_content = f"ZeroGate Network Vulnerability Report\n"
    report_content += "=" * 40 + "\n"
    report_content += f"Target: {ip}\n"
    report_content += f"Scanned Ports: {ports}\n"
    report_content += f"Approx. Location: {geo}\n"
    report_content += f"Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
    report_content += "=" * 40 + "\n\n"

    critical_count = sum(1 for r in results if r.get("severity") == "CRITICAL")
    high_count = sum(1 for r in results if r.get("severity") == "HIGH")
    medium_count = sum(1 for r in results if r.get("severity") == "MEDIUM")

    report_content += f"SUMMARY:\n"
    report_content += f"  CRITICAL Severity Findings: {critical_count}\n"
    report_content += f"  HIGH Severity Findings: {high_count}\n"
    report_content += f"  MEDIUM Severity Findings: {medium_count}\n\n"

    report_content += "FINDINGS (Sorted by Severity):\n"
    report_content += "{:<6} {:<10} {:<20} {:<8} {:<100}\n".format("PORT", "STATE", "SERVICE", "SEVERITY",
                                                                   "REASON / MITIGATION")
    report_content += "-" * 150 + "\n"

    for r in results:
        if "error" in r:
            report_content += f"  [ERROR] {r['error']}\n"
        else:
            cves = f"({', '.join(r['cves'])})" if r['cves'] else ""
            line1 = "{:<6} {:<10} {:<20} {:<8} REASON: {}\n".format(
                r['port'], r['state'].upper(), f"{r['service']} {r['version']}", r['severity'].upper(),
                f"{r['reason']} {cves}"
            )

            line2 = "{:<50} MITIGATION: {}\n".format(" ", r['mitigation'])

            report_content += line1
            report_content += line2
            report_content += "-" * 150 + "\n"

    report_content += "\n\n"
    report_content += "=" * 40 + "\n"
    report_content += "PAST SECURITY NEWS & LEAKS (External Context)\n"
    report_content += "=" * 40 + "\n"
    if news and news[0].get("title") != "News Lookup Failed":
        for item in news:
            report_content += f"Title: {item.get('title')}\n"
            report_content += f"Snippet: {item.get('snippet')}\n"
            report_content += f"URL: {item.get('url')}\n"
            report_content += "--------------------\n"
    else:
        report_content += "Automated news lookup failed or found no specific results. Please use the manual search button on the web report.\n"

    return report_content


@app.route("/scanner", methods=["GET", "POST"])
def scanner():
    if "user" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        target = request.form["target"].replace("http://", "").replace("https://", "").split('/')[0]
        ports = request.form["ports"]

        if not re.match(r'^((\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9\-\.]+)', target):
            flash("Invalid target IP or domain format.")
            return redirect(url_for("scanner"))

        geo_info = get_geolocation(target)
        scan_results, os_guess, open_ports = run_scan(target, ports)
        news_results = fetch_security_news(target)
        session['last_scan'] = {
            'ip': target,
            'ports': ports,
            'geo': geo_info,
            'results': scan_results,
            'news': news_results
        }

        critical_count = sum(1 for r in scan_results if r.get("severity") == "CRITICAL")
        high_count = sum(1 for r in scan_results if r.get("severity") == "HIGH")
        medium_count = sum(1 for r in scan_results if r.get("severity") == "MEDIUM")

        if critical_count > 0:
            flash(
                f"IMMEDIATE ACTION: **{critical_count} CRITICAL-severity** vulnerabilities detected due to known flaws or severe misconfigurations. Address them first.")
        elif high_count > 0:
            flash(f"ATTENTION: **{high_count} HIGH-severity** vulnerabilities detected. Address them immediately.")
        elif medium_count > 0:
            flash(f"WARNING: **{medium_count} MEDIUM-severity** issues found. Review the report.")
        else:
            flash(random.choice([
                "This system appears resilient. No critical issues found.",
                "Clean scan results. Consider regular monitoring.",
                "If this is your server: well done, maintain vigilance."
            ]))

        save_history(target, ports, geo_info, scan_results)
        return render_template("results.html",
                               ip=target,
                               ports=ports,
                               results=scan_results,
                               geo=geo_info,
                               os=os_guess,
                               news=news_results)

    return render_template("index.html")
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        email = request.form["email"]
        password = request.form["password"]

        if not is_strong(password):
            flash("Password must be at least 8 characters with uppercase, lowercase, digit & special character.")
            return redirect(url_for("register"))

        hashed = generate_password_hash(password)
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        try:
            c.execute("INSERT INTO users (username, email, password) VALUES (?, ?, ?)", (username, email, hashed))
            conn.commit()
            flash("Registration successful! You can now login.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username or email already exists.")
            return redirect(url_for("register"))
        except Exception:
            flash("An unknown error occurred during registration.")
            return redirect(url_for("register"))
        finally:
            conn.close()

    return render_template("register.html")
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute("SELECT password FROM users WHERE username=?", (username,))
        data = c.fetchone()
        conn.close()

        if data and check_password_hash(data[0], password):
            session["user"] = username
            return redirect(url_for("welcome"))
        else:
            flash("Invalid username or password.")
            return redirect(url_for("login"))
    return render_template("login.html")
@app.route("/logout")
def logout():
    session.pop("user", None)
    flash("Logged out.")
    return redirect(url_for("login"))
@app.route("/download_report")
def download_report():
    if "user" not in session or 'last_scan' not in session:
        flash("No scan report found to download.")
        return redirect(url_for("scanner"))

    scan_data = session['last_scan']

    report_content = format_report_for_download(
        scan_data['ip'],
        scan_data['ports'],
        scan_data['geo'],
        scan_data['results'],
        scan_data['news']
    )

    buffer = io.BytesIO(report_content.encode('utf-8'))

    filename = f"ZeroGate_Report_{scan_data['ip']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"

    return send_file(
        buffer,
        as_attachment=True,
        download_name=filename,
        mimetype='text/plain'
    )
if __name__ == "__main__":
    app.run(debug=True)
