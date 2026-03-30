from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, Response
import os
import re
import time
import json
import uuid
import socket
import ipaddress
import threading
import psutil
from datetime import datetime
from dotenv import load_dotenv
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), '..', '.env'))

from scanner import PortScanner
from parser import parse_scan_data
from risk_engine import analyze_risk
from recommendation import generate_recommendations
from pdf_exporter import generate_pdf

app = Flask(__name__)

# ── Secret Key ────────────────────────────────────────────────────────────────
_secret = os.environ.get('SECRET_KEY')
if not _secret:
    import secrets
    _secret = secrets.token_hex(32)
    print("WARNING: SECRET_KEY not set in environment. Using a random key (sessions will reset on restart).")
app.secret_key = _secret

# ── Rate Limiting (#3) ─────────────────────────────────────────────────────────
# Limit scan submissions to 5 per minute per IP to prevent DoS via scan flooding.
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "60 per hour"],
    storage_uri="memory://"
)

# ── Data directory ─────────────────────────────────────────────────────────────
DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
os.makedirs(DATA_DIR, exist_ok=True)

# ── In-memory task store ───────────────────────────────────────────────────────
# Maps task_id -> { 'status', 'result', 'error', 'created_at' }
# (#2) TTL eviction: tasks older than TASK_TTL_SECONDS are purged automatically.
_tasks: dict = {}
_tasks_lock = threading.Lock()
TASK_TTL_SECONDS = 3600  # 1 hour


def _evict_old_tasks():
    """Remove finished tasks older than TASK_TTL_SECONDS."""
    cutoff = time.time() - TASK_TTL_SECONDS
    with _tasks_lock:
        to_delete = [
            tid for tid, t in _tasks.items()
            if t.get('created_at', 0) < cutoff and t['status'] in ('done', 'error')
        ]
        for tid in to_delete:
            del _tasks[tid]


# ── Allowed scan types (#6) ────────────────────────────────────────────────────
ALLOWED_SCAN_TYPES = {'quick', 'full', 'stealth', 'vuln'}

# ── IP / target validation ─────────────────────────────────────────────────────
_VALID_TARGET_RE = re.compile(
    r'^('
    r'(\d{1,3}\.){3}\d{1,3}'           # IPv4
    r'|'
    r'([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}'  # hostname/domain
    r'|localhost'
    r')$'
)

# RFC 1918 + loopback + link-local private ranges
_PRIVATE_NETWORKS = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),
    ipaddress.ip_network('::1/128'),
    ipaddress.ip_network('fc00::/7'),
]


def _is_private_ip(addr_str: str) -> bool:
    """Return True if the given IP string falls in a private range."""
    try:
        addr = ipaddress.ip_address(addr_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def _resolve_hostname(hostname: str) -> str | None:
    """
    Resolve a hostname to its first IPv4 address.
    (#4) Used to block hostnames that resolve to private/internal IPs (SSRF via DNS).
    Returns None if resolution fails.
    """
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def is_valid_target(target: str) -> tuple[bool, str]:
    """
    Returns (is_valid, error_reason).
    Validates format, IPv4 octets, and private-range SSRF for both raw IPs and hostnames.
    """
    if not target or len(target) > 253:
        return False, "Target is empty or too long."
    if not _VALID_TARGET_RE.match(target):
        return False, f"'{target}' is not a valid IP address or hostname."

    parts = target.split('.')
    is_raw_ipv4 = len(parts) == 4 and all(p.isdigit() for p in parts)

    if is_raw_ipv4:
        if not all(0 <= int(p) <= 255 for p in parts):
            return False, f"IPv4 address '{target}' has octets out of range."
        if _is_private_ip(target):
            return False, (
                f"'{target}' is a private/internal IP. "
                "Scanning internal networks is not permitted. "
                "Use your own authorised target or 'scanme.nmap.org'."
            )
    else:
        # (#4) Resolve hostname and check if it points to a private range.
        resolved = _resolve_hostname(target)
        if resolved and _is_private_ip(resolved):
            return False, (
                f"'{target}' resolves to the internal address {resolved}, "
                "which is not permitted for security reasons."
            )

    return True, ""


# ── Background worker ──────────────────────────────────────────────────────────
def _run_scan_task(task_id: str, target: str, scan_type: str):
    """Runs the Nmap scan in a background thread and writes result to _tasks."""
    with _tasks_lock:
        _tasks[task_id]['status'] = 'running'

    try:
        _evict_old_tasks()  # housekeeping on each new scan

        scanner = PortScanner()
        start_time = time.time()
        hosts, scan_result, timeline = scanner.scan(target, scan_type=scan_type)
        scan_duration = round(time.time() - start_time, 2)
        timeline.append({"phase": "Total Scan Time", "duration": scan_duration})

        if not hosts or scan_result is None:
            with _tasks_lock:
                _tasks[task_id]['status'] = 'error'
                _tasks[task_id]['error'] = f"Scan failed or target '{target}' is unreachable."
            return

        host = hosts[0]
        parsed_data = parse_scan_data(scan_result, host)
        risk_analysis = analyze_risk(parsed_data)
        recommendations = generate_recommendations(risk_analysis)

        context = {
            "target": target,
            "scan_type": scan_type,
            "scan_duration": scan_duration,
            "timeline": timeline,
            "risk_analysis": risk_analysis,
            "recommendations": recommendations,
        }

        with _tasks_lock:
            _tasks[task_id]['status'] = 'done'
            _tasks[task_id]['result'] = context

    except Exception as e:
        with _tasks_lock:
            _tasks[task_id]['status'] = 'error'
            _tasks[task_id]['error'] = str(e)


# ── Routes ─────────────────────────────────────────────────────────────────────
@app.route('/', methods=['GET', 'POST'])
@limiter.limit("10 per minute", methods=["POST"])  # (#3) Rate limit scan submissions
def index():
    if request.method == 'POST':
        target = request.form.get('target', '').strip()
        scan_type = request.form.get('scan_type', 'quick')

        if not target:
            flash("Please enter an IP address or domain.")
            return redirect(url_for('index'))

        # (#6) Whitelist validation — reject any crafted scan_type values
        if scan_type not in ALLOWED_SCAN_TYPES:
            flash(f"Invalid scan type '{scan_type}'. Choose from: Quick, Full, Stealth, Vulnerability.")
            return redirect(url_for('index'))

        valid, reason = is_valid_target(target)
        if not valid:
            flash(reason)
            return redirect(url_for('index'))

        if scan_type == 'stealth':
            flash("ℹ️ Stealth (SYN) scan requires administrator/root privileges. If the scan fails, try running as admin.")

        task_id = str(uuid.uuid4())
        with _tasks_lock:
            _tasks[task_id] = {
                'status': 'pending',
                'result': None,
                'error': None,
                'created_at': time.time()   # (#2) TTL timestamp
            }

        thread = threading.Thread(target=_run_scan_task, args=(task_id, target, scan_type), daemon=True)
        thread.start()

        return redirect(url_for('scan_status_page', task_id=task_id))

    # Sanitize X-Forwarded-For — only take the first IP and validate it.
    raw_xff = request.headers.get('X-Forwarded-For', '')
    if raw_xff:
        candidate = raw_xff.split(',')[0].strip()
        try:
            ipaddress.ip_address(candidate)
            visitor_ip = candidate
        except ValueError:
            visitor_ip = request.remote_addr
    else:
        visitor_ip = request.remote_addr

    return render_template('index.html', auto_ip=visitor_ip or '127.0.0.1')


@app.route('/scan/<task_id>')
def scan_status_page(task_id):
    """A dedicated page that polls for the scan result."""
    with _tasks_lock:
        task = _tasks.get(task_id)
    if not task:
        flash("Scan task not found or expired. Please start a new scan.")
        return redirect(url_for('index'))
    if task['status'] == 'done':
        return render_template('result.html', **task['result'], task_id=task_id)
    return render_template('scanning.html', task_id=task_id)


@app.route('/api/scan_status/<task_id>')
def api_scan_status(task_id):
    """JSON endpoint for polling scan progress."""
    with _tasks_lock:
        task = _tasks.get(task_id)
    if not task:
        return jsonify({"status": "not_found"}), 404
    if task['status'] == 'error':
        return jsonify({"status": "error", "message": task.get('error', 'Unknown error')})
    return jsonify({"status": task['status']})


@app.route('/export/pdf/<task_id>')
def export_pdf(task_id):
    """Generate and stream a PDF report for a specific scan task."""
    with _tasks_lock:
        task = _tasks.get(task_id)

    if not task or task['status'] != 'done':
        flash("Scan not complete or expired. Please run a scan first.")
        return redirect(url_for('index'))
    try:
        context = task['result']
        pdf_bytes = generate_pdf(context)
        target_safe = context.get('target', 'scan').replace('.', '_').replace(':', '_')
        # (#10) Properly quoted Content-Disposition filename
        filename = f'qguardian_{target_safe}_{datetime.now().strftime("%Y%m%d_%H%M")}.pdf'
        return Response(
            pdf_bytes,
            mimetype='application/pdf',
            headers={'Content-Disposition': f'attachment; filename="{filename}"'}
        )
    except Exception as e:
        flash(f"PDF generation failed: {e}")
        return redirect(url_for('index'))


@app.route('/export/json/<task_id>')
def export_report(task_id):
    """Export raw JSON data for a specific scan task."""
    with _tasks_lock:
        task = _tasks.get(task_id)
    if not task or task['status'] != 'done':
        flash("Scan not complete or expired.")
        return redirect(url_for('index'))
    target_safe = task['result'].get('target', 'scan').replace('.', '_').replace(':', '_')
    filename = f'qguardian_{target_safe}_{datetime.now().strftime("%Y%m%d_%H%M")}.json'
    # (#10) Properly quoted Content-Disposition filename
    return jsonify(task['result']), 200, {'Content-Disposition': f'attachment; filename="{filename}"'}


@app.route('/api/local_ports')
@limiter.limit("30 per minute")
def local_ports():
    """
    Exposes connections on the local machine. Restricted to loopback only.
    """
    remote = request.remote_addr
    try:
        addr = ipaddress.ip_address(remote)
        if not (addr.is_loopback or addr == ipaddress.ip_address('::1')):
            return jsonify({"status": "error", "message": "Access denied. Available from localhost only."}), 403
    except ValueError:
        return jsonify({"status": "error", "message": "Invalid remote address."}), 403

    try:
        connections = psutil.net_connections(kind='inet')
        port_data = []
        for conn in connections:
            if conn.status in ['LISTEN', 'ESTABLISHED']:
                proc_name = "Unknown"
                try:
                    if conn.pid:
                        proc = psutil.Process(conn.pid)
                        proc_name = proc.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

                port_data.append({
                    "process": proc_name,
                    "pid": conn.pid,
                    "local_address": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else '',
                    "remote_address": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else 'N/A',
                    "status": conn.status,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                })

        port_data.sort(key=lambda x: (x['process'] == 'Unknown', x['process'].lower()))
        return jsonify({"status": "success", "data": port_data[:200]})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ── Rate limit error handler ───────────────────────────────────────────────────
@app.errorhandler(429)
def ratelimit_handler(e):
    flash(f"⚠️ Too many requests: {e.description}. Please wait before scanning again.")
    return redirect(url_for('index'))


if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(debug=debug_mode, port=5000)
