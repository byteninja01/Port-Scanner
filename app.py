from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
import os
import re
import time
import json
import psutil
from datetime import datetime
from dotenv import load_dotenv

load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), '..', '.env'))

from scanner import PortScanner
from parser import parse_scan_data
from risk_engine import analyze_risk
from recommendation import generate_recommendations
from pdf_exporter import generate_pdf

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dev-fallback-key-change-in-production')

# Simple caching for export
DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
LATEST_SCAN_FILE = os.path.join(DATA_DIR, 'latest_scan.json')

# Regex: valid IPv4 or a basic hostname/domain
_VALID_TARGET_RE = re.compile(
    r'^('
    r'(\d{1,3}\.){3}\d{1,3}'           # IPv4
    r'|'
    r'([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}'   # hostname/domain
    r'|localhost'
    r')$'
)

def is_valid_target(target):
    """Returns True if target looks like a valid IP or hostname."""
    if not target or len(target) > 253:
        return False
    if _VALID_TARGET_RE.match(target):
        # Extra IPv4 sanity: each octet 0-255
        parts = target.split('.')
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            return all(0 <= int(p) <= 255 for p in parts)
        return True
    return False

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        target = request.form.get('target', '').strip()
        scan_type = request.form.get('scan_type', 'quick')
        
        if not target:
            flash("Please enter an IP address or domain.")
            return redirect(url_for('index'))

        if not is_valid_target(target):
            flash(f"'{target}' is not a valid IP address or hostname. Please check your input.")
            return redirect(url_for('index'))

        # Warn if stealth scan chosen (requires admin/root)
        if scan_type == 'stealth':
            flash("ℹ️ Stealth (SYN) scan requires administrator/root privileges. If the scan fails, try running as admin.")
            
        # Initialize Scanner
        scanner = PortScanner()
        
        start_time = time.time()
        # Scan
        print(f"Scanning target {target} with type {scan_type}...")
        hosts, scan_result, timeline = scanner.scan(target, scan_type=scan_type)
        scan_duration = round(time.time() - start_time, 2)
        timeline.append({"phase": "Total Scan Time", "duration": scan_duration})
        
        if not hosts or scan_result is None:
            flash(f"Scan failed or target {target} is down.")
            return redirect(url_for('index'))
            
        # Parse Data
        host = hosts[0]  # Take the first matched host for now
        parsed_data = parse_scan_data(scan_result, host)
        
        # Analyze Risk
        risk_analysis = analyze_risk(parsed_data)
        
        # Generate Recommendations
        recommendations = generate_recommendations(risk_analysis)
        
        # Prepare context
        context = {
            "target": target,
            "scan_type": scan_type,
            "scan_duration": scan_duration,
            "timeline": timeline,
            "risk_analysis": risk_analysis,
            "recommendations": recommendations
        }
        
        # Save to file for export
        with open(LATEST_SCAN_FILE, 'w') as f:
            json.dump(context, f, indent=4)
        
        return render_template('result.html', **context)
        
    # Auto-detect visitor's IP for the plug animation
    visitor_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    if visitor_ip and ',' in visitor_ip:
        visitor_ip = visitor_ip.split(',')[0].strip()
    return render_template('index.html', auto_ip=visitor_ip or '127.0.0.1')

@app.route('/export')
def export_report():
    if os.path.exists(LATEST_SCAN_FILE):
        with open(LATEST_SCAN_FILE, 'r') as f:
            data = json.load(f)
        return jsonify(data), 200, {'Content-Disposition': 'attachment;filename=spsd_report.json'}
    else:
        flash("No scan data available to export.")
        return redirect(url_for('index'))

@app.route('/export/pdf')
def export_pdf():
    """Generate and stream a PDF report of the latest scan."""
    if not os.path.exists(LATEST_SCAN_FILE):
        flash("No scan data available. Please run a scan first.")
        return redirect(url_for('index'))
    try:
        with open(LATEST_SCAN_FILE, 'r') as f:
            context = json.load(f)
        pdf_bytes = generate_pdf(context)
        target = context.get('target', 'scan').replace('.', '_').replace(':', '_')
        filename = f'qguardian_{target}_{datetime.now().strftime("%Y%m%d_%H%M")}.pdf'
        from flask import Response
        return Response(
            pdf_bytes,
            mimetype='application/pdf',
            headers={'Content-Disposition': f'attachment;filename={filename}'}
        )
    except Exception as e:
        flash(f"PDF generation failed: {e}")
        return redirect(url_for('index'))

@app.route('/api/local_ports')
def local_ports():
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
        
        # Sort so identifiable processes are at top, and alphabetized
        port_data.sort(key=lambda x: (x['process'] == 'Unknown', x['process'].lower()))
        return jsonify({"status": "success", "data": port_data[:200]})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, port=5000)
