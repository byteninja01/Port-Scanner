from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
import os
import time
import json
import psutil
from datetime import datetime

from scanner import PortScanner
from parser import parse_scan_data
from risk_engine import analyze_risk
from recommendation import generate_recommendations

app = Flask(__name__)
app.secret_key = 'super_secret_spsd_key'

# Simple caching for export
DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
LATEST_SCAN_FILE = os.path.join(DATA_DIR, 'latest_scan.json')

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        target = request.form.get('target', '').strip()
        scan_type = request.form.get('scan_type', 'quick')
        
        if not target:
            flash("Please enter a valid IP address or domain.")
            return redirect(url_for('index'))
            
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
