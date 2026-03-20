from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
import os
import time
import json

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
        
    return render_template('index.html')

@app.route('/export')
def export_report():
    if os.path.exists(LATEST_SCAN_FILE):
        with open(LATEST_SCAN_FILE, 'r') as f:
            data = json.load(f)
        return jsonify(data), 200, {'Content-Disposition': 'attachment;filename=spsd_report.json'}
    else:
        flash("No scan data available to export.")
        return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True, port=5000)
