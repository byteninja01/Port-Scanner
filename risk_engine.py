import json
import os

# Load intelligence databases
DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')

def load_json(filename):
    filepath = os.path.join(DATA_DIR, filename)
    if os.path.exists(filepath):
        with open(filepath, 'r') as f:
            return json.load(f)
    return {}

PORTS_DB = load_json('ports.json')
VULN_DB = load_json('vulnerabilities.json')

def analyze_risk(parsed_data):
    """
    Analyzes the parsed data (ports, stats) and generates a risk score, 
    severity breakdown, and attack simulations.
    """
    total_score = 0
    
    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }
    
    simulations = set()
    
    ports_list = parsed_data.get("ports", [])
    
    for port_data in ports_list:
        port_num = str(port_data['port'])
        service_name = port_data['service']
        
        port_intel = PORTS_DB.get(port_num, {})
        port_vulns = VULN_DB.get(port_num, [])
        
        # Base risk from exposed port
        risk_level = port_intel.get('risk', 'Unknown')
        
        if risk_level == 'Critical':
            total_score += 40
            severity_counts["Critical"] += 1
        elif risk_level == 'High':
            total_score += 30
            severity_counts["High"] += 1
        elif risk_level == 'Medium':
            total_score += 15
            severity_counts["Medium"] += 1
        elif risk_level == 'Low':
            total_score += 5
            severity_counts["Low"] += 1
            
        port_data['risk_level'] = risk_level
        port_data['description'] = port_intel.get('description', 'Unknown Service')
        
        # Add vulnerabilities logic
        port_data['vulnerabilities'] = port_vulns
        
        for vuln in port_vulns:
            sev = vuln.get('severity', 'Low')
            
            if sev == 'Critical':
                total_score += 50
                severity_counts["Critical"] += 1
                if 'Ransomware' not in str(simulations):
                    simulations.add("High risk of Ransomware or full system compromise via RCE.")
            elif sev == 'High':
                total_score += 30
                severity_counts["High"] += 1
                if 'Lateral Movement' not in str(simulations):
                    simulations.add("Potential for Lateral Movement within the network.")
            elif sev == 'Medium':
                total_score += 15
                severity_counts["Medium"] += 1
            elif sev == 'Low':
                severity_counts["Low"] += 1
                
            # Specific service heuristics
            if vuln.get('attack_type') == 'Credential Theft':
                simulations.add("Susceptible to Credential Theft (e.g., sniffing or brute force).")
                
    # Basic attack simulation based on open ports (heuristics)
    open_port_nums = [p['port'] for p in ports_list]
    if 445 in open_port_nums and 3389 in open_port_nums:
        simulations.add("Direct external access to SMB and RDP highly increases targeted malware risk.")
    if 21 in open_port_nums or 23 in open_port_nums:
        simulations.add("Cleartext protocols actively exposed to potential traffic interception.")
                
    # Normalize score to max 100
    if total_score > 100:
        total_score = 100
        
    # Determine overall threat level
    if total_score >= 80:
        overall_level = "CRITICAL"
    elif total_score >= 50:
        overall_level = "HIGH"
    elif total_score >= 20:
        overall_level = "MEDIUM"
    else:
        overall_level = "LOW"
        
    return {
        "score": total_score,
        "level": overall_level,
        "ports": ports_list,
        "stats": parsed_data.get("stats", {}),
        "os_matches": parsed_data.get("os_matches", []),
        "severity_counts": severity_counts,
        "attack_simulations": list(simulations)
    }
