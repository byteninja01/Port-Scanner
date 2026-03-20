def parse_scan_data(scan_result, host):
    """
    Converts raw nmap scan data into structured JSON for a specific host.
    Includes stats on open, closed, and filtered ports.
    """
    parsed_data = {
        "ports": [],
        "stats": {
            "total": 0,
            "open": 0,
            "closed": 0,
            "filtered": 0
        },
        "os_matches": []
    }
    
    if host not in scan_result.all_hosts():
        return parsed_data

    # Extract OS fingerprinting if available
    if 'osmatch' in scan_result[host]:
        for os in scan_result[host]['osmatch']:
            parsed_data["os_matches"].append({
                "name": os.get('name', 'Unknown OS'),
                "accuracy": os.get('accuracy', '0')
            })

    # Check for TCP ports
    if 'tcp' in scan_result[host]:
        for port, port_info in scan_result[host]['tcp'].items():
            state = port_info.get('state', 'unknown')
            parsed_data["stats"]["total"] += 1
            
            if state in parsed_data["stats"]:
                parsed_data["stats"][state] += 1
            elif state != 'unknown':
                # e.g., unfiltered, open|filtered
                parsed_data["stats"]["total"] += 1 # keeping logic simple, if it maps somewhere else
                
            # We capture open ports for risk analysis and detailed display
            if state == 'open':
                parsed_data["ports"].append({
                    "port": int(port),
                    "state": state,
                    "service": port_info.get('name', 'unknown'),
                    "version": port_info.get('version', ''),
                    "product": port_info.get('product', ''),
                    "extrainfo": port_info.get('extrainfo', ''),
                    "cpe": port_info.get('cpe', '')
                })
                
    return parsed_data
