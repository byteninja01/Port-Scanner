def generate_recommendations(risk_analysis):
    """
    Generates action-oriented recommendations based on the risk analysis,
    formatted with priority tags.
    """
    recommendations = []
    
    for port_data in risk_analysis.get('ports', []):
        port_num = port_data['port']
        service = port_data['service']
        risk = port_data.get('risk_level', 'Unknown')
        
        prefix = ""
        if risk == 'Critical':
            prefix = "[CRITICAL - Fix Now]"
        elif risk == 'High':
            prefix = "[HIGH - Within 24h]"
        elif risk == 'Medium':
            prefix = "[MEDIUM - Next Patch Cycle]"
        else:
            prefix = "[LOW - Monitor]"
            
        if port_num == 21:
            recommendations.append(f"{prefix} Port {port_num} (FTP): Disable anonymous FTP if not needed. Switch to SFTP (Port 22) for secure file transfers.")
        elif port_num in [23, 25]:
            recommendations.append(f"{prefix} Port {port_num} ({service.upper()}): This is a cleartext protocol. Block it at the firewall or use a secure alternative (e.g., SSH over Telnet).")
        elif port_num in [135, 139, 445]:
            recommendations.append(f"{prefix} Port {port_num} ({service.upper()}): Disable SMBv1 immediately. Block these ports at the external firewall to prevent ransomware (like WannaCry). Ensure Windows is fully patched.")
        elif port_num in [1433, 3306, 5432, 27017]:
            recommendations.append(f"{prefix} Port {port_num} ({service.upper()}): Database ports should never be exposed securely to the public internet. Restrict access via firewall to application server IP only.")
        elif port_num in [3389, 5900]:
            recommendations.append(f"{prefix} Port {port_num} ({service.upper()}): Remote access tools are high risk. Require VPN or MFA for access. Implement Network Level Authentication (NLA) for RDP.")
    
    # Generic recommendations based on overall score
    if risk_analysis.get('level') in ['CRITICAL', 'HIGH']:
        recommendations.insert(0, "[CRITICAL - Fix Now] URGENT: Your system has critical exposure. Evaluate exposed services immediately.")
        
    if not recommendations and risk_analysis.get('ports'):
        recommendations.append("[LOW - Monitor] Review all open ports to ensure they are strictly required for business operations.")
        
    if not risk_analysis.get('ports'):
        recommendations.append("[SAFE] No open ports detected in the scanned range. Good job keeping the perimeter secure!")

    return recommendations
