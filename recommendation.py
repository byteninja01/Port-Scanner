"""
recommendation.py — Generates actionable remediation items from a risk analysis.

(#11 FIX) Expanded from 11 ports to full coverage matching the ports.json database.
Each recommendation is tagged with a priority prefix that result.html parses for styling.
"""


def generate_recommendations(risk_analysis):
    recommendations = []
    seen_ports = set()

    for port_data in risk_analysis.get('ports', []):
        port_num = port_data['port']
        service  = port_data.get('service', 'unknown').upper()
        risk     = port_data.get('risk_level', 'Unknown')

        seen_ports.add(port_num)

        if risk == 'Critical':
            prefix = "[CRITICAL - Fix Now]"
        elif risk == 'High':
            prefix = "[HIGH - Within 24h]"
        elif risk == 'Medium':
            prefix = "[MEDIUM - Next Patch Cycle]"
        else:
            prefix = "[LOW - Monitor]"

        rec = _get_recommendation(port_num, service, prefix)
        if rec:
            recommendations.append(rec)

    # Urgent banner for overall critical/high posture
    if risk_analysis.get('level') in ['CRITICAL', 'HIGH']:
        recommendations.insert(0, "[CRITICAL - Fix Now] URGENT: Your system has critical exposure. Evaluate all exposed services immediately and consider taking the host offline if possible.")

    if not recommendations and risk_analysis.get('ports'):
        recommendations.append("[LOW - Monitor] Review all open ports to confirm they are strictly required for business operations.")

    if not risk_analysis.get('ports'):
        recommendations.append("[SAFE] No open ports detected in the scanned range. Good job keeping the perimeter secure!")

    return recommendations


def _get_recommendation(port_num: int, service: str, prefix: str) -> str:
    """Return a specific recommendation string for a known port, or a generic one."""

    # ── Cleartext / Legacy Protocols ──────────────────────────────────────────
    if port_num == 21:
        return f"{prefix} Port 21 (FTP): Disable anonymous login if not required. Migrate all file transfers to SFTP (port 22) or FTPS to eliminate cleartext credential exposure."
    if port_num == 23:
        return f"{prefix} Port 23 (Telnet): Immediately disable Telnet. Replace with SSH (port 22) — Telnet transmits every keystroke in plaintext including passwords."
    if port_num == 25:
        return f"{prefix} Port 25 (SMTP): Verify the server is not an open relay. Implement SPF, DKIM, and DMARC records to prevent spoofing / spam pivoting."
    if port_num == 69:
        return f"{prefix} Port 69 (TFTP): Disable TFTP if not specifically required. It has zero authentication and allows anonymous file read/write of the entire accessible path."
    if port_num == 110:
        return f"{prefix} Port 110 (POP3): Disable cleartext POP3. Use POP3S on port 995 with mandatory TLS to protect email credentials in transit."
    if port_num == 143:
        return f"{prefix} Port 143 (IMAP): Disable cleartext IMAP. Use IMAPS on port 993 with mandatory TLS."

    # ── DNS ───────────────────────────────────────────────────────────────────
    if port_num == 53:
        return f"{prefix} Port 53 (DNS): Disable recursive DNS queries from external IPs. Restrict zone transfers (AXFR) to authorised secondary nameservers only to prevent topology disclosure."

    # ── Web ───────────────────────────────────────────────────────────────────
    if port_num == 80:
        return f"{prefix} Port 80 (HTTP): Redirect all HTTP traffic to HTTPS (port 443) via a permanent 301 redirect. Enable HSTS to prevent downgrade attacks."
    if port_num == 443:
        return f"{prefix} Port 443 (HTTPS): Disable obsolete protocols (SSLv2, SSLv3, TLS 1.0, TLS 1.1). Use only TLS 1.2+, strong cipher suites, and renew certificates before expiry."
    if port_num in [8080, 8443]:
        return f"{prefix} Port {port_num} ({service}): Ensure this alternate web port is intentional and not an exposed development server. If not needed externally, firewall it off."
    if port_num == 8888:
        return f"{prefix} Port 8888 (Jupyter Notebook): IMMEDIATELY take offline if exposed. Jupyter allows arbitrary Python code execution with no authentication by default — full system compromise is trivial."
    if port_num == 3000:
        return f"{prefix} Port 3000 (Dev Server): A development server (Node/React/etc.) is exposed publicly. Development servers must never be internet-facing — block this at the firewall."

    # ── Windows / SMB / RPC ───────────────────────────────────────────────────
    if port_num == 135:
        return f"{prefix} Port 135 (MSRPC): Restrict MSRPC from external access via firewall. Ensure all Windows patches are current — DCOM vulnerabilities have been active RCE vectors."
    if port_num in [137, 138]:
        return f"{prefix} Port {port_num} (NetBIOS): Block NetBIOS at the perimeter firewall. External exposure enables NetBIOS name poisoning and information disclosure."
    if port_num == 139:
        return f"{prefix} Port 139 (NetBIOS Session): Block at firewall. Disable NetBIOS over TCP/IP on all network adapters if not required for legacy Windows compatibility."
    if port_num == 445:
        return f"{prefix} Port 445 (SMB): Disable SMBv1 immediately (EternalBlue/WannaCry) and block this port at the external firewall. Apply all MS17-010 patches now."

    # ── Remote Access ─────────────────────────────────────────────────────────
    if port_num == 22:
        return f"{prefix} Port 22 (SSH): Disable password-based auth (use SSH keys only). Restrict access by source IP with firewall rules. Change default port if practising defence-in-depth."
    if port_num == 3389:
        return f"{prefix} Port 3389 (RDP): Require VPN before RDP is reachable. Enable NLA (Network Level Authentication). Apply BlueKeep patches (CVE-2019-0708). Block from public internet."
    if port_num == 5900:
        return f"{prefix} Port 5900 (VNC): Disable VNC or require a strong password + VPN tunnel. Default VNC has no encryption and weak authentication — trivial to brute-force."

    # ── Databases ─────────────────────────────────────────────────────────────
    if port_num == 1433:
        return f"{prefix} Port 1433 (MSSQL): Database ports must never be publicly exposed. Restrict to application server IPs only via firewall. Disable the 'sa' account or change its password immediately."
    if port_num == 1521:
        return f"{prefix} Port 1521 (Oracle DB): Restrict Oracle listener to internal network only. Review active service names and disable TNS poisoning vectors."
    if port_num == 3306:
        return f"{prefix} Port 3306 (MySQL): Bind MySQL to 127.0.0.1 if only accessed locally. Block external access via firewall. Audit user permissions and revoke remote root login."
    if port_num == 5432:
        return f"{prefix} Port 5432 (PostgreSQL): Restrict pg_hba.conf to allow connections from application servers only. Never allow 'trust' auth from external hosts."
    if port_num == 27017:
        return f"{prefix} Port 27017 (MongoDB): Enable MongoDB authentication immediately. Bind to localhost or internal IP. This is one of the most commonly mass-exploited open databases on the internet."
    if port_num == 5984:
        return f"{prefix} Port 5984 (CouchDB): Enable CouchDB authentication. Disable the admin-party mode. Restrict external access via firewall."

    # ── Cache / Message Brokers ───────────────────────────────────────────────
    if port_num == 6379:
        return f"{prefix} Port 6379 (Redis): Enable Redis AUTH password immediately. Bind to 127.0.0.1 only. Unauthenticated Redis is trivially exploitable with OS command injection via RCE (CVE-2022-0543)."
    if port_num == 11211:
        return f"{prefix} Port 11211 (Memcached): Bind Memcached to localhost only. It has no auth — any external access can dump the entire cache and it's a major DDoS amplification vector."
    if port_num in [5672, 4369]:
        return f"{prefix} Port {port_num} (RabbitMQ/AMQP): Change the default 'guest' credentials immediately. Restrict management console and AMQP port to internal network via firewall."

    # ── Infrastructure & DevOps ───────────────────────────────────────────────
    if port_num == 2375:
        return f"{prefix} Port 2375 (Docker API): CRITICAL — unauthenticated Docker API gives full host root access. Immediately disable or switch to TLS-authenticated port 2376. Never expose 2375 publicly."
    if port_num == 2376:
        return f"{prefix} Port 2376 (Docker TLS): Ensure mutual TLS is properly configured. Verify client certificates are required for Docker API access."
    if port_num == 6443:
        return f"{prefix} Port 6443 (Kubernetes API): Ensure API server requires authenticated access. Audit RBAC roles. Never expose the Kubernetes API server directly to the public internet."
    if port_num == 10250:
        return f"{prefix} Port 10250 (Kubelet): The Kubelet API gives node-level container control. Restrict to the API server's IP only. Verify anonymous auth is disabled."
    if port_num == 9200:
        return f"{prefix} Port 9200 (Elasticsearch): Enable X-Pack security / native auth. Bind to internal network only. Unauthenticated Elasticsearch is the cause of billions of records breached publicly."
    if port_num == 5601:
        return f"{prefix} Port 5601 (Kibana): Enable Kibana authentication and restrict to internal network. Kibana exposes all indexed Elasticsearch data visually."
    if port_num == 9090:
        return f"{prefix} Port 9090 (Prometheus): Restrict Prometheus to an internal monitoring VLAN. Exposed metrics reveal internal service topology and performance data."

    # ── SNMP ─────────────────────────────────────────────────────────────────
    if port_num in [161, 162]:
        return f"{prefix} Port {port_num} (SNMP): Use SNMPv3 with authentication and encryption. Change all default community strings ('public', 'private'). Restrict to your NMS server IP only."

    # ── LDAP ──────────────────────────────────────────────────────────────────
    if port_num == 389:
        return f"{prefix} Port 389 (LDAP): Disable anonymous LDAP binds. Use LDAPS (port 636) with TLS. Restrict directory access to authorised application servers only."

    # ── Industrial / SCADA ────────────────────────────────────────────────────
    if port_num in [102, 502]:
        return f"{prefix} Port {port_num} (ICS/SCADA): An industrial control protocol is exposed to the network. Immediately isolate this system on an air-gapped or strictly firewalled OT network segment."

    # ── Generic fallback ──────────────────────────────────────────────────────
    return f"{prefix} Port {port_num} ({service}): Verify this service is required for business operations. If not, disable it and block the port at the firewall to reduce your attack surface."
