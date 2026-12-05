"""
scanner.py - light TCP connect-scan engine for the AI-Assisted Scanning Interface.

Safety by design:
  * TCP *connect* scan only (socket.connect_ex) - no raw packets, no root/admin needed.
  * Only private / lab IP ranges are allowed (see is_lab_target). Public hosts are refused.
  * A small, fixed set of common ports and a short timeout keep the scan light.

For authorized, isolated lab targets only.
"""
import socket
import ipaddress
import concurrent.futures

# A light, curated set of common ports (keeps the scan quick and safe).
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
    512, 513, 514, 993, 995, 1099, 1433, 1524, 2049, 2121, 3306, 3389,
    5432, 5900, 6000, 6667, 8009, 8080, 8180, 8443, 8787,
]

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 512: "exec",
    513: "login", 514: "shell", 993: "IMAPS", 995: "POP3S", 1099: "Java RMI",
    1433: "MSSQL", 1524: "bindshell", 2049: "NFS", 2121: "FTP (alt)",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6000: "X11",
    6667: "IRC", 8009: "AJP", 8080: "HTTP (alt)", 8180: "Tomcat",
    8443: "HTTPS (alt)", 8787: "Ruby DRb",
}

# Rule-based notes shown in the automated-insights panel (no external API needed).
RISK_NOTES = {
    21: "FTP often permits anonymous or cleartext logins - a frequent entry point.",
    23: "Telnet sends credentials in cleartext; it should be replaced by SSH.",
    139: "Legacy NetBIOS/SMB - commonly targeted for enumeration.",
    445: "SMB is a high-value target (EternalBlue-class exploits).",
    512: "r-service (rexec) relies on weak host-based trust.",
    513: "r-service (rlogin) relies on weak host-based trust.",
    514: "r-service (rsh) relies on weak host-based trust.",
    1524: "Port 1524 is a classic bindshell backdoor - instant shell, no auth.",
    2049: "Open NFS can expose the filesystem if exports are misconfigured.",
    3306: "MySQL exposed to the network; check for a blank/default root password.",
    5432: "PostgreSQL exposed to the network; check for default credentials.",
    5900: "VNC may allow remote desktop access with a weak or no password.",
    6667: "IRC daemons have shipped backdoored builds (e.g., UnrealIRCd 3.2.8.1).",
    8180: "Apache Tomcat manager may allow default-credential app deployment.",
}


def is_lab_target(host):
    """Return True only for private / loopback (lab) addresses. Public hosts are refused."""
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(str(host).strip()))
    except Exception:
        return False
    return ip.is_private or ip.is_loopback


def _grab_banner(sock, port):
    """Light banner grab - read a few bytes a service sends on connect."""
    try:
        if port in (80, 8080, 8180, 8443):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = sock.recv(120)
        return data.decode("latin-1", "replace").replace("\r", " ").replace("\n", " ").strip()[:80]
    except Exception:
        return ""


def scan_port(host, port, timeout=0.8):
    """Try one TCP connect. Returns (port, service, banner) if open, else None."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((host, port)) == 0:
            return port, SERVICES.get(port, "unknown"), _grab_banner(s, port)
    except Exception:
        pass
    finally:
        s.close()
    return None


def scan(host, ports=None, timeout=0.8, workers=100):
    """Run a threaded connect scan. Returns a sorted list of (port, service, banner)."""
    ports = ports or TOP_PORTS
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = [ex.submit(scan_port, host, p, timeout) for p in ports]
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            if r:
                results.append(r)
    results.sort(key=lambda x: x[0])
    return results


def insights(results):
    """Rule-based summary of the findings for the insights panel."""
    if not results:
        return "No open ports were found in the scanned range."
    lines = ["Found **{}** open port(s). Automated notes:".format(len(results))]
    flagged = False
    for port, svc, _ in results:
        if port in RISK_NOTES:
            lines.append("- **{}/{}**: {}".format(port, svc, RISK_NOTES[port]))
            flagged = True
    if not flagged:
        lines.append("- No high-risk services flagged in the common set.")
    return "\n".join(lines)
