import ipaddress
import subprocess


def run_netstat():
    """Run `netstat -ano` and return the raw output as text."""
    return subprocess.check_output(["netstat", "-ano"], text=True)


def parse_connections(raw_output):
    """Convert raw netstat output into a list of connection dictionaries.

    Malformed or incomplete lines are skipped instead of failing the whole parse.
    """
    connections = []

    for line in raw_output.splitlines():
        parts = line.split()

        # Only TCP/UDP rows are relevant
        if not parts or parts[0] not in ("TCP", "UDP"):
            continue

        proto = parts[0]

        if proto == "TCP" and len(parts) >= 5:
            local, remote, state, pid = parts[1], parts[2], parts[3], parts[4]
        elif proto == "UDP" and len(parts) >= 4:
            local, remote, state, pid = parts[1], parts[2], "N/A", parts[3]
        else:
            continue

        # Skip rows without a valid "ip:port" remote address or numeric PID
        if ":" not in remote or not pid.isdigit():
            continue

        # Split "142.250.77.14:443" into IP and port (also works for IPv6)
        remote_ip, remote_port = remote.rsplit(":", 1)
        remote_ip = remote_ip.strip("[]")

        connections.append({
            "protocol": proto,
            "local": local,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "state": state,
            "pid": int(pid),
        })

    return connections


def is_public_ip(ip):
    """Return True for public IPs; False for private, loopback or reserved ones."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def get_public_connections():
    """Run netstat, parse it, and keep only connections to public IPs."""
    conns = parse_connections(run_netstat())
    return [c for c in conns if is_public_ip(c["remote_ip"])]


def get_unique_ips(conns):
    """Return a sorted list of unique remote IPs (one API call per IP)."""
    return sorted({c["remote_ip"] for c in conns})