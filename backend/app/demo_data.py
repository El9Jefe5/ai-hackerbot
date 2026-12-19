"""Synthetic scan data for the public read-only demo. Nothing here was scanned from a real host."""


def xml(ip: str, ports: list[tuple]) -> str:
    rows = "".join(
        f'<port protocol="tcp" portid="{p}"><state state="open"/>'
        f'<service name="{s}" product="{pr}" version="{v}" method="{m}" conf="10"/></port>'
        for p, s, pr, v, m in ports)
    return (f'<?xml version="1.0"?><nmaprun><host><address addr="{ip}" addrtype="ipv4"/>'
            f"<ports>{rows}</ports></host></nmaprun>")


# (target, ip, [(port, service, product, version, detection method)])
SCENARIOS = [
    ("juice-shop", "172.28.0.10", [(3000, "http", "Express", "", "probed")]),
    ("legacy-lab", "172.28.0.20", [
        (21, "ftp", "vsftpd", "3.0.3", "probed"),
        (22, "ssh", "OpenSSH", "8.9p1", "probed"),
        (23, "telnet", "Linux telnetd", "", "probed"),
        (80, "http", "Apache httpd", "2.4.52", "probed"),
        (445, "microsoft-ds", "Samba smbd", "4.6", "probed"),
        (3306, "mysql", "MySQL", "8.0.32", "probed"),
        (5900, "vnc", "", "", "table"),  # guessed from port number, shows the "unconfirmed" label
    ]),
]
BLOCKED = ("rebind-test.lab", "Target is in a permanently blocked range")
