"""
generate_logs.py
------------------
Optional utility: simulates a batch of Apache access-log lines mixing
normal DVWA browsing with SQLi / XSS / brute-force attack traffic.
Useful for demoing or re-testing the pipeline without needing a live
XAMPP + DVWA instance running.

Usage:
    python generate_logs.py --output data/access.log --count 500
"""

import argparse
import random
from datetime import datetime, timedelta, timezone

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"

NORMAL_PATHS = [
    "/DVWA/", "/DVWA/index.php", "/DVWA/security.php",
    "/DVWA/vulnerabilities/sqli/", "/DVWA/vulnerabilities/xss_r/",
    "/DVWA/instructions.php",
]

SQLI_PAYLOADS = [
    "/DVWA/vulnerabilities/sqli/?id=1&Submit=Submit",
    "/DVWA/vulnerabilities/sqli/?id=%27+OR+%271%27%3D%271&Submit=Submit",
    "/DVWA/vulnerabilities/sqli/?id=%27+UNION+SELECT+database()%2Cuser()--+-&Submit=Submit",
    "/DVWA/vulnerabilities/sqli/?id=%27+UNION+SELECT+column_name%2Ccolumn_name+FROM+information_schema.columns--+-&Submit=Submit",
]

XSS_PAYLOADS = [
    "/DVWA/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/DVWA/vulnerabilities/xss_r/?name=%3Cimg+src%3Dx+onerror%3Dalert(document.cookie)%3E",
    "/DVWA/vulnerabilities/xss_s/?txtName=test&mtxMessage=%3Cscript%3Ealert('xss')%3C%2Fscript%3E",
]

BRUTE_FORCE_PATH = "/DVWA/vulnerabilities/brute/?username=admin&password={pw}&Login=Login"
COMMON_PASSWORDS = ["password", "admin", "123456", "letmein", "qwerty", "welcome", "root", "toor"]


def fmt_time(dt):
    return dt.strftime("%d/%b/%Y:%H:%M:%S %z")


def line(ip, dt, method, path, status, size):
    return f'{ip} - - [{fmt_time(dt)}] "{method} {path} HTTP/1.1" {status} {size} "-" "{UA}"\n'


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic DVWA-style access log traffic")
    parser.add_argument("--output", default="data/access.log")
    parser.add_argument("--count", type=int, default=500, help="Total number of log lines")
    parser.add_argument("--normal-ip", default="172.31.48.225")
    parser.add_argument("--attacker-ip", default="10.0.0.99")
    args = parser.parse_args()

    random.seed(42)
    start = datetime.now(timezone.utc).astimezone().replace(microsecond=0)
    lines = []
    t = start

    normal_n = int(args.count * 0.4)
    sqli_n = int(args.count * 0.2)
    xss_n = int(args.count * 0.2)
    brute_n = args.count - normal_n - sqli_n - xss_n

    for _ in range(normal_n):
        t += timedelta(seconds=random.randint(1, 8))
        lines.append(line(args.normal_ip, t, "GET", random.choice(NORMAL_PATHS), 200, random.randint(3000, 7000)))

    for _ in range(sqli_n):
        t += timedelta(seconds=random.randint(2, 15))
        lines.append(line(args.attacker_ip, t, "GET", random.choice(SQLI_PAYLOADS), 200, random.randint(400, 7500)))

    for _ in range(xss_n):
        t += timedelta(seconds=random.randint(2, 15))
        lines.append(line(args.attacker_ip, t, "GET", random.choice(XSS_PAYLOADS), 200, random.randint(4000, 5000)))

    # Brute force: many rapid POSTs from one IP within a short window
    burst_start = t
    for i in range(brute_n):
        t = burst_start + timedelta(seconds=i * random.uniform(0.5, 2.0))
        pw = random.choice(COMMON_PASSWORDS)
        status = 302 if pw == "password" and i == brute_n - 1 else 200
        lines.append(line(args.attacker_ip, t, "GET", BRUTE_FORCE_PATH.format(pw=pw), status, random.randint(4500, 4700)))

    random.shuffle(lines)
    with open(args.output, "w") as f:
        f.writelines(lines)

    print(f"[generate_logs] Wrote {len(lines)} lines -> {args.output}")
    print(f"[generate_logs]   normal={normal_n} sqli={sqli_n} xss={xss_n} brute_force={brute_n}")


if __name__ == "__main__":
    main()
