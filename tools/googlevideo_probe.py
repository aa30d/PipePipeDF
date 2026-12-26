#!/usr/bin/env python3
"""googlevideo edge finder: a diagnostic script (standard library only, Python 3.8+).

Steps:
  1. Collect googlevideo hostnames: the default redirector name, --name, and any
     *.googlevideo.com names found in --log files.
  2. Resolve them over DNS-over-HTTPS (DoH). By default dns.google is reached by domain
     fronting: TCP to a Google front IP, TLS SNI www.google.com, HTTP Host dns.google.
     Use --doh-mode direct to skip fronting. The system DNS answer is printed as well,
     so a poisoned answer is visible.
  3. Probe every candidate IP (DoH answers, system DNS answers, and --ip) with:
       - TCP connect to ip:443
       - TLS with SNI = the googlevideo name (this may be filtered)
       - TLS with SNI = www.google.com, then an HTTP request with Host = the googlevideo name
     TLS results show the certificate names, so you can tell whether the node is a
     googlevideo node. Certificate chains are checked; hostnames are not.

Example:
  python3 googlevideo_probe.py --front-ip 216.239.38.120 --log app.log --ip 1.2.3.4

Run it on the network you want to test and paste the output back.
"""

import argparse
import concurrent.futures
import json
import re
import socket
import ssl
import sys
import urllib.parse

DEFAULT_NAMES = ["redirector.googlevideo.com"]
DEFAULT_FRONT_IP = "216.239.38.120"
FRONT_SNI = "www.google.com"
DOH_NAME = "dns.google"
NAME_RE = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.googlevideo\.com\b", re.IGNORECASE)


def classify(exc):
    """Short, stable description of a network error."""
    if isinstance(exc, socket.timeout):
        return "timeout"
    if isinstance(exc, ConnectionResetError):
        return "reset"
    if isinstance(exc, ssl.SSLError):
        return "tls-error(" + (exc.reason or type(exc).__name__) + ")"
    if isinstance(exc, OSError):
        return "error(" + str(exc.strerror or exc) + ")"
    return "error(" + str(exc) + ")"


def tls_connect(ip, sni, timeout, verify_hostname):
    """Open TLS to ip:443 with the given SNI. The certificate chain is always verified."""
    raw = socket.create_connection((ip, 443), timeout=timeout)
    ctx = ssl.create_default_context()
    if not verify_hostname:
        ctx.check_hostname = False
    try:
        return ctx.wrap_socket(raw, server_hostname=sni)
    except Exception:
        raw.close()
        raise


def read_all(tls):
    data = bytearray()
    while True:
        chunk = tls.recv(65536)
        if not chunk:
            break
        data += chunk
        if len(data) > 2_000_000:
            break
    return bytes(data)


def dechunk(body):
    """Decode a chunked transfer-encoded body. Returns the input unchanged if it is not chunked."""
    out = bytearray()
    rest = body
    while True:
        line, sep, rest = rest.partition(b"\r\n")
        if not sep:
            return bytes(out) if out else body
        try:
            size = int(line.split(b";")[0], 16)
        except ValueError:
            return body
        if size == 0:
            return bytes(out)
        out += rest[:size]
        rest = rest[size + 2:]


def http_response(tls, host, path, extra_headers=""):
    """Send an HTTP/1.0 GET and return (status_line, body)."""
    req = (
        f"GET {path} HTTP/1.0\r\n"
        f"Host: {host}\r\n"
        "User-Agent: googlevideo-probe/1.0\r\n"
        f"{extra_headers}"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    tls.sendall(req)
    raw = read_all(tls)
    head, _, body = raw.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if b"transfer-encoding: chunked" in head.lower():
        body = dechunk(body)
    return status, body


def doh_query(name, front_ip, mode, timeout):
    """Return the IPv4 answers for name from dns.google over DoH."""
    if mode == "front":
        target, sni = front_ip, FRONT_SNI
    else:
        target, sni = socket.gethostbyname(DOH_NAME), DOH_NAME
    path = "/resolve?name=" + urllib.parse.quote(name) + "&type=A"
    tls = tls_connect(target, sni, timeout, verify_hostname=True)
    try:
        status, body = http_response(
            tls, DOH_NAME, path, extra_headers="Accept: application/dns-json\r\n"
        )
    finally:
        tls.close()
    parts = status.split()
    if len(parts) < 2 or parts[1] != "200":
        raise RuntimeError(f"DoH HTTP status: {status}")
    answer = json.loads(body.decode("utf-8", "replace"))
    return [a["data"] for a in answer.get("Answer", []) if a.get("type") == 1]


def system_dns(name):
    try:
        infos = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        return [], classify(exc)
    return sorted({info[4][0] for info in infos}), ""


def tls_probe(ip, sni, timeout, http_host):
    try:
        tls = tls_connect(ip, sni, timeout, verify_hostname=False)
    except Exception as exc:
        return classify(exc)
    try:
        cert = tls.getpeercert() or {}
        names = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
        result = "tls-ok cert=" + (",".join(names[:3]) if names else "?")
        if http_host:
            status, _ = http_response(tls, http_host, "/")
            result += " http=" + (status or "no-response")
        return result
    except Exception as exc:
        return classify(exc)
    finally:
        tls.close()


def probe_pair(ip, name, timeout):
    result = {"ip": ip, "name": name}
    try:
        socket.create_connection((ip, 443), timeout=timeout).close()
        result["tcp"] = "ok"
    except Exception as exc:
        result["tcp"] = classify(exc)
        return result
    result["sni_name"] = tls_probe(ip, name, timeout, http_host=None)
    result["sni_front"] = tls_probe(ip, FRONT_SNI, timeout, http_host=name)
    return result


def main():
    parser = argparse.ArgumentParser(description="Find working googlevideo edge IPs.")
    parser.add_argument("--name", action="append", default=[],
                        help="googlevideo hostname to test (repeatable)")
    parser.add_argument("--log", action="append", default=[],
                        help="file to search for googlevideo hostnames (repeatable)")
    parser.add_argument("--ip", action="append", default=[],
                        help="extra IP to probe for every name (repeatable)")
    parser.add_argument("--front-ip", default=DEFAULT_FRONT_IP,
                        help="Google front IP used to reach dns.google (default: %(default)s)")
    parser.add_argument("--doh-mode", choices=["front", "direct"], default="front",
                        help="front: domain-front dns.google (default); direct: plain TLS to dns.google")
    parser.add_argument("--timeout", type=float, default=6.0, help="seconds per network step")
    parser.add_argument("--workers", type=int, default=16, help="parallel probes")
    args = parser.parse_args()

    names = []
    for name in DEFAULT_NAMES + args.name:
        names.append(name.lower())
    for path in args.log:
        with open(path, encoding="utf-8", errors="replace") as fh:
            names.extend(m.lower() for m in NAME_RE.findall(fh.read()))
    names = list(dict.fromkeys(names))

    print("== 1. hostnames")
    for name in names:
        print("  " + name)

    print(f"== 2. DNS (DoH via {args.doh_mode}, front IP {args.front_ip})")
    pairs = []
    for name in names:
        try:
            doh_ips = doh_query(name, args.front_ip, args.doh_mode, args.timeout)
            doh_line = ",".join(doh_ips) if doh_ips else "no answer"
        except Exception as exc:
            doh_ips = []
            doh_line = "failed: " + (classify(exc) if isinstance(exc, OSError) else str(exc))
        sys_ips, sys_err = system_dns(name)
        sys_line = ",".join(sys_ips) if sys_ips else ("failed: " + sys_err if sys_err else "no answer")
        print(f"  {name}\n    DoH:    {doh_line}\n    system: {sys_line}")
        for ip in list(doh_ips) + list(sys_ips) + args.ip:
            pairs.append((ip, name))
    pairs = list(dict.fromkeys(pairs))

    print(f"== 3. probing {len(pairs)} (ip, name) pairs")
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(probe_pair, ip, name, args.timeout) for ip, name in pairs]
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda r: (r["ip"], r["name"]))

    for r in results:
        print(f"  {r['ip']}  name={r['name']}")
        print(f"    tcp: {r['tcp']}")
        if r["tcp"] == "ok":
            print(f"    sni={r['name']}: {r['sni_name']}")
            print(f"    sni={FRONT_SNI} + Host={r['name']}: {r['sni_front']}")

    tcp_ok = [f"{r['ip']} ({r['name']})" for r in results if r["tcp"] == "ok"]
    fronted_ok = [f"{r['ip']} ({r['name']})" for r in results
                  if r["tcp"] == "ok" and r["sni_front"].startswith("tls-ok")]
    print("== summary")
    print("  TCP reachable: " + (", ".join(tcp_ok) if tcp_ok else "none"))
    print("  TLS ok with front SNI: " + (", ".join(fronted_ok) if fronted_ok else "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
