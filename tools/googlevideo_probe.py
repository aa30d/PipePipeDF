#!/usr/bin/env python3
"""googlevideo edge finder: a diagnostic script (standard library only, Python 3.8+).

Steps:
  1. Collect googlevideo hostnames: the default redirector name, --name, and any
     *.googlevideo.com names found in --log files.
  2. Resolve them over DNS-over-HTTPS (DoH) at --doh-url (default https://3.11i.eu/dns-query).
     The JSON API is tried first, then the RFC 8484 wire format. The system DNS answer is
     printed as well. Only public IPv4 answers are kept; private ones (10.x, 192.168.x, ...)
     are shown as ignored and never probed.
  3. Probe every candidate IP (DoH answers, system DNS answers, and --ip) with:
       - TCP connect to ip:443
       - TLS with SNI = the googlevideo name (this may be filtered)
       - TLS with SNI = www.google.com, then an HTTP request with Host = the googlevideo name
     TLS results show the certificate names, so you can tell whether the node is a
     googlevideo node. Certificate chains are checked; hostnames are not.

Example:
  python3 googlevideo_probe.py --log app.log --ip 1.2.3.4

Run it on the network you want to test and paste the output back.
"""

import argparse
import base64
import concurrent.futures
import ipaddress
import json
import random
import re
import socket
import ssl
import sys
import urllib.parse
import urllib.request

DEFAULT_NAMES = ["redirector.googlevideo.com"]
DEFAULT_DOH_URL = "https://3.11i.eu/dns-query"
FRONT_SNI = "www.google.com"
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


def http_response(tls, host, path):
    """Send an HTTP/1.0 GET and return (status_line, body)."""
    req = (
        f"GET {path} HTTP/1.0\r\n"
        f"Host: {host}\r\n"
        "User-Agent: googlevideo-probe/1.0\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    tls.sendall(req)
    raw = read_all(tls)
    head, _, body = raw.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if b"transfer-encoding: chunked" in head.lower():
        body = dechunk(body)
    return status, body


def _doh_get(doh_url, query, accept, timeout):
    sep = "&" if "?" in doh_url else "?"
    req = urllib.request.Request(doh_url + sep + query, headers={
        "Accept": accept,
        "User-Agent": "googlevideo-probe/1.0",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def doh_json_query(name, doh_url, timeout):
    """A record answers from a JSON DNS-over-HTTPS API (?name=&type=A)."""
    body = _doh_get(doh_url, "name=" + urllib.parse.quote(name) + "&type=A",
                    "application/dns-json", timeout)
    answer = json.loads(body.decode("utf-8", "replace"))
    return [a["data"] for a in answer.get("Answer", []) if a.get("type") == 1]


def encode_name(name):
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError("bad DNS label in " + name)
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def build_query(name):
    """A DNS query packet for an A record with recursion desired."""
    header = random.randrange(0, 65536).to_bytes(2, "big")
    header += b"\x01\x00" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00"
    return header + encode_name(name) + b"\x00\x01\x00\x01"


def read_name(data, off):
    """Read a (possibly compressed) DNS name. Returns (name, offset after the name)."""
    labels = []
    end = None
    hops = 0
    while True:
        if off >= len(data):
            raise ValueError("truncated DNS name")
        length = data[off]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((length & 0x3F) << 8) | data[off + 1]
            hops += 1
            if hops > 20:
                raise ValueError("DNS compression loop")
            continue
        if length == 0:
            if end is None:
                end = off + 1
            return ".".join(labels), end
        labels.append(data[off + 1:off + 1 + length].decode("ascii", "replace"))
        off += 1 + length


def parse_a_answers(data):
    """Return (rcode, [IPv4 addresses]) from a DNS response packet."""
    if len(data) < 12:
        raise ValueError("short DNS response")
    rcode = data[3] & 0x0F
    qdcount = int.from_bytes(data[4:6], "big")
    ancount = int.from_bytes(data[6:8], "big")
    off = 12
    for _ in range(qdcount):
        _, off = read_name(data, off)
        off += 4
    ips = []
    for _ in range(ancount):
        _, off = read_name(data, off)
        if off + 10 > len(data):
            raise ValueError("truncated DNS answer")
        rtype = int.from_bytes(data[off:off + 2], "big")
        rdlength = int.from_bytes(data[off + 8:off + 10], "big")
        off += 10
        rdata = data[off:off + rdlength]
        if rtype == 1 and rdlength == 4:
            ips.append(".".join(str(b) for b in rdata))
        off += rdlength
    return rcode, ips


def doh_wire_query(name, doh_url, timeout):
    """A record answers from an RFC 8484 DNS-over-HTTPS endpoint (?dns=<base64url>)."""
    encoded = base64.urlsafe_b64encode(build_query(name)).rstrip(b"=").decode("ascii")
    body = _doh_get(doh_url, "dns=" + encoded, "application/dns-message", timeout)
    rcode, ips = parse_a_answers(body)
    if rcode != 0:
        raise RuntimeError("DNS rcode " + str(rcode))
    return ips


def doh_lookup(name, doh_url, timeout):
    """Return (IPv4 answers, method). Tries the JSON API first, then the wire format."""
    errors = []
    try:
        return doh_json_query(name, doh_url, timeout), "json"
    except Exception as exc:
        errors.append("json: " + str(exc))
    try:
        return doh_wire_query(name, doh_url, timeout), "wire"
    except Exception as exc:
        errors.append("wire: " + str(exc))
    raise RuntimeError("; ".join(errors))


def public_ipv4(ips):
    """Split IPs into (public IPv4, dropped). Private, loopback and other special ranges are dropped."""
    keep, dropped = [], []
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
            ok = addr.version == 4 and addr.is_global
        except ValueError:
            ok = False
        (keep if ok else dropped).append(ip)
    return keep, dropped


def fmt_answers(keep, dropped, err):
    parts = []
    if keep:
        parts.append(",".join(keep))
    if dropped:
        parts.append("(ignored non-public: " + ",".join(dropped) + ")")
    if not keep and err:
        parts.append("failed: " + err)
    return " ".join(parts) if parts else "no answer"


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
    parser.add_argument("--doh-url", default=DEFAULT_DOH_URL,
                        help="JSON DNS-over-HTTPS endpoint (default: %(default)s)")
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

    print(f"== 2. DNS (DoH at {args.doh_url})")
    pairs = []
    for name in names:
        try:
            doh_all, method = doh_lookup(name, args.doh_url, args.timeout)
            doh_ips, doh_dropped = public_ipv4(doh_all)
            doh_line = fmt_answers(doh_ips, doh_dropped, "")
            doh_line += f" [via {method}]" if doh_all or doh_ips else ""
        except Exception as exc:
            doh_ips, doh_dropped = [], []
            doh_line = fmt_answers([], [], str(exc))
        sys_all, sys_err = system_dns(name)
        sys_ips, sys_dropped = public_ipv4(sys_all)
        sys_line = fmt_answers(sys_ips, sys_dropped, sys_err)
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
