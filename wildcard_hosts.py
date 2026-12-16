#!/usr/bin/env python3
"""Show which hostnames under a domain are discoverable, and by what means.

A wildcard certificate (*.example.com) keeps individual hostnames out of
Certificate Transparency logs, but names still leak through other channels.
This tool collects hostnames from each channel and reports, per hostname,
which channel(s) revealed it.

Passive sources (default, no traffic to the target's own servers except DNS
lookups through a public resolver):
  ct:crtsh / ct:certspotter  certificates logged with the name spelled out
  ct:wildcard-base           a deeper wildcard (*.dev.example.com) reveals "dev"
  wayback                    URLs archived by the Internet Archive
  dns:NS/MX/TXT/...          names referenced by the zone's own apex records
  dns:cname-target           a CNAME inside the zone pointing at another name
  ptr                        reverse DNS of an address a known host resolves to

Each CT-revealed host also gets the issuer and the earliest date it was seen,
which tells an outsider what issued the certificate (e.g. Amazon = AWS
Certificate Manager, so an ALB/CloudFront/API Gateway front end).

Active checks (opt-in; only use against systems you are authorised to test):
  --web     fetch the public website and extract hostnames from HTML/JS
  --brute   resolve a wordlist of common labels (source: brute)
  --probe   TLS + HTTP request to each host: which certificate is served and
            whether the server treats the name differently from a random one.
            Also asks each address for its default certificate (no SNI and a
            random name); names on it are reported as tls:default-cert
  --vhost-scan  with --probe, try every candidate name against every known
            address to find names that are served but have no public DNS
  --zone-checks  ask the domain's own name servers for a zone transfer, and
            test whether DNSSEC denial records (NSEC) let the zone be walked;
            either one, if possible, lists every name in the zone

Standard library only. Python 3.8+.
"""
import argparse
import concurrent.futures as cf
import hashlib
import ipaddress
import json
import re
import secrets
import socket
import ssl
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "wildcard-hosts/1.0"
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA"}
WORDLIST = """www api app apps admin portal dashboard console login auth sso id accounts
mail smtp imap webmail mx autodiscover vpn remote gateway gw proxy cdn static assets
img media files download upload docs help support status blog shop store pay billing
dev develop test testing qa uat stage staging stg preprod prod production demo sandbox
beta alpha preview internal intranet corp git gitlab jenkins ci build jira wiki
confluence grafana kibana monitor metrics logs sentry db database sql redis elastic
search cloud aws s3 storage backup ftp sftp ssh ns1 ns2 dns mobile m ws socket stream
data analytics reports partner partners clients customer customers my secure connect
link go web web1 web2 app1 app2 api2 api-dev api-test api-staging dev-api stage-api
fhir hl7 dicom pacs ehr emr device devices iot ota firmware update updates telemetry
ingest upload-api viewer review clinic clinical research study trial training learn""".split()


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def fetch(url, timeout=45, accept=None, retries=2):
    headers = {"User-Agent": UA}
    if accept:
        headers["Accept"] = accept
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code not in (429, 502, 503, 504) or attempt == retries:
                raise
        except (urllib.error.URLError, socket.timeout, TimeoutError):
            if attempt == retries:
                raise
        time.sleep(3 * (attempt + 1))


class Findings:
    def __init__(self, domain):
        self.domain = domain
        self.hosts = {}  # host -> set(sources)
        self.ct = {}  # host -> {"issuers": set, "first_seen": "YYYY-MM-DD"}
        self.wildcards = set()
        self.notes = []
        self.name_re = re.compile(
            r"(?<![a-z0-9.-])((?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)*%s)(?![a-z0-9-])"
            % re.escape(domain), re.I)

    def add(self, name, source, issuer=None, seen=None):
        name = name.strip().lower().rstrip(".")
        if name.startswith("*."):
            if source.startswith("ct:"):
                self.wildcards.add(name)
            name, source = name[2:], "ct:wildcard-base" if source.startswith("ct:") else source
            if name == self.domain:
                return
        if name != self.domain and not name.endswith("." + self.domain):
            return
        if not re.fullmatch(r"[a-z0-9_.-]+", name):
            return
        self.hosts.setdefault(name, set()).add(source)
        if issuer or seen:
            rec = self.ct.setdefault(name, {"issuers": set(), "first_seen": None})
            if issuer:
                rec["issuers"].add(issuer)
            if seen and (rec["first_seen"] is None or seen < rec["first_seen"]):
                rec["first_seen"] = seen

    def add_text(self, text, source):
        for m in self.name_re.finditer(text):
            self.add(m.group(1), source)


# ---------------------------------------------------------------- CT logs

def issuer_org(dn):
    """'C=US, O=Amazon, CN=Amazon RSA 2048 M02' -> 'Amazon'."""
    m = re.search(r"(?:^|,\s*)O=(\"[^\"]*\"|[^,]+)", dn or "") or re.search(r"CN=([^,]+)", dn or "")
    return m.group(1).strip('" ') if m else None


def src_crtsh(f):
    q = urllib.parse.quote("%." + f.domain)
    rows = json.loads(fetch("https://crt.sh/?q=%s&output=json" % q, timeout=90))
    explicit = wild_only = 0
    for row in rows:
        names = set((row.get("name_value") or "").split("\n"))
        names.add(row.get("common_name") or "")
        names.discard("")
        if all(n.startswith("*.") or n == f.domain for n in names):
            wild_only += 1
        else:
            explicit += 1
        for n in names:
            f.add(n, "ct:crtsh", issuer_org(row.get("issuer_name")), (row.get("not_before") or "")[:10] or None)
    f.notes.append("crt.sh: %d log entries; %d spell out a hostname, %d are wildcard/apex only"
                   % (len(rows), explicit, wild_only))


def src_certspotter(f):
    after, total = "", 0
    for _ in range(50):
        url = ("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true"
               "&expand=dns_names&expand=issuer&after=%s" % (f.domain, after))
        rows = json.loads(fetch(url))
        if not rows:
            break
        for row in rows:
            iss = row.get("issuer") or {}
            org = issuer_org(iss.get("name")) or iss.get("friendly_name")
            for n in row.get("dns_names", []):
                f.add(n, "ct:certspotter", org, (row.get("not_before") or "")[:10] or None)
        total += len(rows)
        after = rows[-1]["id"]
    f.notes.append("certspotter: %d issuances" % total)


# ---------------------------------------------------------------- archives / web

def src_wayback(f):
    url = ("https://web.archive.org/cdx/search/cdx?url=%s&matchType=domain&fl=original"
           "&collapse=urlkey&output=json&limit=100000" % f.domain)
    rows = json.loads(fetch(url, timeout=120) or b"[]")
    for row in rows[1:]:
        host = urllib.parse.urlsplit(row[0] if "//" in row[0] else "//" + row[0]).hostname
        if host:
            f.add(host, "wayback")
    f.notes.append("wayback: %d archived URLs" % max(0, len(rows) - 1))


def src_web(f):
    seen, queue = set(), ["https://%s/" % f.domain, "https://www.%s/" % f.domain]
    while queue and len(seen) < 25:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            body = fetch(url, timeout=20, retries=0)[:3_000_000].decode("utf-8", "replace")
        except Exception:
            continue
        f.add_text(body, "web")
        if not url.endswith(".js"):
            for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', body, re.I):
                full = urllib.parse.urljoin(url, src)
                host = urllib.parse.urlsplit(full).hostname or ""
                if host == f.domain or host.endswith("." + f.domain):
                    queue.append(full)


# ---------------------------------------------------------------- DNS

class Dns:
    def __init__(self, doh):
        self.doh = doh

    def query(self, name, qtype):
        """Return list of (type_name, data). Empty list on NXDOMAIN/no data/error."""
        url = "%s?name=%s&type=%s" % (self.doh, urllib.parse.quote(name), qtype)
        try:
            data = json.loads(fetch(url, timeout=10, accept="application/dns-json", retries=1))
        except Exception:
            if qtype in ("A", "AAAA"):
                return self._system(name, qtype)
            return []
        return [(QTYPES.get(a.get("type"), str(a.get("type"))), str(a.get("data", "")).rstrip("."))
                for a in data.get("Answer", [])]

    @staticmethod
    def _system(name, qtype):
        fam = socket.AF_INET if qtype == "A" else socket.AF_INET6
        try:
            return [(qtype, ip) for ip in {i[4][0] for i in socket.getaddrinfo(name, None, fam)}]
        except OSError:
            return []

    def resolve(self, name):
        ips, cnames = set(), []
        for qtype in ("A", "AAAA"):
            for t, d in self.query(name, qtype):
                if t in ("A", "AAAA"):
                    ips.add(d)
                elif t == "CNAME" and d.lower() not in cnames:
                    cnames.append(d.lower())
        return {"ips": sorted(ips), "cnames": cnames}


def src_dns_records(f, dns):
    for name, types in ((f.domain, ("NS", "MX", "TXT", "SOA", "CNAME")),
                        ("_dmarc." + f.domain, ("TXT",))):
        for qtype in types:
            for t, d in dns.query(name, qtype):
                f.add_text(d, "dns:" + t)


# ---------------------------------------------------------------- authoritative DNS
# Raw DNS to the zone's own name servers: zone transfer (AXFR) and NSEC walking.

DNS_PORT = 53
T_A, T_NS, T_CNAME, T_SOA, T_PTR, T_MX, T_TXT, T_SRV, T_NSEC, T_NSEC3, T_AXFR = \
    1, 2, 5, 6, 12, 15, 16, 33, 47, 50, 252


def _enc_name(name):
    out = b""
    for label in [l for l in name.rstrip(".").split(".") if l]:
        b = label.encode("latin-1")
        out += bytes([len(b)]) + b
    return out + b"\0"


def _dec_name(msg, off):
    labels, end = [], None
    for _ in range(255):
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            continue
        off += 1
        if n == 0:
            break
        labels.append(msg[off:off + n].decode("latin-1"))
        off += n
    return ".".join(labels).lower(), (end if end is not None else off)


def _dns_msg(name, qtype, do=False):
    qid = secrets.randbits(16)
    msg = struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 1 if do else 0)
    msg += _enc_name(name) + struct.pack(">HH", qtype, 1)
    if do:  # EDNS0 OPT record with the DNSSEC OK bit
        msg += b"\0" + struct.pack(">HHIH", 41, 4096, 0x8000, 0)
    return qid, msg


def _parse(msg):
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    for _ in range(qd):
        off = _dec_name(msg, off)[1] + 4
    sections = []
    for count in (an, ns, ar):
        recs = []
        for _ in range(count):
            name, off = _dec_name(msg, off)
            t, _c, _ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
            off += 10
            recs.append((name, t, off, rdlen))
            off += rdlen
        sections.append(recs)
    return {"id": qid, "rcode": flags & 0xF, "tc": bool(flags & 0x200), "aa": bool(flags & 0x400),
            "an": sections[0], "ns": sections[1], "msg": msg}


def _rdata_strings(msg, t, off, rdlen):
    """Hostnames and text inside a record's data, for name extraction."""
    try:
        if t in (T_NS, T_CNAME, T_PTR, T_NSEC):
            return [_dec_name(msg, off)[0]]
        if t == T_MX:
            return [_dec_name(msg, off + 2)[0]]
        if t == T_SRV:
            return [_dec_name(msg, off + 6)[0]]
        if t == T_SOA:  # primary server only; the second name is the admin's email
            return [_dec_name(msg, off)[0]]
        if t == T_TXT:
            out, o = [], off
            while o < off + rdlen:
                out.append(msg[o + 1:o + 1 + msg[o]].decode("latin-1"))
                o += 1 + msg[o]
            return [" ".join(out)]
    except (IndexError, UnicodeDecodeError):
        pass
    return []


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return b""
        buf += chunk
    return buf


def _tcp_messages(server, name, qtype, do=False, timeout=10):
    """Yield parsed responses for one query over TCP (AXFR spans several)."""
    qid, q = _dns_msg(name, qtype, do)
    with socket.create_connection((server, DNS_PORT), timeout=timeout) as sock:
        sock.sendall(struct.pack(">H", len(q)) + q)
        while True:
            ln = _recv_exact(sock, 2)
            if not ln:
                return
            data = _recv_exact(sock, struct.unpack(">H", ln)[0])
            if not data:
                return
            m = _parse(data)
            if m["id"] == qid:
                yield m


def auth_query(server, name, qtype, do=True, timeout=5):
    qid, q = _dns_msg(name, qtype, do)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for _ in range(3):
            sock.sendto(q, (server, DNS_PORT))
            try:
                data = sock.recv(65535)
            except socket.timeout:
                continue
            m = _parse(data)
            if m["id"] != qid:
                continue
            if m["tc"]:
                return next(_tcp_messages(server, name, qtype, do), None)
            return m
    return None


def try_axfr(server, zone, f):
    """Request a full zone transfer. Returns a one-line verdict."""
    names, soas = set(), 0
    try:
        for m in _tcp_messages(server, zone, T_AXFR):
            if m["rcode"]:
                return "refused (DNS error code %d)" % m["rcode"]
            if not m["an"]:
                break
            for name, t, off, rdlen in m["an"]:
                soas += t == T_SOA
                names.add(name)
                f.add(name, "dns:zone-transfer")
                for txt in _rdata_strings(m["msg"], t, off, rdlen):
                    f.add_text(txt, "dns:zone-transfer")
            if soas >= 2:
                break
    except (OSError, IndexError, struct.error) as e:
        return "no transfer (%s)" % (type(e).__name__ if not str(e) else e)
    if soas >= 2 or names:
        return "TRANSFER ALLOWED: %d names in the zone" % len(names)
    return "refused (connection closed with no data)"


def check_nsec(server, zone, f, limit):
    """Find how the zone proves a name does not exist, and walk NSEC if possible."""
    probe_name = "%s.%s" % (secrets.token_hex(6), zone)
    m = auth_query(server, probe_name, T_A)
    if m is None:
        return "no answer from %s" % server
    kinds = {t for _, t, _, _ in m["ns"]}
    if T_NSEC3 in kinds:
        return ("NSEC3: names are hashed, so they cannot be read off directly; an attacker can "
                "still collect the hashes and guess names offline")
    if T_NSEC not in kinds:
        return "not walkable: zone is unsigned (no DNSSEC denial records)"
    for name, t, off, _ in m["ns"]:
        if t == T_NSEC and (name == probe_name or _dec_name(m["msg"], off)[0].startswith("\x00")):
            return ("not walkable: NSEC ranges are made up per query ('black lies', as used by "
                    "Cloudflare and Route 53), so they reveal no real names")
    cur, visited = zone, set()
    for _ in range(limit):
        visited.add(cur)
        r = auth_query(server, cur, T_NSEC)
        nxt = None
        for name, t, off, rdlen in (r["an"] + r["ns"]) if r else []:
            if t == T_NSEC and name == cur:
                nxt = _dec_name(r["msg"], off)[0]
        if nxt is None:
            return "NSEC, but the walk stopped at %s after %d names" % (cur, len(visited))
        if nxt.startswith("\x00.") or nxt.split(".")[0].startswith("\x00"):
            return ("NSEC with synthesized minimal ranges ('black lies'): not walkable"
                    if len(visited) == 1 else "NSEC walk stopped at synthesized range after %d names" % len(visited))
        if nxt == zone or nxt in visited or not nxt.endswith(zone):
            return "NSEC WALKABLE: walked the whole zone, %d names" % len(visited)
        f.add(nxt, "dns:nsec-walk")
        cur = nxt
    return "NSEC WALKABLE: walk stopped at the limit of %d names" % limit


def src_zone_checks(f, dns, results, limit):
    servers = []
    for t, ns in dns.query(f.domain, "NS"):
        if t == "NS":
            for ip in dns.resolve(ns)["ips"]:
                servers.append((ns.lower(), ip))
    if not servers:
        results.append(("-", "-", "could not find the zone's name servers"))
        return
    for ns, ip in servers:
        results.append((ns, ip, "zone transfer: " + try_axfr(ip, f.domain, f)))
    for ns, ip in servers:
        verdict = check_nsec(ip, f.domain, f, limit)
        if not verdict.startswith("no answer"):
            results.append((ns, ip, "DNSSEC denial: " + verdict))
            return
    results.append(("-", "-", "DNSSEC denial: no name server answered"))


def detect_wildcard_dns(f, dns):
    answers = [dns.resolve("%s.%s" % (secrets.token_hex(8), f.domain)) for _ in range(2)]
    hit = [a for a in answers if a["ips"] or a["cnames"]]
    if not hit:
        return None
    return {"ips": sorted({ip for a in hit for ip in a["ips"]}),
            "cnames": sorted({c for a in hit for c in a["cnames"]})}


def resolve_many(dns, names, workers):
    with cf.ThreadPoolExecutor(workers) as ex:
        return dict(zip(names, ex.map(dns.resolve, names)))


def is_wildcard_answer(res, wild):
    return bool(wild) and bool(res["ips"] or res["cnames"]) and \
        set(res["ips"]) <= set(wild["ips"]) and set(res["cnames"]) <= set(wild["cnames"])


def src_ptr(f, dns, ips, workers):
    def ptr(ip):
        return [d for t, d in dns.query(ipaddress.ip_address(ip).reverse_pointer, "PTR") if t == "PTR"]
    with cf.ThreadPoolExecutor(workers) as ex:
        for names in ex.map(ptr, ips):
            for n in names:
                f.add(n, "ptr")


# ---------------------------------------------------------------- TLS / HTTP probe

def decode_der(der):
    """Parse a certificate without verifying it (CPython helper; {} if unavailable)."""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(fh.name)
    except Exception:
        return {}
    finally:
        try:
            import os
            os.unlink(fh.name)
        except Exception:
            pass


def probe(ip, name, port=443, timeout=8):
    """TLS handshake to ip with SNI=name (None: no SNI), then GET / with Host: name."""
    out = {"ip": ip, "name": name}
    raw = None
    for verify in (True, False):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        if not verify:
            ctx.verify_mode = ssl.CERT_NONE
        try:
            raw = socket.create_connection((ip, port), timeout=timeout)
            s = ctx.wrap_socket(raw, server_hostname=name)
            break
        except ssl.SSLCertVerificationError as e:
            out["chain_error"] = e.verify_message
            raw.close()
        except (OSError, ssl.SSLError) as e:
            if raw:
                raw.close()
            out["error"] = "%s: %s" % (type(e).__name__, e)
            return out
    else:
        return out
    with s:
        der = s.getpeercert(binary_form=True)
        out["cert_sha256"] = hashlib.sha256(der).hexdigest()[:16]
        cert = s.getpeercert() or decode_der(der)
        sans = [v.lower() for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        org = [v for rdn in cert.get("issuer", ()) for k, v in rdn if k == "organizationName"]
        if org:
            out["cert_issuer"] = org[0]
        if cert.get("notBefore"):
            out["cert_not_before"] = cert["notBefore"]
        if sans:
            out["cert_sans"] = sans
            if name:
                out["cert_covers"] = ("exact" if name in sans else
                                      "wildcard" if "*." + name.split(".", 1)[-1] in sans else "mismatch")
        try:
            s.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n"
                       "Connection: close\r\n\r\n" % (name or ip, UA)).encode())
            buf = b""
            while len(buf) < 65536:
                chunk = s.recv(8192)
                if not chunk:
                    break
                buf += chunk
        except (OSError, ssl.SSLError) as e:
            out["http_error"] = str(e)
            return out
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    m = re.match(r"HTTP/\S+ (\d+)", lines[0])
    out["status"] = int(m.group(1)) if m else None
    hdrs = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
    for h in ("server", "location"):
        if h in hdrs:
            out[h] = hdrs[h]
    t = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if t:
        out["title"] = " ".join(t.group(1).decode("utf-8", "replace").split())[:80]
    return out


def signature(p):
    """What the server did, with the requested name factored out."""
    norm = lambda v: (v or "").replace(p["name"] or p["ip"], "{host}")
    return (p.get("error", "")[:20], p.get("cert_sha256"), p.get("status"),
            norm(p.get("location")), norm(p.get("title")), p.get("server"))


def run_probes(pairs, workers):
    with cf.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(lambda p: probe(*p), pairs))


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("domain", help="registered domain, e.g. example.com")
    ap.add_argument("--web", action="store_true", help="scrape the public site for hostnames")
    ap.add_argument("--brute", action="store_true", help="resolve a wordlist of common labels")
    ap.add_argument("--wordlist", help="file with one label per line (implies --brute)")
    ap.add_argument("--probe", action="store_true", help="TLS/HTTP probe each resolved host")
    ap.add_argument("--vhost-scan", action="store_true",
                    help="with --probe: try all candidate names on all known addresses")
    ap.add_argument("--zone-checks", action="store_true",
                    help="try a zone transfer and NSEC walk against the domain's name servers")
    ap.add_argument("--nsec-limit", type=int, default=5000, help="max names to walk (default %(default)s)")
    ap.add_argument("--ip", action="append", default=[], help="extra address to probe (repeatable)")
    ap.add_argument("--skip", default="", help="comma list of sources to skip: crtsh,certspotter,wayback,dns,ptr")
    ap.add_argument("--doh", default="https://cloudflare-dns.com/dns-query",
                    help="DNS-over-HTTPS JSON endpoint (default: %(default)s)")
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--json", metavar="FILE", help="write full results as JSON ('-' for stdout)")
    args = ap.parse_args()

    domain = args.domain.lower().strip(".")
    if domain.startswith("*."):
        domain = domain[2:]
    f, dns, skip = Findings(domain), Dns(args.doh), set(args.skip.split(","))
    errors = {}

    def run(name, fn, *a):
        if name in skip:
            return
        log("[*] %s ..." % name)
        try:
            fn(f, *a)
        except Exception as e:
            errors[name] = "%s: %s" % (type(e).__name__, e)
            log("[!] %s failed: %s" % (name, errors[name]))

    run("crtsh", src_crtsh)
    run("certspotter", src_certspotter)
    run("wayback", src_wayback)
    run("dns", src_dns_records, dns)
    if args.web:
        run("web", src_web)
    zone_results = []
    if args.zone_checks:
        run("zone-checks", src_zone_checks, dns, zone_results, args.nsec_limit)

    log("[*] wildcard DNS check ...")
    wild = detect_wildcard_dns(f, dns)

    candidates = []
    if args.brute or args.wordlist:
        words = WORDLIST
        if args.wordlist:
            with open(args.wordlist) as fh:
                words = [w.strip().lower() for w in fh if w.strip() and not w.startswith("#")]
        candidates = sorted({"%s.%s" % (w, domain) for w in words} - set(f.hosts))
        log("[*] brute: resolving %d candidate names ..." % len(candidates))
        for name, res in resolve_many(dns, candidates, args.workers).items():
            if (res["ips"] or res["cnames"]) and not is_wildcard_answer(res, wild):
                f.add(name, "brute")

    log("[*] resolving %d hostnames ..." % len(f.hosts))
    resolved = resolve_many(dns, sorted(f.hosts), args.workers)
    all_ips = sorted({ip for r in resolved.values() for ip in r["ips"]})
    if "ptr" not in skip and all_ips:
        before = set(f.hosts)
        run("ptr", src_ptr, dns, all_ips, args.workers)
        resolved.update(resolve_many(dns, sorted(set(f.hosts) - before), args.workers))
    for name, res in list(resolved.items()):
        for c in res["cnames"]:
            if c.endswith("." + domain) and c not in f.hosts:
                f.add(c, "dns:cname-target")
                resolved[c] = dns.resolve(c)

    probes, hidden, addresses = {}, [], {}
    if args.probe:
        targets = sorted(set(all_ips) | set(args.ip))

        def baseline(ip):
            return ip, {"no_sni": probe(ip, None),
                        "random_name": probe(ip, "%s.%s" % (secrets.token_hex(8), domain))}

        def baselines(ips):
            with cf.ThreadPoolExecutor(args.workers) as ex:
                addresses.update(ex.map(baseline, sorted(set(ips) - set(addresses))))

        log("[*] default certificate on %d addresses ..." % len(targets))
        baselines(targets)
        before = set(f.hosts)
        for a in addresses.values():
            for p in a.values():
                for n in p.get("cert_sans", []):
                    f.add(n, "tls:default-cert")
        resolved.update(resolve_many(dns, sorted(set(f.hosts) - before), args.workers))
        pairs = [(ip, n) for n, r in resolved.items() for ip in r["ips"][:2]]
        pairs += [(ip, n) for ip in args.ip for n in f.hosts]
        baselines(ip for ip, _ in pairs)
        base = {ip: a["random_name"] for ip, a in addresses.items()}
        log("[*] probing %d host/address pairs ..." % len(pairs))
        for p in run_probes(pairs, args.workers):
            p["same_as_random_name"] = signature(p) == signature(base[p["ip"]])
            probes.setdefault(p["name"], []).append(p)
        if args.vhost_scan:
            names = sorted(set(f.hosts) | set(candidates))
            done = set(pairs)
            scan = [(ip, n) for ip in targets for n in names if (ip, n) not in done]
            log("[*] vhost scan: %d requests across %d addresses ..." % (len(scan), len(targets)))
            for p in run_probes(scan, args.workers):
                if "error" not in p and signature(p) != signature(base[p["ip"]]):
                    hidden.append(p)

    # ------------------------------------------------------------ report
    result = {
        "domain": domain, "wildcard_dns": wild, "wildcard_certs": sorted(f.wildcards),
        "notes": f.notes, "errors": errors,
        "hosts": [{"host": h, "sources": sorted(f.hosts[h]), **resolved.get(h, {}),
                   "matches_wildcard_dns": is_wildcard_answer(resolved.get(h, {"ips": [], "cnames": []}), wild),
                   "ct": {"issuers": sorted(f.ct[h]["issuers"]), "first_seen": f.ct[h]["first_seen"]}
                   if h in f.ct else None,
                   "probes": probes.get(h, [])} for h in sorted(f.hosts, key=lambda x: x.split(".")[::-1])],
        "vhost_scan_hits": hidden,
        "addresses": addresses,
        "zone_checks": [{"nameserver": n, "ip": i, "result": r} for n, i, r in zone_results],
    }
    if args.json:
        out = json.dumps(result, indent=2)
        if args.json == "-":
            print(out)
            return
        with open(args.json, "w") as fh:
            fh.write(out + "\n")

    print("Domain: %s" % domain)
    print("Wildcard DNS: %s" % ("yes -> %s" % ", ".join(wild["cnames"] + wild["ips"]) if wild else "no"))
    print("Wildcard certificates in CT: %s" % (", ".join(sorted(f.wildcards)) or "none seen"))
    for n in f.notes:
        print("  " + n)
    for k, v in errors.items():
        print("  SOURCE FAILED %s: %s" % (k, v))
    if zone_results:
        print("Zone checks:")
        for ns, ip, r in zone_results:
            print("  %s (%s): %s" % (ns, ip, r))
    print("\n%d hostnames\n" % len(result["hosts"]))
    width = max([len(h["host"]) for h in result["hosts"]] + [8])
    print("%-*s  %-34s  %s" % (width, "HOSTNAME", "REVEALED BY", "RESOLVES TO"))
    for h in result["hosts"]:
        dest = ", ".join(h.get("cnames", [])[:1] + h.get("ips", [])[:2]) or "(no public DNS)"
        if h["matches_wildcard_dns"]:
            dest += "  [wildcard DNS answer]"
        print("%-*s  %-34s  %s" % (width, h["host"], ",".join(h["sources"]), dest))
        if h["ct"]:
            print("%*s    in CT logs: issued by %s, first seen %s" % (
                width, "", ", ".join(h["ct"]["issuers"]) or "?", h["ct"]["first_seen"] or "?"))
        for p in h["probes"]:
            if "error" in p:
                print("%*s    %s: %s" % (width, "", p["ip"], p["error"]))
                continue
            print("%*s    %s: cert %s %s (%s) HTTP %s %s%s" % (
                width, "", p["ip"], p.get("cert_sha256"), p.get("cert_issuer", ""),
                p.get("cert_covers", "no SAN read"),
                p.get("status"), p.get("location") or p.get("title") or "",
                "  [same response as a random name]" if p["same_as_random_name"] else ""))
    if addresses:
        print("\nWhat each address serves to someone who names no host, or a random one:")
        for ip, a in sorted(addresses.items()):
            for label, p in (("no SNI", a.get("no_sni")), ("random name", a.get("random_name"))):
                if not p:
                    continue
                if "error" in p:
                    print("  %-16s %-11s  %s" % (ip, label, p["error"]))
                    continue
                sans = p.get("cert_sans", [])
                print("  %-16s %-11s  cert %s %s [%s] HTTP %s %s %s" % (
                    ip, label, p.get("cert_sha256"), p.get("cert_issuer", ""),
                    ", ".join(sans[:6]) + (" +%d" % (len(sans) - 6) if len(sans) > 6 else ""),
                    p.get("status"), p.get("server", ""), p.get("location") or p.get("title") or ""))
    if hidden:
        print("\nNames an address answers differently from a random name (vhost scan):")
        for p in hidden:
            print("  %s @ %s: cert %s HTTP %s %s" % (p["name"], p["ip"], p.get("cert_sha256"),
                                                   p.get("status"), p.get("location") or p.get("title") or ""))
    by_src = {}
    for h in result["hosts"]:
        for s in h["sources"]:
            by_src[s] = by_src.get(s, 0) + 1
    print("\nHostnames per source: " + ", ".join("%s=%d" % kv for kv in sorted(by_src.items())))
    only = [h["host"] for h in result["hosts"] if len(h["sources"]) == 1]
    print("Revealed by exactly one source: %d" % len(only))


if __name__ == "__main__":
    main()
