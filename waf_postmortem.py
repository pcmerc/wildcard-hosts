#!/usr/bin/env python3
"""Post-mortem report on login brute forcing, from exported AWS WAF and ALB logs.

Reads AWS WAF (v2) log files offline: no AWS access needed. Accepts the files
as delivered to S3 (directly or through Firehose), gzipped or not, one JSON
record per line or several per line, CloudWatch Logs exports (timestamp prefix)
and CloudWatch subscription batches ({"logEvents": [...]}). Pass files or
directories; directories are read recursively.

Also reads Application Load Balancer access logs (the space-separated .log.gz
files the ALB writes to S3), detected line by line. ALB logs carry no WAF rule
names, countries or TLS fingerprints, but add what WAF logs lack: the status
code the portal itself returned to each login attempt, requests the WAF never
evaluated, and requests let through because the WAF failed. Report WAF and
ALB logs in separate runs: the same request appears in both.

The report (Markdown) answers the post-mortem questions:
  - when it happened, and which WAF rules stopped it
  - which portals (Host header) were targeted, and how each hostname is
    publicly discoverable (with --hosts-json from wildcard_hosts.py --json)
  - whether any login attempts got through before blocking started
  - who: addresses, countries, networks (with --asn-csv), and the attack
    pattern of each address (burst, low-and-slow, probe)
  - distributed campaigns: one client fingerprint (JA4/JA3/User-Agent) spread
    over many addresses, each sending a few requests

WAF logs do not contain request bodies, so the usernames and passwords tried
are not visible here; they are only in the application's own logs.

Standard library only. Python 3.8+.
"""
import argparse
import collections
import csv
import datetime
import gzip
import ipaddress
import json
import os
import re
import statistics
import sys
import urllib.parse

PASSED = {"ALLOW", "COUNT"}  # actions that let the request reach the portal
DEFAULT_LOGIN_RE = r"login|logon|signin|sign-in|auth|token|session|account|password"


def log(msg):
    print(msg, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- reading

def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for name in sorted(files):
                    yield os.path.join(root, name)
        else:
            yield p


def open_text(path):
    with open(path, "rb") as fh:
        magic = fh.read(2)
    if magic == b"\x1f\x8b":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "rt", encoding="utf-8", errors="replace")


def _records_from(obj):
    if isinstance(obj, list):
        for x in obj:
            yield from _records_from(x)
        return
    if not isinstance(obj, dict):
        return
    if "httpRequest" in obj:
        yield obj
    elif "logEvents" in obj or "events" in obj:  # CloudWatch subscription batch / filter-log-events output
        for ev in obj.get("logEvents") or obj.get("events") or []:
            try:
                yield from _records_from(json.loads(ev.get("message", "")))
            except ValueError:
                pass
    elif isinstance(obj.get("message"), str):
        try:
            yield from _records_from(json.loads(obj["message"]))
        except ValueError:
            pass


ALB_LINE = re.compile(r"^(?:https?|h2|grpcs|wss?) \d{4}-\d\d-\d\dT")
ALB_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')


def parse_alb(line):
    """One ALB access log line -> dict of the fields used here, or None."""
    t = [m.group(1) if m.group(1) is not None else m.group(2) for m in ALB_TOKEN.finditer(line)]
    if len(t) < 23:
        return None
    return {"_alb": True, "time": t[1], "client": t[3], "target": t[4], "elb_status": t[8],
            "target_status": t[9], "request": t[12], "user_agent": t[13], "domain_name": t[18],
            "actions": t[22]}


def iter_records(paths, stats):
    dec = json.JSONDecoder()
    for path in iter_files(paths):
        stats["files"] += 1
        try:
            fh = open_text(path)
        except OSError as e:
            log("[!] %s: %s" % (path, e))
            continue
        with fh:
            text = fh.read()
        # A whole-file JSON document, e.g. the multi-line output of the AWS CLI.
        head = text.lstrip()[:1]
        if head in ("{", "["):
            try:
                doc = json.loads(text)
            except ValueError:
                doc = None
            if doc is not None:
                yield from _records_from(doc)
                continue
        for line in text.splitlines():
            if ALB_LINE.match(line):
                rec = parse_alb(line)
                if rec:
                    yield rec
                else:
                    stats["unparsed_lines"] += 1
                continue
            i = line.find("{")
            while i != -1:
                try:
                    obj, end = dec.raw_decode(line, i)
                except ValueError:
                    stats["unparsed_lines"] += 1
                    break
                yield from _records_from(obj)
                i = line.find("{", end)


def normalize_alb(r):
    d = datetime.datetime.fromisoformat(r["time"].rstrip("Z")[:26])
    ts = d.replace(tzinfo=datetime.timezone.utc).timestamp()
    parts = r["request"].split(" ")
    method = parts[0] if len(parts) == 3 else "-"
    url = urllib.parse.urlsplit(parts[1] if len(parts) == 3 else "")
    host = r["domain_name"] if r["domain_name"] not in ("", "-") else (url.hostname or "")
    actions = set(r["actions"].split(","))
    waf_blocked = "waf" in actions and r["target"] == "-" and r["elb_status"] == "403"
    ip = r["client"].rsplit(":", 1)[0].strip("[]") if ":" in r["client"] else r["client"]
    ua = r["user_agent"] if r["user_agent"] not in ("", "-") else "(none)"
    return {
        "ts": ts,
        "action": "BLOCK" if waf_blocked else "ALLOW",
        "rule": "WAF (rule names are not in ALB logs)" if waf_blocked else "-",
        "rule_type": "-",
        "ip": ip,
        "country": "-",
        "host": host.lower() or "(no Host header)",
        "method": method,
        "uri": url.path or "-",
        "ua": ua,
        "ja4": None,
        "ja3": None,
        "labels": [],
        "source": "ALB access log",
        "kind": "alb",
        "waf_seen": "waf" in actions or "waf-failed" in actions,
        "waf_failed": "waf-failed" in actions,
        "status": r["target_status"] if r["target_status"] not in ("", "-") else None,
    }


def normalize(r):
    if r.get("_alb"):
        return normalize_alb(r)
    h = r.get("httpRequest") or {}
    headers = {}
    for x in h.get("headers") or []:
        headers.setdefault((x.get("name") or "").lower(), x.get("value") or "")
    rule = r.get("terminatingRuleId") or "-"
    for g in r.get("ruleGroupList") or []:
        t = g.get("terminatingRule")
        if t:
            rule = "%s / %s" % (g.get("ruleGroupId") or rule, t.get("ruleId"))
    host = (h.get("host") or headers.get("host") or "").strip().lower()
    host = re.sub(r":\d+$", "", host) or "(no Host header)"
    return {
        "ts": (r.get("timestamp") or 0) / 1000.0,
        "action": (r.get("action") or "-").upper(),
        "rule": rule,
        "rule_type": r.get("terminatingRuleType") or "-",
        "ip": h.get("clientIp") or "-",
        "country": h.get("country") or "-",
        "host": host,
        "method": h.get("httpMethod") or "-",
        "uri": h.get("uri") or "-",
        "ua": headers.get("user-agent") or "(none)",
        "ja4": r.get("ja4Fingerprint"),
        "ja3": r.get("ja3Fingerprint"),
        "labels": [l.get("name") for l in r.get("labels") or [] if l.get("name")],
        "source": "WAF log (%s)" % (r.get("httpSourceName") or "-"),
        "kind": "waf",
    }


# ---------------------------------------------------------------- enrichment

class AsnDb:
    """MaxMind GeoLite2-ASN CSV(s): network,autonomous_system_number,autonomous_system_organization."""

    def __init__(self, paths):
        self.nets = {4: {}, 6: {}}  # version -> prefixlen -> {network_int: (asn, org)}
        for path in paths:
            with open(path, newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    try:
                        net = ipaddress.ip_network(row["network"])
                    except (KeyError, ValueError):
                        continue
                    self.nets[net.version].setdefault(net.prefixlen, {})[int(net.network_address)] = (
                        row.get("autonomous_system_number"), row.get("autonomous_system_organization"))

    def lookup(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        bits = 32 if a.version == 4 else 128
        for plen in sorted(self.nets[a.version], reverse=True):
            mask = ((1 << plen) - 1) << (bits - plen)
            hit = self.nets[a.version][plen].get(int(a) & mask)
            if hit:
                return hit
        return None


def network_of(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network("%s/%d" % (a, 24 if a.version == 4 else 48), strict=False))


def load_hosts_json(path):
    with open(path) as fh:
        data = json.load(fh)
    return {h["host"]: h for h in data.get("hosts", [])}


# ---------------------------------------------------------------- aggregation

class IpStats:
    __slots__ = ("n", "first", "last", "actions", "hosts", "countries", "uas", "minutes",
                 "login", "passed_login_ts", "first_stop", "fps", "login_status",
                 "targets", "stop_rules")

    def __init__(self):
        self.n, self.first, self.last = 0, None, None
        self.actions = collections.Counter()
        self.hosts = collections.Counter()
        self.countries = collections.Counter()
        self.uas = collections.Counter()
        self.minutes = collections.Counter()
        self.login = 0
        self.passed_login_ts = []
        self.first_stop = None
        self.fps = collections.Counter()
        self.login_status = collections.Counter()  # portal status codes to login requests (ALB logs)
        self.targets = collections.Counter()  # "METHOD host/path" of stopped requests
        self.stop_rules = collections.Counter()


class Report:
    def __init__(self, login_re, host_filter):
        self.login_re = re.compile(login_re, re.I)
        self.host_filter = host_filter
        self.n = 0
        self.first = self.last = None
        self.actions = collections.Counter()
        self.rules = collections.Counter()
        self.hourly = collections.Counter()  # (hour_ts, passed?) -> n
        self.ips = collections.defaultdict(IpStats)
        self.hosts = collections.defaultdict(lambda: {"n": 0, "stopped": 0, "login": 0, "passed_login": 0,
                                                      "first": None, "last": None, "ips": set()})
        self.paths = collections.Counter()
        self.uas = collections.Counter()
        self.countries = collections.Counter()
        self.labels = collections.Counter()
        self.sources = collections.Counter()
        self.fp_ips = collections.defaultdict(collections.Counter)  # fingerprint -> ip -> n
        self.kinds = collections.Counter()
        self.no_waf = collections.Counter()  # host -> ALB requests the WAF never evaluated
        self.waf_failed = collections.Counter()  # host -> ALB requests let through because the WAF failed

    def add(self, r):
        if self.host_filter and not self.host_filter.search(r["host"]):
            return
        ts, ip = r["ts"], r["ip"]
        passed = r["action"] in PASSED
        login = bool(self.login_re.search(r["uri"]))
        self.n += 1
        self.first = ts if self.first is None else min(self.first, ts)
        self.last = ts if self.last is None else max(self.last, ts)
        self.actions[r["action"]] += 1
        if not passed:
            self.rules[(r["rule"], r["rule_type"], r["action"])] += 1
        self.hourly[(int(ts // 3600) * 3600, passed)] += 1
        self.paths[(r["method"], r["uri"])] += 1
        self.uas[r["ua"]] += 1
        self.countries[r["country"]] += 1
        self.sources[r["source"]] += 1
        self.kinds[r["kind"]] += 1
        if r["kind"] == "alb":
            if not r["waf_seen"]:
                self.no_waf[r["host"]] += 1
            if r["waf_failed"]:
                self.waf_failed[r["host"]] += 1
        for l in r["labels"]:
            self.labels[l] += 1

        s = self.ips[ip]
        s.n += 1
        s.first = ts if s.first is None else min(s.first, ts)
        s.last = ts if s.last is None else max(s.last, ts)
        s.actions[r["action"]] += 1
        s.hosts[r["host"]] += 1
        s.countries[r["country"]] += 1
        s.uas[r["ua"]] += 1
        s.minutes[int(ts // 60)] += 1
        if not passed:
            s.first_stop = ts if s.first_stop is None else min(s.first_stop, ts)
            s.targets["%s %s%s" % (r["method"], r["host"], r["uri"])] += 1
            s.stop_rules[r["rule"]] += 1
        if login:
            s.login += 1
            if passed:
                s.passed_login_ts.append(ts)
                if r.get("status"):
                    s.login_status[r["status"]] += 1
        fp = ("JA4 " + r["ja4"]) if r["ja4"] else ("JA3 " + r["ja3"]) if r["ja3"] else ("UA " + r["ua"][:120])
        s.fps[fp] += 1
        self.fp_ips[fp][ip] += 1

        hs = self.hosts[r["host"]]
        hs["n"] += 1
        hs["stopped"] += not passed
        hs["login"] += login
        hs["passed_login"] += login and passed
        hs["first"] = ts if hs["first"] is None else min(hs["first"], ts)
        hs["last"] = ts if hs["last"] is None else max(hs["last"], ts)
        hs["ips"].add(ip)


def pattern(s):
    """Classify one address's behaviour."""
    peak = max(s.minutes.values()) if s.minutes else 0
    dur_min = max((s.last - s.first) / 60.0, 1.0)
    avg = s.n / dur_min
    if s.n < 10:
        return "probe", peak, avg
    if peak >= 30:
        return "burst", peak, avg
    if dur_min >= 60 and avg < 2:
        return "low-and-slow", peak, avg
    return "steady", peak, avg


# ---------------------------------------------------------------- output

def fmt_ts(ts, with_date=True):
    if ts is None:
        return "-"
    d = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
    return d.strftime("%Y-%m-%d %H:%M:%SZ" if with_date else "%H:%M:%SZ")


def md_table(headers, rows):
    esc = lambda v: str(v).replace("|", "\\|").replace("\n", " ")
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(esc(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


def discoverability(host, hosts_db):
    if hosts_db is None:
        return None
    try:
        ipaddress.ip_address(host)
        return "IP address used as Host: scanner, no hostname needed"
    except ValueError:
        pass
    h = hosts_db.get(host)
    if not h:
        return "not found by wildcard_hosts (check passive DNS)"
    out = ", ".join(h.get("sources", []))
    ct = h.get("ct")
    if ct and ct.get("first_seen"):
        out += " (in CT since %s, %s)" % (ct["first_seen"], ", ".join(ct.get("issuers") or []) or "?")
    return out


def render(rep, args, asn, hosts_db, stats):
    top = args.top
    L = []
    w = L.append
    w("# %s post-mortem: %s to %s" % ("ALB" if not rep.kinds["waf"] else "WAF",
                                      fmt_ts(rep.first), fmt_ts(rep.last)))
    w("")
    w("Generated %s from %d log files (%d records%s)." % (
        fmt_ts(datetime.datetime.now(datetime.timezone.utc).timestamp()), stats["files"], rep.n,
        ", %d unreadable lines" % stats["unparsed_lines"] if stats["unparsed_lines"] else ""))
    if args.host:
        w("Limited to hosts matching `%s`." % args.host)
    w("")
    stopped = sum(v for k, v in rep.actions.items() if k not in PASSED)
    passed_login = sum(h["passed_login"] for h in rep.hosts.values())
    attackers = {ip for ip, s in rep.ips.items() if s.first_stop is not None}
    w("## Summary")
    w("")
    w(md_table(["Measure", "Value"], [
        ["Requests", rep.n],
        ["Stopped by WAF (block/captcha/challenge)", stopped],
        ["Let through (allow/count)", rep.n - stopped],
        ["Login-path requests let through (includes real users)", passed_login],
        ["Distinct client addresses", len(rep.ips)],
        ["Addresses stopped at least once", len(attackers)],
        ["Countries", len(rep.countries) if rep.kinds["waf"] else "not in ALB logs"],
        ["Targeted hosts", len(rep.hosts)],
        ["Log sources", ", ".join("%s (%d)" % kv for kv in rep.sources.most_common())],
    ]))
    w("")
    if rep.kinds["waf"] and rep.kinds["alb"]:
        w("> Both WAF and ALB records are in this run. Each request appears in both logs, so the "
          "counts here are doubled; run the two kinds of logs separately.")
        w("")
    if rep.kinds["waf"] and not any(k in PASSED for k in rep.actions):
        w("> No ALLOW or COUNT records are present. The WAF logging filter probably keeps only "
          "blocked requests, so this report cannot show what got through before blocking started.")
        w("")

    w("## Rules that stopped requests")
    w("")
    w(md_table(["Rule", "Type", "Action", "Requests"],
               [[r, t, a, n] for (r, t, a), n in rep.rules.most_common(top)]))
    w("")

    w("## Timeline (UTC)")
    w("")
    hours = sorted({h for h, _ in rep.hourly})
    step = 3600 if len(hours) <= 96 else 86400
    buckets = collections.OrderedDict()
    for (h, passed), n in sorted(rep.hourly.items()):
        b = int(h // step) * step
        buckets.setdefault(b, [0, 0])[0 if passed else 1] += n
    peak = max((sum(v) for v in buckets.values()), default=1) or 1
    w(md_table(["Hour" if step == 3600 else "Day", "Let through", "Stopped", ""],
               [[fmt_ts(b)[:13 if step == 3600 else 10], p, s, "#" * max(1, round(30 * (p + s) / peak))]
                for b, (p, s) in buckets.items()]))
    w("")

    w("## Targeted hosts")
    w("")
    rows = []
    for host, h in sorted(rep.hosts.items(), key=lambda kv: -kv[1]["n"])[:top]:
        row = [host, h["n"], h["stopped"], h["login"], h["passed_login"], len(h["ips"]),
               fmt_ts(h["first"]), fmt_ts(h["last"])]
        d = discoverability(host, hosts_db)
        if d is not None:
            row.append(d)
        rows.append(row)
    heads = ["Host", "Requests", "Stopped", "Login requests", "Login let through", "Addresses",
             "First", "Last"] + (["How the name is discoverable"] if hosts_db is not None else [])
    w(md_table(heads, rows))
    w("")
    if hosts_db is None:
        w("Run with `--hosts-json` (output of `wildcard_hosts.py DOMAIN --json FILE`) to show how "
          "each targeted hostname can be found from outside.")
        w("")

    has_status = any(s.login_status for s in rep.ips.values())
    resp = lambda s: ", ".join("%s x%d" % kv for kv in s.login_status.most_common(4))

    if rep.kinds["alb"]:
        w("## WAF coverage (ALB logs)")
        w("")
        w("Requests the load balancer forwarded without the WAF evaluating them (no WAF attached at "
          "the time), and requests let through because the WAF failed and the load balancer fails open.")
        w("")
        hosts_cov = set(rep.no_waf) | set(rep.waf_failed)
        if hosts_cov:
            w(md_table(["Host", "Not evaluated by WAF", "WAF failed, let through"],
                       [[h, rep.no_waf[h], rep.waf_failed[h]]
                        for h in sorted(hosts_cov, key=lambda h: -(rep.no_waf[h] + rep.waf_failed[h]))[:top]]))
        else:
            w("None: the WAF evaluated every request.")
        w("")

    w("## Login attempts that got through")
    w("")
    w("Login-path requests that the WAF let through, from addresses it stopped at some point. "
      "Those before the first stop are the attempts made before the rule caught up.")
    w("")
    leak = []
    for ip, s in rep.ips.items():
        if s.first_stop is None or not s.passed_login_ts:
            continue
        before = sum(1 for t in s.passed_login_ts if t < s.first_stop)
        leak.append((ip, len(s.passed_login_ts), before, s))
    leak.sort(key=lambda x: -x[1])
    if leak:
        w("%d addresses, %d login requests let through, %d of them before the first block." % (
            len(leak), sum(x[1] for x in leak), sum(x[2] for x in leak)))
        w("")
        w(md_table(["Address", "Let through", "Before first stop", "First stop", "Hosts"]
                   + (["Portal responses"] if has_status else []),
                   [[ip, n, b, fmt_ts(s.first_stop), ", ".join(h for h, _ in s.hosts.most_common(3))]
                    + ([resp(s)] if has_status else []) for ip, n, b, s in leak[:top]]))
    else:
        w("None found.")
    w("")
    quiet = sorted(((ip, s) for ip, s in rep.ips.items()
                    if s.first_stop is None and s.login >= args.min_login),
                   key=lambda kv: -kv[1].login)
    w("### Addresses never stopped")
    w("")
    w("Addresses that sent %d or more login requests and were never blocked: either legitimate "
      "heavy users or attempts that stayed under every rule (check against the portal's own logs)." % args.min_login)
    w("")
    if quiet:
        w(md_table(["Address", "Login requests", "Peak/min", "Pattern", "First", "Last", "Hosts", "User-Agent"]
                   + (["Portal responses"] if has_status else []),
                   [[ip, s.login, pattern(s)[1], pattern(s)[0], fmt_ts(s.first), fmt_ts(s.last),
                     ", ".join(h for h, _ in s.hosts.most_common(3)), s.uas.most_common(1)[0][0][:60]]
                    + ([resp(s)] if has_status else []) for ip, s in quiet[:top]]))
    else:
        w("None found.")
    w("")

    if has_status:
        w("## Portal responses to login attempts (ALB logs)")
        w("")
        w("Status codes the portal returned to login requests that reached it. A failed and a "
          "successful login usually get different codes (for example 401 or 200 for a failure and "
          "302 for a success), so a rare code among an attacker's responses is worth checking in "
          "the portal's own logs.")
        w("")
        att, oth = collections.Counter(), collections.Counter()
        for s in rep.ips.values():
            (att if s.first_stop is not None or pattern(s)[0] in ("burst", "low-and-slow") else oth).update(s.login_status)
        w(md_table(["Status", "From stopped or attacking addresses", "From other addresses"],
                   [[c, att[c], oth[c]] for c in sorted(set(att) | set(oth))]))
        w("")
        rare = []
        for ip, s in rep.ips.items():
            if s.login >= args.min_login and len(s.login_status) > 1:
                common = s.login_status.most_common(1)[0][0]
                for code, n in s.login_status.items():
                    if code != common and n <= max(2, s.login // 50):
                        rare.append((ip, code, n, s))
        if rare:
            w("Addresses with %d+ login requests where a few got a different response from the rest:" % args.min_login)
            w("")
            w(md_table(["Address", "Rare status", "Times", "Usual status", "Hosts"],
                       [[ip, c, n, s.login_status.most_common(1)[0][0], ", ".join(h for h, _ in s.hosts.most_common(3))]
                        for ip, c, n, s in sorted(rare, key=lambda x: x[2])[:top]]))
            w("")

    w("## Most-blocked addresses")
    w("")
    w("Addresses with the most requests stopped by the WAF, what they were trying to reach, "
      "and the rule that stopped them.")
    w("")
    blocked = sorted((kv for kv in rep.ips.items() if kv[1].first_stop is not None),
                     key=lambda kv: -sum(kv[1].targets.values()))
    if blocked:
        many = lambda c: "; ".join("%s (%d)" % kv for kv in c.most_common(3)) + \
            ("; +%d more" % (len(c) - 3) if len(c) > 3 else "")
        rows = []
        for ip, s in blocked[:top]:
            a = asn.lookup(ip) if asn else None
            rows.append([ip, sum(s.targets.values()), s.n, many(s.targets), many(s.stop_rules),
                         s.countries.most_common(1)[0][0]] + (["AS%s %s" % a if a else "?"] if asn else []) +
                        [fmt_ts(s.first), fmt_ts(s.last)])
        w(md_table(["Address", "Blocked", "Total requests", "Targets (method host/path)", "Blocked by",
                    "Country"] + (["Network owner"] if asn else []) + ["First", "Last"], rows))
    else:
        w("No address was blocked.")
    w("")

    w("## Source addresses")
    w("")
    rows = []
    pat_count = collections.Counter()
    ip_rows = []
    for ip, s in rep.ips.items():
        pat, pk, avg = pattern(s)
        pat_count[pat] += 1
        a = asn.lookup(ip) if asn else None
        ip_rows.append({
            "ip": ip, "asn": a[0] if a else "", "as_org": a[1] if a else "",
            "network": network_of(ip), "country": s.countries.most_common(1)[0][0],
            "requests": s.n, "stopped": sum(v for k, v in s.actions.items() if k not in PASSED),
            "login_requests": s.login, "login_let_through": len(s.passed_login_ts),
            "first": fmt_ts(s.first), "last": fmt_ts(s.last), "peak_per_min": pk,
            "avg_per_min": round(avg, 2), "pattern": pat,
            "hosts": ";".join(h for h, _ in s.hosts.most_common(5)),
            "user_agent": s.uas.most_common(1)[0][0], "fingerprint": s.fps.most_common(1)[0][0],
            "blocked_targets": ";".join("%s (%d)" % kv for kv in s.targets.most_common(5)),
            "blocked_by": ";".join("%s (%d)" % kv for kv in s.stop_rules.most_common(3)),
        })
    ip_rows.sort(key=lambda r: -r["requests"])
    w("Patterns: " + ", ".join("%s %d" % kv for kv in pat_count.most_common()) +
      " (burst: 30+ requests in a minute; low-and-slow: under 2 a minute for over an hour; "
      "probe: under 10 requests).")
    w("")
    heads = ["Address"] + (["Network owner"] if asn else []) + ["Country", "Requests", "Stopped",
                                                                "Peak/min", "Pattern", "First", "Last", "Hosts"]
    w(md_table(heads, [[r["ip"]] + (["AS%s %s" % (r["asn"], r["as_org"]) if r["asn"] else "?"] if asn else []) +
                       [r["country"], r["requests"], r["stopped"], r["peak_per_min"], r["pattern"],
                        r["first"], r["last"], r["hosts"].replace(";", ", ")] for r in ip_rows[:top]]))
    w("")

    w("## Countries")
    w("")
    ips_by_c = collections.Counter(r["country"] for r in ip_rows)
    w(md_table(["Country", "Requests", "Addresses"],
               [[c, n, ips_by_c[c]] for c, n in rep.countries.most_common(top)]))
    w("")

    w("## Networks")
    w("")
    if asn:
        by = collections.defaultdict(lambda: [0, 0])
        for r in ip_rows:
            k = "AS%s %s" % (r["asn"], r["as_org"]) if r["asn"] else "unknown"
            by[k][0] += r["requests"]
            by[k][1] += 1
        w("Hosting and cloud providers suggest rented servers or proxies; consumer ISPs suggest "
          "residential proxies or infected machines.")
        w("")
        w(md_table(["Network owner", "Requests", "Addresses"],
                   [[k, v[0], v[1]] for k, v in sorted(by.items(), key=lambda kv: -kv[1][0])[:top]]))
    else:
        by = collections.defaultdict(lambda: [0, 0])
        for r in ip_rows:
            by[r["network"]][0] += r["requests"]
            by[r["network"]][1] += 1
        w("Grouped by /24 (IPv4) or /48 (IPv6). Add `--asn-csv` with the GeoLite2-ASN CSV files "
          "to name the network owners.")
        w("")
        w(md_table(["Network", "Requests", "Addresses"],
                   [[k, v[0], v[1]] for k, v in sorted(by.items(), key=lambda kv: -kv[1][0])[:top]]))
    w("")

    w("## Distributed campaigns")
    w("")
    w("One client fingerprint seen from many addresses, each sending only a few requests, "
      "is the sign of a botnet or proxy pool spreading attempts to stay under per-address rate limits.")
    w("")
    camp = []
    for fp, per_ip in rep.fp_ips.items():
        if len(per_ip) >= args.min_campaign_ips:
            counts = list(per_ip.values())
            camp.append((fp, len(per_ip), sum(counts), statistics.median(counts)))
    camp.sort(key=lambda x: -x[1])
    if camp:
        w(md_table(["Fingerprint", "Addresses", "Requests", "Median requests per address"],
                   [[fp, n, t, m] for fp, n, t, m in camp[:top]]))
    else:
        w("None with %d or more addresses." % args.min_campaign_ips)
    w("")

    w("## User agents")
    w("")
    w(md_table(["User-Agent", "Requests"], [[u[:150], n] for u, n in rep.uas.most_common(top)]))
    w("")

    w("## Paths requested")
    w("")
    w(md_table(["Method", "Path", "Requests", "Login path?"],
               [[m, u, n, "yes" if rep.login_re.search(u) else ""] for (m, u), n in rep.paths.most_common(top)]))
    w("")
    if rep.labels:
        w("## WAF labels")
        w("")
        w(md_table(["Label", "Requests"], [[l, n] for l, n in rep.labels.most_common(top)]))
        w("")

    w("## Not visible in these logs")
    w("")
    if rep.kinds["alb"]:
        w("- ALB logs: the WAF rule that blocked a request, client country and TLS fingerprints "
          "(use WAF logs for those).")
    w("- Usernames and passwords tried: WAF does not log request bodies. Use the portal's own "
      "authentication logs to see which accounts were targeted and whether any login succeeded.")
    w("- Requests that never reached the load balancer, for example sent to a server's own address.")
    w("")
    return "\n".join(L), ip_rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="+", help="WAF log files or directories")
    ap.add_argument("--out", help="write the Markdown report here (default: stdout)")
    ap.add_argument("--csv", help="write one row per client address to this CSV file")
    ap.add_argument("--hosts-json", help="wildcard_hosts.py --json output, to show how each target is found")
    ap.add_argument("--asn-csv", action="append", default=[],
                    help="GeoLite2-ASN-Blocks-IPv4.csv / -IPv6.csv (repeatable)")
    ap.add_argument("--login-re", default=DEFAULT_LOGIN_RE,
                    help="regex for login paths (default: %(default)s)")
    ap.add_argument("--host", help="only requests whose Host matches this regex")
    ap.add_argument("--since", help="only records at or after this UTC time, e.g. 2026-12-01T00:00")
    ap.add_argument("--until", help="only records before this UTC time")
    ap.add_argument("--top", type=int, default=25, help="rows per table (default %(default)s)")
    ap.add_argument("--min-login", type=int, default=20,
                    help="login requests for a never-stopped address to be listed (default %(default)s)")
    ap.add_argument("--min-campaign-ips", type=int, default=10,
                    help="addresses sharing a fingerprint to call it a campaign (default %(default)s)")
    args = ap.parse_args()

    def parse_t(v):
        if not v:
            return None
        d = datetime.datetime.fromisoformat(v.rstrip("Z"))
        return d.replace(tzinfo=d.tzinfo or datetime.timezone.utc).timestamp()

    since, until = parse_t(args.since), parse_t(args.until)
    rep = Report(args.login_re, re.compile(args.host, re.I) if args.host else None)
    stats = collections.Counter()
    for raw in iter_records(args.logs, stats):
        r = normalize(raw)
        if (since and r["ts"] < since) or (until and r["ts"] >= until):
            continue
        rep.add(r)
        if rep.n % 500000 == 0:
            log("[*] %d records ..." % rep.n)
    if not rep.n:
        sys.exit("No WAF records found in %d files." % stats["files"])
    asn = None
    if args.asn_csv:
        log("[*] loading ASN data ...")
        asn = AsnDb(args.asn_csv)
    hosts_db = load_hosts_json(args.hosts_json) if args.hosts_json else None
    text, ip_rows = render(rep, args, asn, hosts_db, stats)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(text + "\n")
        log("[*] report written to %s" % args.out)
    else:
        print(text)
    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            wr = csv.DictWriter(fh, fieldnames=list(ip_rows[0].keys()))
            wr.writeheader()
            wr.writerows(ip_rows)
        log("[*] %d addresses written to %s" % (len(ip_rows), args.csv))


if __name__ == "__main__":
    main()
