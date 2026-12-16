# wildcard-hosts

Shows which hostnames under a domain can be discovered even though the domain
uses a wildcard certificate, and which channel revealed each one.

Standard library only (Python 3.8+).

```bash
python3 wildcard_hosts.py epitel.com
```

```bash
python3 wildcard_hosts.py epitel.com --web --brute --probe --json report.json
```

## What each source means

| Source | How the name became visible |
| --- | --- |
| `ct:crtsh`, `ct:certspotter` | A certificate naming the host explicitly was logged to Certificate Transparency (often an older or per-service certificate issued alongside the wildcard). |
| `ct:wildcard-base` | A deeper wildcard such as `*.dev.example.com` was logged, which reveals `dev`. |
| `wayback` | A URL on that host was archived by the Internet Archive. |
| `dns:NS`, `dns:MX`, `dns:TXT`, ... | The zone's own apex records (mail routing, SPF includes, name servers) reference the name. |
| `dns:cname-target` | Another host in the zone is a CNAME to it. |
| `ptr` | Reverse DNS of an address used by a known host returns the name. |
| `web` (`--web`) | The public site's HTML or JavaScript mentions the name. |
| `brute` (`--brute`) | The label is guessable: it is in the wordlist and resolves. |
| `dns:zone-transfer` (`--zone-checks`) | A name server handed out a full copy of the zone. |
| `dns:nsec-walk` (`--zone-checks`) | The zone is signed with plain NSEC, whose "next name" links let anyone list every name. |
| `tls:default-cert` (`--probe`) | The certificate an address serves when no hostname, or an unknown one, is requested lists the name. |

For hosts found in CT the report adds the issuer and the earliest date seen.
An issuer of Amazon means AWS Certificate Manager, which only serves through
AWS front ends (ALB, CloudFront, API Gateway), so an outsider learns the
hosting as well as the name.

Hosts whose DNS answer is identical to that of a random label are marked
`[wildcard DNS answer]`: the zone answers for any name, so resolving proves
nothing about that host.

## Active options

The default run only queries third-party data sets and a public DNS resolver.
These options send traffic to the domain's own servers, so use them only on
systems you are authorised to test.

- `--web` fetches the apex and `www` pages plus their same-site scripts.
- `--brute` / `--wordlist FILE` resolves candidate labels.
- `--probe` makes one TLS handshake and one `GET /` per host. It reports the
  certificate served (exact name, wildcard, or mismatch) and whether the
  response is the same as for a random name, i.e. whether the server actually
  knows the host.
- `--vhost-scan` (with `--probe`) sends every candidate name to every known
  address and lists names that are answered differently from a random name.
  This finds hosts that are served but have no public DNS record.
- `--zone-checks` asks each of the domain's name servers for a zone transfer,
  then checks how the zone proves a name does not exist: unsigned, NSEC3
  (hashed names, guessable offline), NSEC with made-up per-query ranges
  (Cloudflare, Route 53: not walkable), or plain NSEC, which it walks
  (`--nsec-limit`, default 5000 names). Needs outbound DNS (port 53, UDP and
  TCP) to the name servers.
- `--ip ADDR` adds an address to probe, for example an origin behind a CDN.

`--doh URL` selects the DNS-over-HTTPS JSON endpoint; if it is unreachable,
A/AAAA lookups fall back to the system resolver. `--skip crtsh,wayback,...`
turns sources off.

## What an outsider can learn

Everything this tool does uses only public data and the domain's public
addresses: no cloud account or internal access. That is the position of an
attacker, and the report follows the steps one would take:

1. **Collect names** from CT logs, archives, DNS and the site itself, and try
   the two ways to get the whole zone at once: a zone transfer, or walking
   NSEC records. A
   certificate issued for one hostname (for example by ACM for a load balancer)
   publishes that name for good, whatever wildcard is also in use.
2. **Fingerprint the front end.** The CT issuer and the `Server` header
   (`awselb/2.0` for an ALB) show what sits in front of each name.
3. **Ask each address for its default certificate.** A TLS client that sends
   no name, or an unknown one, gets the listener's default certificate; any
   hostnames on it are revealed even if they were never in DNS.
4. **Compare a real name with a random one** on the same address. If the
   answers differ, the server routes by hostname, and `--vhost-scan` can then
   find further names it serves that have no public DNS record.

Not covered: passive DNS databases (SecurityTrails, VirusTotal, Microsoft
Defender TI, DNSDB). They record names that resolvers have looked up and can
list every name ever seen pointing at an address, so they are often an
attacker's richest source; they need accounts and API keys, so check them by
hand.

# waf_postmortem.py

Post-mortem report on login brute forcing from exported AWS WAF logs or
Application Load Balancer (ALB) access logs. Runs
offline: download the log files from S3 (or a CloudWatch Logs export) and
point the tool at them. No AWS access is needed.

```bash
python3 waf_postmortem.py path/to/waf-logs --out postmortem.md
```

```bash
python3 waf_postmortem.py path/to/waf-logs --hosts-json hosts.json --asn-csv GeoLite2-ASN-Blocks-IPv4.csv --csv ips.csv --out postmortem.md
```

Accepts gzipped or plain files, one or several JSON records per line,
CloudWatch export lines with a timestamp prefix, and CloudWatch subscription
batches, and the JSON output of `aws logs filter-log-events`. Directories are read recursively.

The Markdown report covers:

- **Summary and timeline**: requests let through versus stopped, by hour or day.
- **Rules that stopped requests**, including the rule inside a managed rule group.
- **Targeted hosts**, and with `--hosts-json` (the output of
  `wildcard_hosts.py DOMAIN --json hosts.json`) how each hostname can be found
  from outside, so you can see whether attackers used certificate logs or
  other public sources, or went straight to the IP address.
- **Login attempts that got through**: login requests let through from
  addresses that were later stopped, and how many came before the first block.
- **Addresses never stopped**: many login requests and never blocked, either
  real heavy users or attackers that stayed under every rule.
- **Most-blocked addresses**: the top addresses by blocked requests, with the
  host and path each was trying to reach and the rule that blocked it.
- **Source addresses** with country, network owner (with `--asn-csv`, the free
  MaxMind GeoLite2-ASN CSV files) and pattern: burst, low-and-slow or probe.
- **Distributed campaigns**: one JA4/JA3 or User-Agent fingerprint across many
  addresses, each sending only a few requests.
- User agents, paths requested and WAF labels.

Options: `--host REGEX` and `--since`/`--until` narrow the report to one
portal or incident; `--login-re` sets which paths count as login requests;
`--csv` writes one row per address; `--top` sets rows per table.

## ALB access logs

Point the tool at the ALB's access log files (the `.log.gz` files under
`AWSLogs/<account-id>/elasticloadbalancing/<region>/YYYY/MM/DD/` in the
bucket set in the load balancer's attributes); the format is detected line
by line:

```bash
python3 waf_postmortem.py path/to/alb-logs --out alb-postmortem.md
```

ALB logs have no WAF rule names, countries or TLS fingerprints, so those
parts of the report are blank or generic. They add three things WAF logs
cannot show:

- **Portal responses to login attempts**: the status code the portal
  returned. Failed and successful logins usually get different codes, so the
  report lists addresses where a few attempts got a different response from
  the rest: candidates for a successful login, to check in the portal's logs.
- **WAF coverage**: requests the WAF never evaluated (no WAF attached to that
  load balancer at the time) and requests let through because the WAF failed.
- History from before WAF logging was turned on, if ALB logging was on.

Run WAF logs and ALB logs separately: each request appears in both, and the
report warns if it sees both kinds in one run.

To find whether ALB access logging is on and where it goes:

```bash
aws elbv2 describe-load-balancer-attributes --region us-west-2 --load-balancer-arn <ALB_ARN>
```

Look for `access_logs.s3.enabled`, `access_logs.s3.bucket` and
`access_logs.s3.prefix`.

WAF logs do not contain request bodies, so the usernames and passwords tried,
and whether any login succeeded, are only visible in the portal's own logs.
If the WAF logging filter keeps only blocked requests, the report says so: it
then cannot show what got through.
