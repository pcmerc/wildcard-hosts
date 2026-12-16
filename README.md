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
- `--ip ADDR` adds an address to probe, for example an origin behind a CDN.

`--doh URL` selects the DNS-over-HTTPS JSON endpoint; if it is unreachable,
A/AAAA lookups fall back to the system resolver. `--skip crtsh,wayback,...`
turns sources off.
