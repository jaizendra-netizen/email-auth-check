"""Check SPF, DKIM, DMARC and MX records of a sending domain (DNS over HTTPS, stdlib only)."""
import json, re, urllib.parse, urllib.request

__version__ = "0.1.0"
GLOSSARY = {
    "spf": "https://www.onegtmlab.dev/glossary/spf-record",
    "dkim": "https://www.onegtmlab.dev/glossary/dkim",
    "dmarc": "https://www.onegtmlab.dev/glossary/dmarc",
    "mx": "https://www.onegtmlab.dev/glossary/mx-record",
}
DOH = "https://cloudflare-dns.com/dns-query"


def doh_txt(name, rtype="TXT", timeout=10):
    """Resolve `name` over DNS-over-HTTPS. Returns a list of record strings (TXT quotes removed)."""
    url = DOH + "?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json", "User-Agent": "email-auth-check/" + __version__})
    data = json.load(urllib.request.urlopen(req, timeout=timeout))
    out = []
    for a in data.get("Answer", []) or []:
        v = a.get("data", "")
        if rtype == "TXT":
            v = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', v)) or v.strip('"')
        out.append(v)
    return out


def parse_spf(records):
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    res = {"found": bool(spf), "record": spf[0] if spf else None, "issues": [], "lookups": 0, "all": None}
    if not spf:
        res["issues"].append("no SPF record (v=spf1) published")
        return res
    if len(spf) > 1:
        res["issues"].append("more than one SPF record: receivers treat this as a permanent error")
    terms = spf[0].split()[1:]
    for t in terms:
        tt = t.lstrip("+-~?").lower()
        if tt.split(":")[0].split("=")[0] in ("include", "a", "mx", "ptr", "exists", "redirect"):
            res["lookups"] += 1
        if tt == "all":
            res["all"] = t
    if res["lookups"] > 10:
        res["issues"].append("%d DNS-lookup terms in this record; SPF allows at most 10" % res["lookups"])
    if res["all"] is None and not any(t.lower().startswith("redirect=") for t in terms):
        res["issues"].append("no 'all' mechanism at the end")
    elif res["all"] and res["all"].startswith("+"):
        res["issues"].append("'+all' authorises every server on the internet")
    elif res["all"] == "all":
        res["issues"].append("bare 'all' means +all, which authorises every server")
    if any(t.lower().lstrip("+-~?") == "ptr" or t.lower().startswith("ptr:") for t in terms):
        res["issues"].append("'ptr' is deprecated")
    return res


def _tags(record):
    out = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def parse_dmarc(records):
    d = [r for r in records if r.lower().replace(" ", "").startswith("v=dmarc1")]
    res = {"found": bool(d), "record": d[0] if d else None, "policy": None, "issues": []}
    if not d:
        res["issues"].append("no DMARC record at _dmarc.<domain>")
        return res
    tags = _tags(d[0])
    res["policy"] = tags.get("p", "").lower() or None
    res["rua"] = tags.get("rua")
    res["pct"] = tags.get("pct")
    if res["policy"] not in ("none", "quarantine", "reject"):
        res["issues"].append("missing or invalid p= policy")
    elif res["policy"] == "none":
        res["issues"].append("p=none only monitors; nothing is quarantined or rejected")
    if not tags.get("rua"):
        res["issues"].append("no rua= address, so no aggregate reports")
    if tags.get("pct") not in (None, "100"):
        res["issues"].append("pct=%s applies the policy to only part of the mail" % tags.get("pct"))
    return res


def parse_dkim(records):
    d = [r for r in records if "p=" in r.replace(" ", "").lower() or r.lower().replace(" ", "").startswith("v=dkim1")]
    res = {"found": bool(d), "record": d[0] if d else None, "issues": []}
    if not d:
        res["issues"].append("no DKIM key at this selector")
        return res
    tags = _tags(d[0])
    if not tags.get("p"):
        res["issues"].append("empty p= means this key has been revoked")
    if tags.get("k", "rsa").lower() == "rsa" and tags.get("p") and len(tags["p"]) < 200:
        res["issues"].append("RSA key looks shorter than 1024 bits")
    return res


def parse_mx(records):
    mx = []
    for r in records:
        bits = r.split()
        if len(bits) == 2 and bits[0].isdigit():
            mx.append((int(bits[0]), bits[1].rstrip(".").lower()))
    mx.sort()
    res = {"found": bool(mx), "hosts": mx, "issues": []}
    if not mx:
        res["issues"].append("no MX record: the domain cannot receive mail")
    return res


def check(domain, selectors=(), resolver=doh_txt):
    domain = domain.strip().lower().rstrip(".")
    out = {
        "domain": domain,
        "spf": parse_spf(resolver(domain, "TXT")),
        "dmarc": parse_dmarc(resolver("_dmarc." + domain, "TXT")),
        "mx": parse_mx(resolver(domain, "MX")),
        "dkim": {},
    }
    for s in selectors:
        out["dkim"][s] = parse_dkim(resolver("%s._domainkey.%s" % (s, domain), "TXT"))
    return out
