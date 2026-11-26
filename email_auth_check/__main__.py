import argparse, json, sys
from . import check, GLOSSARY


def render(r):
    lines = ["Domain: " + r["domain"], ""]
    def sec(name, key, ok, detail, issues):
        lines.append("%s  [%s]  what it is: %s" % (name, "OK" if ok and not issues else ("WARN" if ok else "MISSING"), GLOSSARY[key]))
        if detail: lines.append("  " + detail)
        for i in issues: lines.append("  - " + i)
        lines.append("")
    sec("SPF", "spf", r["spf"]["found"], r["spf"]["record"], r["spf"]["issues"])
    for s, d in r["dkim"].items():
        sec("DKIM (%s)" % s, "dkim", d["found"], (d["record"] or "")[:100], d["issues"])
    if not r["dkim"]:
        lines.append("DKIM  [not checked]  pass --selector (e.g. google, selector1, k1) to test a key. What it is: " + GLOSSARY["dkim"] + "\n")
    sec("DMARC", "dmarc", r["dmarc"]["found"], r["dmarc"]["record"], r["dmarc"]["issues"])
    sec("MX", "mx", r["mx"]["found"], ", ".join("%d %s" % h for h in r["mx"]["hosts"]), r["mx"]["issues"])
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(prog="email-auth-check", description="Check SPF, DKIM, DMARC and MX for a sending domain.")
    p.add_argument("domain")
    p.add_argument("--selector", "-s", action="append", default=[], help="DKIM selector to test (repeatable)")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    r = check(a.domain, a.selector)
    print(json.dumps(r, indent=1) if a.json else render(r))
    bad = not (r["spf"]["found"] and r["dmarc"]["found"])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
