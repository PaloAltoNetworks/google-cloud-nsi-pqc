#!/usr/bin/env python3
"""XML / JSON helper for the PQC lab scripts (PAN-OS XML API responses on stdin).

Usage: python3 xmlhelper.py <cmd> [args...] < response
  verge A B              -> yes if version A >= version B (no stdin)
  status                 -> response status attribute
  msg                    -> concatenated <line>/<msg> text
  text TAG               -> text of the first TAG
  fields TAG...          -> space-separated texts ("-" when missing)
  job                    -> <job> id of an async request
  jobinfo                -> "<status> <result> <progress>" + detail lines
  lastcommit             -> "<id> <type> <status> <result> <details>" of the newest commit
  busy                   -> running jobs "type:id ..."
  licenses               -> active licence features, one per line
  latest                 -> "<latest> <downloaded> <current>" of an upgrade check
  certs DIR              -> "name keystate" lines; writes DIR/cur-<name>.pem
  sslnames               -> forward-trust / forward-untrust names in ssl-decrypt
  sslwired T U ROOT      -> yes if ssl-decrypt uses T / U and trusts ROOT
  bundle DIR             -> writes the decryption bundle (terraform output JSON) to DIR
  map                    -> {"k":"v"} JSON -> sorted "k v" lines
  get KEY                -> value of KEY in a JSON object
"""
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

cmd, args = sys.argv[1], sys.argv[2:]


def ver(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def write(d, n, t):
    fd = os.open(os.path.join(d, n), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write((t or "").strip() + "\n")


if cmd == "verge":
    print("yes" if ver(args[0]) >= ver(args[1]) else "no")
    sys.exit()

data = sys.stdin.read()

# ---------------------------------------------------------------- JSON commands
if cmd in ("bundle", "map", "get"):
    try:
        j = json.loads(data or "null")
    except Exception:
        j = None
    if cmd == "bundle":
        if not j:
            print("none")
            sys.exit()
        d = args[0]
        write(d, "root.pem", j["root_ca_pem"])
        write(d, "trust.crt", j["forward_trust_cert_pem"])
        write(d, "trust.key", j["forward_trust_key_pem"])
        write(d, "untrust.crt", j["forward_untrust_cert_pem"])
        write(d, "untrust.key", j["forward_untrust_key_pem"])
        print("ok")
    elif cmd == "map":
        for k in sorted((j or {}).keys()):
            print(k, j[k])
    elif cmd == "get":
        v = (j or {}).get(args[0], "")
        print(v if v is not None else "")
    sys.exit()

# ---------------------------------------------------------------- XML commands
try:
    r = ET.fromstring(data)
except Exception:
    print("parse-error" if cmd == "status" else "")
    sys.exit()


def jobs():
    return [j for j in r.iter("job") if j.find("id") is not None]


def txt(e):
    return "".join(e.itertext()).strip() if e is not None else ""


if cmd == "status":
    print(r.get("status") or "?")
elif cmd == "msg":
    out = [txt(e) for e in r.iter() if e.tag in ("line", "msg") and txt(e)]
    print(" | ".join(dict.fromkeys(out))[:700])
elif cmd == "text":
    print(txt(r.find(".//" + args[0])))
elif cmd == "fields":
    print(" ".join((txt(r.find(".//" + a)) or "-") for a in args))
elif cmd == "job":
    print((r.findtext(".//job") or "").strip())
elif cmd == "jobinfo":
    js = jobs()
    if not js:
        print("? ? ?")
        sys.exit()
    j = js[0]
    print("%s %s %s" % (j.findtext("status") or "?", j.findtext("result") or "?", j.findtext("progress") or "?"))
    for line in j.iter("line"):
        t = txt(line)
        if t:
            print("    " + t[:300])
elif cmd == "lastcommit":
    js = [j for j in jobs() if j.findtext("type") in ("Commit", "AutoCom", "Commit-All")]
    if not js:
        print("none")
        sys.exit()
    j = max(js, key=lambda j: int(j.findtext("id") or 0))
    det = " ".join(txt(line) for line in j.iter("line"))
    print("%s %s %s %s %s" % (j.findtext("id"), j.findtext("type"), j.findtext("status"), j.findtext("result"), det[:600]))
elif cmd == "busy":
    print(" ".join("%s:%s" % (j.findtext("type"), j.findtext("id")) for j in jobs() if j.findtext("status") != "FIN"))
elif cmd == "licenses":
    for e in r.iter("entry"):
        f = e.findtext("feature")
        if f and e.findtext("expired") != "yes":
            print(f)
elif cmd == "latest":
    es = [e for e in r.iter("entry") if e.findtext("version")]
    if not es:
        print("none none none")
        sys.exit()
    b = max(es, key=lambda e: ver(e.findtext("version")))
    cur = [e.findtext("version") for e in es if e.findtext("current") == "yes"]
    print(b.findtext("version"), b.findtext("downloaded") or "no", cur[0] if cur else "none")
elif cmd == "certs":
    for e in r.iter("entry"):
        if e.find("public-key") is None:
            continue
        n = e.get("name")
        pk = e.find("private-key")
        st = "none" if pk is None else ("plain" if "BEGIN" in (pk.text or "") else "encrypted")
        write(args[0], "cur-" + re.sub(r"[^A-Za-z0-9_.-]", "_", n) + ".pem", e.findtext("public-key"))
        print(n, st)
elif cmd in ("sslnames", "sslwired"):
    s = r.find(".//ssl-decrypt")

    def nm(p):
        if s is None:
            return "-"
        for alg in ("rsa", "ecdsa"):
            t = (s.findtext(p + "/" + alg) or "").strip()
            if t:
                return t
        return "-"

    ft, fu = nm("forward-trust-certificate"), nm("forward-untrust-certificate")
    if cmd == "sslnames":
        print(ft, fu)
    else:
        roots = [txt(m) for m in s.findall("trusted-root-CA/member")] if s is not None else []
        print("yes" if ft == args[0] and fu == args[1] and args[2] in roots else "no")
