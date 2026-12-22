#!/usr/bin/env python3
"""Offline check of the add-on's index-time routing and search-time EXTRACT / REPORT regexes.

Usage:  python3 scripts/check_regex.py [-v] [sample files ...]

1. Applies the regexes to every event in samples/*.log. Each must get a host and fields.
2. Rewrites every event into the shapes other collection paths produce (direct, ISO 8601,
   RFC 5424, header removed by SC4S ...). Sourcetype, host and fields must stay the same.
3. Fixed cases for header formats that cannot be derived from the samples.
4. Cross-checks the CEF event catalog, eventtypes.conf and tags.conf.

Approximation of Splunk behaviour (PCRE vs Python re); it does not evaluate
INGEST_EVALs, EVALs, FIELDALIASes or lookups. Always confirm in Splunk.
"""
import configparser, csv, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TA = ROOT / "TA-unifi_security"

def load(conf):
    cp = configparser.RawConfigParser(strict=False, interpolation=None, delimiters=("=",), comment_prefixes=("#",))
    cp.optionxform = str
    cp.read(TA / "default" / conf)
    return cp

def py(rx):  # PCRE named groups -> Python
    return re.compile(re.sub(r"\(\?<(?![=!])", "(?P<", rx))

props, transforms = load("props.conf"), load("transforms.conf")
ENTRY = "ubiquiti:unifi"

def names(value):
    return [n.strip() for n in value.split(",") if n.strip()]

def route(raw):
    host, st = None, ENTRY
    for key in sorted(k for k in props[ENTRY] if k.startswith("TRANSFORMS-")):
        for name in names(props[ENTRY][key]):
            t = transforms[name]
            if "REGEX" not in t:  # INGEST_EVAL transforms are not simulated
                continue
            m = py(t["REGEX"]).search(raw)
            if not m:
                continue
            val = m.expand(t["FORMAT"].replace("$1", r"\1")).split("::", 1)[1]
            if t["DEST_KEY"] == "MetaData:Host":
                host = val
            else:
                st = val
    return host, st

def fields(raw, st):
    out = {}
    if st not in props:
        return out
    for k, v in props[st].items():
        if k.startswith("EXTRACT-"):
            m = py(v).search(raw)
            if m:
                out.update({a: b for a, b in m.groupdict().items() if b not in (None, "")})
        elif k.startswith("REPORT-"):
            for name in names(v):
                t = transforms[name]
                rx, fmt = py(t["REGEX"]), t["FORMAT"]
                if fmt == "$1::$2":
                    out.update({m.group(1): m.group(2) for m in rx.finditer(raw)})
                else:
                    m = rx.search(raw)
                    if m:
                        for pair in fmt.split():
                            f, g = pair.split("::")
                            out[f] = m.group(int(g[1:]))
    return out

errors = []
verbose = "-v" in sys.argv
args = [a for a in sys.argv[1:] if a != "-v"]
files = [pathlib.Path(a) for a in args] or sorted((ROOT / "samples").glob("*.log"))

# ---- 1 + 2: samples, and the same samples in every transport shape
BSD = r"[A-Z][a-z]{2}\s+\d{1,2} [\d:]{8}"
HEADER = re.compile(rf"^{BSD} \S+ (?P<ts>{BSD}) (?P<host>\S+) (?P<body>.*)$")
ISO = "2026-10-27T22:26:42.925-04:00"

def shapes(ts, host, body):
    yield "direct", f"{ts} {host} {body}", host
    yield "direct + PRI", f"<30>{ts} {host} {body}", host
    yield "relay + PRI", f"<30>{ts} 192.168.1.5 {ts} {host} {body}", host
    yield "year in header", f"{ts.replace(' ', ' ', 1)[:6]} 2026 {ts[7:]} {host} {body}", host
    yield "ISO 8601", f"{ISO} {host} {body}", host
    yield "BSD + ISO 8601", f"<30>{ts} 2026-10-28T02:26:42.925Z {host} {body}", host
    yield "ISO relay + BSD", f"{ISO} loghost {ts} {host} {body}", host
    yield "SC4S (no header)", body, None
    yield "RFC 5424", f"<30>1 2026-10-28T02:26:42.925Z {host} - - - - {body}", host
    yield "RFC 5424, no PRI", f"1 {ISO} {host} - - - - {body}", host
    yield "UDP input + RFC 5424", f"{ts} 192.168.1.5 1 2026-10-28T02:26:42.925Z {host} - - - - {body}", host
    if body.startswith("CEF:"):
        yield "SC4S UniFi OS", f"2026-10-28T02:{body}", None
        yield "tagged", f"{ts} {host} unifi: {body}", host
        yield "UniFi Protect header", f"{ts} {host} Machine Pro {body}", host
        return
    m = re.match(r"(?P<tag>[A-Za-z][\w-]* )?(?P<proc>[\w./-]+)\[(?P<pid>\d+)\]: (?P<msg>.*)$", body)
    if m:  # gateway "DreamMachinePro sudo[123]: msg": relay split it into APP-NAME and PROCID
        yield "RFC 5424, app + pid", f"<30>1 {ISO} {host} {m['proc']} {m['pid']} - - {m['msg']}", host
        yield "RFC 5424, tag as app", f"<30>1 {ISO} {host} {(m['tag'] or 'unifi ').strip()} - - - {m['proc']}[{m['pid']}]: {m['msg']}", host
    m = re.match(r"([0-9a-f]{12},\S+): (.*)$", body)
    if m:  # AP / switch prefix as APP-NAME
        yield "RFC 5424, device as app", f"<30>1 {ISO} {host} {m[1]} - - - {m[2]}", host

# Fields that describe the header itself may differ between shapes.
IGNORE = {"unifi_hostname", "unifi_device_tag"}
n_events = n_shapes = 0
seen_ids = set()
for path in files:
    print(f"== {path.name}")
    for i, raw in enumerate(l for l in path.read_text().splitlines() if l.strip()):
        n_events += 1
        host, st = route(raw)
        f = fields(raw, st)
        if not host or not f:
            errors.append(f"{path.name}[{i}]: no host or no fields")
        if "cef_signature_id" in f:
            seen_ids.add((f["cef_product"], f["cef_signature_id"]))
        keys = ", ".join(f"{k}={str(v)[:30]}" for k, v in list(f.items())[: 60 if verbose else 8])
        print(f"[{i:02}] host={host!s:<14} st={st:<22} {len(f):>2} fields  {keys}")
        h = HEADER.match(raw)
        if not h:
            continue
        want = {k: v for k, v in f.items() if k not in IGNORE}
        for label, new, want_host in shapes(h["ts"], h["host"], h["body"]):
            n_shapes += 1
            got_host, got_st = route(new)
            got = {k: v for k, v in fields(new, got_st).items() if k not in IGNORE}
            where = f"{path.name}[{i}] as {label}"
            if got_st != st:
                errors.append(f"{where}: sourcetype {got_st}, expected {st}")
            if got_host != want_host:
                errors.append(f"{where}: host {got_host}, expected {want_host}")
            if got != want:
                diff = {k: (want.get(k), got.get(k)) for k in want.keys() | got.keys() if want.get(k) != got.get(k)}
                errors.append(f"{where}: fields differ (expected, got) {diff}")

# ---- 3: fixed cases: raw, sourcetype, host (None = keep the input's host), some fields
CASES = [
    ("<30>Nov 10 11:49:46 U7PG2,aabbccddee0b,v4.0.66.10832: logread[5495]: Logread connected to 192.0.2.9:514",
     "ubiquiti:unifi:ap", "U7PG2", {"device_model": "U7PG2", "device_firmware": "4.0.66.10832", "process": "logread"}),
    ("U7PG2,aabbccddee0b,v4.0.66.10832: logread[5495]: Logread connected to 192.0.2.9:514",
     "ubiquiti:unifi:ap", None, {"device_mac_raw": "aabbccddee0b", "pid": "5495"}),
    ("aabbccddee0b,v4.0.66.10832: logread[5495]: Logread connected to 192.0.2.9:514",
     "ubiquiti:unifi:ap", None, {"device_mac_raw": "aabbccddee0b", "process": "logread"}),
    ("<27>Nov  8 17:28:43 US8P60,aabbccddee0c,v4.0.66.10832 switch: DOT1S: dot1sBpduReceive(): Discarding the BPDU",
     "ubiquiti:unifi:switch", "US8P60", {"device_model": "US8P60", "switch_subsystem": "DOT1S"}),
    ("<27>Nov  8 17:28:43 core-sw,aabbccddee0c,v4.0.66.10832 switch: TRAPMGR: Cold Start: Unit: 0",
     "ubiquiti:unifi:switch", "core-sw", {"switch_subsystem": "TRAPMGR"}),
    ("Oct 27 22:26:42 192.168.1.10 aabbccddee0a,USG-3P-4.4.57: mcad[2020]: mca-monitor", "ubiquiti:unifi", "192.168.1.10", {}),
    ("<13>1 2026-10-28T02:26:42Z - - - - - CEF:0|Ubiquiti|UniFi OS|6.1.11|1|Test Syslog|1|msg=test",
     "ubiquiti:unifi:cef", None, {"cef_signature_id": "1"}),
    ("Oct 27 22:26:42 CEF: 0|Ubiquiti|UniFi OS|6.1.11|1|Test Syslog|1|msg=test", "ubiquiti:unifi:cef", None, {"cef_name": "Test Syslog"}),
    ("Oct 27 22:26:42 unifi kernel: [WAN_IN-3001-R]IN=eth0 OUT=eth1 MAC= SRC=2001:db8::5 DST=2001:db8::9 LEN=60 PROTO=TCP SPT=1 DPT=2",
     "ubiquiti:unifi", "unifi", {"fw_rule": "WAN_IN-3001-R", "fw_SRC": "2001:db8::5"}),
    ("Oct 27 22:26:42 host1 app[1]: CEF:0|OtherVendor|Product|1|1|x|1|msg=test", "ubiquiti:unifi", "host1", {}),
]
for raw, want_st, want_host, want in CASES:
    host, st = route(raw)
    got = fields(raw, st)
    bad = {k: (v, got.get(k)) for k, v in want.items() if got.get(k) != v}
    if (st, host) != (want_st, want_host) or bad:
        errors.append(f"case {raw[:60]!r}: got {st} host={host}, expected {want_st} host={want_host}; fields (expected, got) {bad}")

# ---- 4: catalog <-> eventtypes <-> tags
catalog = {}
for r in csv.DictReader((TA / "lookups" / "unifi_cef_event_catalog.csv").open()):
    key = (r["cef_product"], r["cef_signature_id"])
    if key in catalog:
        errors.append(f"catalog: duplicate {key}")
    catalog[key] = r
errors += [f"catalog: sample event {k} is missing" for k in sorted(seen_ids - catalog.keys())]
eventtypes, tags = load("eventtypes.conf"), load("tags.conf")
MODEL_TAGS = {"Intrusion_Detection": {"ids", "attack"}, "Network_Traffic": {"network", "communicate"},
              "Network_Sessions": {"network", "session"}, "Authentication": {"authentication"}, "Change": {"change"}}
id_tags = {}
for et in eventtypes.sections():
    search = eventtypes[et]["search"]
    tag_stanza = f"eventtype={et}"
    et_tags = {t for t, v in tags[tag_stanza].items() if v == "enabled"} if tag_stanza in tags else set()
    for product, one, many in re.findall(r'cef_product="([^"]+)" cef_signature_id(?:=(\d+)| IN \(([^)]+)\))', search):
        for sid in [one] if one else [x.strip() for x in many.split(",")]:
            if (product, sid) not in catalog:
                errors.append(f"eventtype {et}: {product} {sid} is not in the catalog")
            id_tags.setdefault((product, sid), set()).update(et_tags)
for key, r in catalog.items():
    have, want = id_tags.get(key, set()), MODEL_TAGS.get(r["cim_datamodel"], set())
    if not want <= have or (have and not want):
        errors.append(f"catalog: {key} cim_datamodel={r['cim_datamodel'] or '-'} but its eventtypes carry tags {sorted(have)}")
for stanza in tags.sections():
    if stanza.split("=", 1)[1] not in eventtypes:
        errors.append(f"tags: {stanza} has no eventtype")

print(f"\n{n_events} sample events, {n_shapes} transport variants, {len(CASES)} fixed cases, {len(catalog)} catalog entries")
for e in errors[:40]:
    print("FAIL", e)
print(f"{len(errors)} error(s)")
sys.exit(1 if errors else 0)
