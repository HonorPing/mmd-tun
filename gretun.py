#!/usr/bin/env python3
"""gretun - GRE + x-ui tunnel manager (Iran <-> foreign relays)."""
import base64, contextlib, hashlib, hmac, http.server, io, ipaddress, json, os, re
import secrets, shutil, socket, sqlite3, ssl, subprocess, sys, tempfile, threading, time
import urllib.parse, urllib.request

VERSION = "1.7.0"
UPDATE_URL = "https://raw.githubusercontent.com/HonorPing/mmd-tun/main/gretun.py"  # raw GitHub URL of this file

env = os.environ.get
CONF_DIR = env("GT_CONF", "/etc/gretun")
CONF = CONF_DIR + "/config.json"
BIN = "/usr/local/bin/gretun"
XUI_DB = env("GT_DB", "/etc/x-ui/x-ui.db")
XUI_DIR = env("GT_XUI", "/usr/local/x-ui")
SERVICE = """[Unit]
Description=gretun GRE tunnels
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 /usr/local/bin/gretun up
[Install]
WantedBy=multi-user.target
"""


def sh(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, "", cmd[0] + " not found")


def must(*cmd):
    r = sh(*cmd)
    if r.returncode:
        raise RuntimeError(" ".join(cmd) + ": " + r.stderr.strip())
    return r.stdout


def load():
    try:
        with open(CONF) as f:
            cfg = json.load(f)
    except FileNotFoundError:
        return {}
    return read_setup(cfg) if cfg.get("mode") == "view" else cfg


def save(cfg):
    os.makedirs(CONF_DIR, exist_ok=True)
    fd = os.open(CONF + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(CONF + ".tmp", CONF)


def encode(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode()


def decode(code):
    return json.loads(base64.urlsafe_b64decode(code.strip()))


class Back(Exception):
    """Empty answer: go back to the menu."""


def ask(prompt, default="", optional=False):
    v = input(f"{prompt}{f' [{default}]' if default else ''}: ").strip() or default
    if not v and not optional:
        raise Back
    if v.startswith("{"):
        while v.count("{") > v.count("}"):
            v += input()
    return v


def ask_ip(prompt, optional=False):
    while True:
        v = ask(prompt + (" (Enter to skip)" if optional else " (Enter = menu)"),
                optional=optional)
        if not v:
            return ""
        p = v.split(".")
        if len(p) == 4 and all(x.isdigit() and int(x) < 256 for x in p):
            return v
        print("Invalid IPv4 address.")


# ---------- addressing ----------
def vip(j):
    return f"10.200.0.{j}"


def link_ips(j, i):
    base = (i - 1) * 4
    return f"10.77.{j}.{base + 1}", f"10.77.{j}.{base + 2}"  # iran, foreign


def tunnels(cfg):
    """(device, remote public ip, local tunnel ip, key, route)"""
    if cfg.get("mode") == "view":  # hand-made tunnels are never touched, only gretun's own
        return [(f"gt{p['id']}i1", p["ip"], link_ips(p["id"], 1)[0], p["id"] * 10 + 1,
                 vip(p["id"])) for p in cfg.get("own", [])]
    if cfg.get("role") == "iran":
        i = cfg["index"]
        return [(f"gt{p['id']}i{i}", p["ip"], link_ips(p["id"], i)[0],
                 p["id"] * 10 + i, vip(p["id"])) for p in cfg["peers"]]
    j = cfg["id"]
    return [(f"gt{j}i{i}", ip, link_ips(j, i)[1], j * 10 + i, None)
            for i, ip in enumerate(cfg["irans"], 1) if ip]


# ---------- tunnels ----------
def allow(*rule):
    if sh("iptables", "-C", "INPUT", *rule, "-j", "ACCEPT").returncode:
        sh("iptables", "-I", "INPUT", *rule, "-j", "ACCEPT")


def up(cfg=None):
    cfg = cfg or load()
    sh("modprobe", "ip_gre")
    for dev, remote, addr, key, route in tunnels(cfg):
        m = re.search(r"src (\S+)", must("ip", "-4", "route", "get", remote))
        sh("ip", "link", "del", dev)
        must("ip", "tunnel", "add", dev, "mode", "gre", "local", m.group(1),
             "remote", remote, "key", str(key), "ttl", "255")
        must("ip", "link", "set", dev, "mtu", "1390", "up")
        must("ip", "addr", "add", addr + "/30", "dev", dev)
        if route:
            must("ip", "route", "replace", route + "/32", "dev", dev)
        sh("sysctl", "-w", f"net.ipv4.conf.{dev}.rp_filter=0")
        allow("-p", "gre", "-s", remote)
        allow("-i", dev)
    if cfg.get("role") == "foreign":
        sh("ip", "addr", "replace", vip(cfg["id"]) + "/32", "dev", "lo")


def install(cfg):
    save(cfg)
    src = os.path.abspath(__file__)
    if src != BIN:
        shutil.copy(src, BIN)
        os.chmod(BIN, 0o755)
    with open("/etc/systemd/system/gretun.service", "w") as f:
        f.write(SERVICE)
    must("systemctl", "daemon-reload")
    must("systemctl", "enable", "gretun.service")
    up(cfg)


def ping(ip):
    return sh("ping", "-c", "2", "-W", "2", ip).returncode == 0


# ---------- x-ui ----------
def parse_json_outbound(text, address):
    """An x-ui / Xray outbound JSON; its server address is replaced by the tunnel IP."""
    try:
        o = json.loads(text)
        if o.get("protocol") != "vless":
            raise ValueError("The outbound JSON must have protocol vless")
        o = {k: o[k] for k in ("protocol", "settings", "streamSettings", "mux") if k in o}
        server = server_of(o)
        if not server.get("port"):
            raise ValueError("The outbound JSON has no port")
        server["address"] = address
    except (json.JSONDecodeError, KeyError, IndexError, TypeError, AttributeError):
        raise ValueError("Not a valid outbound JSON")
    return o


def parse_vless(link, address):
    if link.strip().startswith("{"):
        return parse_json_outbound(link, address)
    u = urllib.parse.urlsplit(link.strip())
    if u.scheme != "vless" or not u.username or not u.port:
        raise ValueError("Not a valid vless:// link")
    q = dict(urllib.parse.parse_qsl(u.query))
    net = q.get("type", "tcp")
    net = {"raw": "tcp", "splithttp": "xhttp"}.get(net, net)
    sec = q.get("security", "none")
    user = {"id": urllib.parse.unquote(u.username),
            "encryption": q.get("encryption", "none")}
    if q.get("flow"):
        user["flow"] = q["flow"]
    s = {"network": net, "security": sec}
    path, host = q.get("path", "/"), q.get("host", "")
    if net == "tcp" and q.get("headerType") == "http":
        s["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": path.split(","),
            "headers": {"Host": host.split(",")} if host else {}}}}
    elif net in ("ws", "httpupgrade"):
        s[net + "Settings"] = {"path": path, "host": host}
    elif net == "xhttp":
        s["xhttpSettings"] = {"path": path, "host": host,
                              "mode": q.get("mode", "auto")}
        if q.get("extra"):
            s["xhttpSettings"]["extra"] = json.loads(q["extra"])
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": q.get("serviceName", ""),
                             "multiMode": q.get("mode") == "multi"}
    elif net != "tcp":
        raise ValueError("Unsupported transport: " + net)
    sni, fp = q.get("sni", ""), q.get("fp", "chrome")
    if sec == "reality":
        s["realitySettings"] = {"serverName": sni, "fingerprint": fp,
                                "publicKey": q.get("pbk", ""),
                                "shortId": q.get("sid", ""),
                                "spiderX": q.get("spx", "/")}
    elif sec == "tls":
        s["tlsSettings"] = {"serverName": sni or host or u.hostname,
                            "fingerprint": fp}
        if q.get("alpn"):
            s["tlsSettings"]["alpn"] = q["alpn"].split(",")
    return {"protocol": "vless", "streamSettings": s,
            "settings": {"address": address, "port": u.port, **user}}


def outbound(p):
    """Outbound of a relay, from its vless link or from an imported x-ui outbound."""
    if not p.get("outbound"):
        return parse_vless(p["link"], vip(p["id"]))
    o = json.loads(json.dumps(p["outbound"]))
    st = o["settings"]
    (st["vnext"][0] if st.get("vnext") else st)["address"] = vip(p["id"])
    return o


def template(db):
    row = db.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()
    if row and row[0].strip():
        return json.loads(row[0]), True
    with open(XUI_DIR + "/bin/config.json") as f:  # running config
        t = json.load(f)
    t["inbounds"] = [x for x in t.get("inbounds", []) if x.get("tag") == "api"]
    return t, False


def build(cfg):
    outs = []
    for p in cfg["peers"]:
        if not has_out(p):
            continue
        o = outbound(p)
        o["tag"] = "gt-out-" + p["name"]
        outs.append(o)
    ins, rules, seen = [], [], set()
    for loc in cfg["locations"]:
        for port in loc["ports"]:
            if port in seen:
                raise ValueError(f"Port {port} is used by two inbounds")
            seen.add(port)
            tag = f"gt-in-{port}"
            network = cfg.get("net", {}).get(str(port), "tcp,udp")
            settings = {"rewriteAddress": loc["address"], "rewritePort": port,
                        "allowedNetwork": network, "address": loc["address"],
                        "port": port, "network": network, "portMap": {},
                        "followRedirect": False}
            ins.append({"remark": f"gt-{loc['name']}-{port}", "port": port,
                        "tag": tag, "settings": settings})
            rules.append({"type": "field", "inboundTag": [tag],
                          "outboundTag": "gt-out-" + loc["via"]})
    return ins, outs, rules


def xray_test(ins, outs, rules):
    exe = next((XUI_DIR + "/bin/" + n for n in os.listdir(XUI_DIR + "/bin")
                if n.startswith("xray-linux")), None)
    if not exe:
        return
    test = {"inbounds": [{"listen": "127.0.0.1", "port": x["port"], "tag": x["tag"],
                          "protocol": "tunnel", "settings": x["settings"]} for x in ins],
            "outbounds": outs, "routing": {"rules": rules}}
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        json.dump(test, f)
        f.flush()
        r = sh(exe, "run", "-test", "-c", f.name)
    if r.returncode:
        raise RuntimeError("Xray rejected the config:\n" + r.stdout + r.stderr)


def write_db(cfg, replace_ports=False):
    ins, outs, rules = build(cfg)
    db = sqlite3.connect(XUI_DB, timeout=20)
    try:
        cols = [r[1] for r in db.execute("PRAGMA table_info(inbounds)")]
        # inbounds adopted by Import stay as they are (name, counters, limits)
        have = {r[0]: r[1] for r in db.execute("SELECT tag, port FROM inbounds")}
        adopted = {int(k): v for k, v in cfg.get("adopted", {}).items() if have.get(v) == int(k)}
        mine = [x for x in ins if x["port"] in adopted]
        ins = [x for x in ins if x["port"] not in adopted]
        for x in mine:
            tag = adopted[x["port"]]
            st = json.loads(db.execute("SELECT settings FROM inbounds WHERE tag=?", (tag,)).fetchone()[0])
            address = x["settings"]["address"]
            if (st.get("rewriteAddress") or st.get("address")) != address:
                st["rewriteAddress" if "rewriteAddress" in st else "address"] = address
                db.execute("UPDATE inbounds SET settings=? WHERE tag=?", (json.dumps(st), tag))
            for rule in rules:
                if rule["inboundTag"] == [x["tag"]]:
                    rule["inboundTag"] = [tag]
        ports = [x["port"] for x in ins]
        marks = ",".join("?" * len(ports))
        clash = db.execute(
            f"SELECT id, port, remark FROM inbounds WHERE enable AND port IN ({marks}) "
            "AND COALESCE(tag,'') NOT LIKE 'gt-in-%'", ports).fetchall() if ports else []
        if clash and not replace_ports:
            return clash
        for row in clash:
            db.execute("UPDATE inbounds SET enable=0 WHERE id=?", (row[0],))
        old = {r[0]: r[1:] for r in db.execute(
            "SELECT tag, up, down FROM inbounds WHERE tag LIKE 'gt-in-%'")}
        db.execute("DELETE FROM inbounds WHERE tag LIKE 'gt-in-%'")
        for x in ins:
            up_, down = old.get(x["tag"], (0, 0))
            row = {"user_id": 1, "up": up_, "down": down, "total": 0,
                   "remark": x["remark"], "enable": 1, "expiry_time": 0,
                   "listen": "", "port": x["port"], "protocol": "tunnel",
                   "settings": json.dumps(x["settings"]), "stream_settings": "",
                   "tag": x["tag"], "sniffing": json.dumps({"enabled": False})}
            row = {k: v for k, v in row.items() if k in cols}
            db.execute(f"INSERT INTO inbounds ({','.join(row)}) VALUES "
                       f"({','.join('?' * len(row))})", list(row.values()))
        t, exists = template(db)
        t["outbounds"] = [o for o in t.get("outbounds", [])
                          if not o.get("tag", "").startswith("gt-out-")] + outs
        routing = t.setdefault("routing", {})
        keep = [r for r in routing.get("rules", [])
                if not r.get("outboundTag", "").startswith("gt-out-")]
        # go right before the old rules of the adopted inbounds, so block rules stay first
        tags = set(adopted.values())
        at = next((n for n, r in enumerate(keep) if tags & set(r.get("inboundTag") or [])), None)
        if at is None:
            at = 1 + max([n for n, r in enumerate(keep) if r.get("outboundTag") == "api"], default=-1)
        routing["rules"] = keep[:at] + rules + keep[at:]
        value = json.dumps(t, indent=2)
        if exists:
            db.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (value,))
        else:
            db.execute("DELETE FROM settings WHERE key='xrayTemplateConfig'")
            db.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (value,))
        db.commit()
    finally:
        db.close()
    return []


def apply(cfg, replace=False, interactive=True):
    if cfg.get("mode") == "view":
        apply_view(cfg)
        return []
    if not os.path.exists(XUI_DB):
        raise RuntimeError("x-ui database not found. Install 3x-ui (SQLite) first.")
    xray_test(*build(cfg))
    must("systemctl", "stop", "x-ui")
    try:
        backup = f"{XUI_DB}.gretun-{int(time.time())}"
        src, dst = sqlite3.connect(XUI_DB), sqlite3.connect(backup)
        src.backup(dst)
        src.close()
        dst.close()
        os.chmod(backup, 0o600)
        clash = write_db(cfg, replace_ports=replace)
        if clash and not interactive:
            return clash
        if clash:
            print("These inbounds already use your ports:")
            for _, port, remark in clash:
                print(f"  {port}  {remark}")
            if ask("Disable them and continue? (y/n)", "n") != "y":
                print("Nothing changed in x-ui.")
                return
            write_db(cfg, replace_ports=True)
        for loc in cfg["locations"]:
            for port in loc["ports"]:
                if "Status: active" in sh("ufw", "status").stdout:
                    sh("ufw", "allow", str(port))
        print("x-ui updated. Backup:", backup)
    finally:
        sh("systemctl", "start", "x-ui")


# ---------- import a hand-made setup ----------
def short_name(text, taken):
    base = re.sub(r"[^a-z0-9-]", "", text.lower())[:9] or "srv"
    name, n = base, 2
    while name in taken:
        name, n = f"{base}-{n}", n + 1
    return name


def gre_of(address):
    """(device, remote public ip, local public ip) of the GRE tunnel that reaches address"""
    m = re.search(r"\bdev (\S+)", sh("ip", "-4", "route", "get", address).stdout)
    if not m:
        return None
    t = re.search(r"gre/ip\s+remote (\S+)\s+local (\S+)", sh("ip", "tunnel", "show", m.group(1)).stdout)
    return (m.group(1), t.group(1), t.group(2)) if t else None


def gre_names():
    out = sh("ip", "tunnel", "show").stdout
    return {ip: dev.removeprefix("gre-") for dev, ip in
            re.findall(r"^(\S+?): gre/ip\s+remote (\d\S*)", out, re.M) if not re.match(r"gt\d", dev)}


def scan():
    """Read the tunnel inbounds, routing and relay outbounds of the current x-ui."""
    db = sqlite3.connect(f"file:{XUI_DB}?mode=ro", uri=True)
    try:
        t, _ = template(db)
        rows = db.execute("SELECT tag, port, settings FROM inbounds WHERE enable "
                          "AND protocol IN ('tunnel','dokodemo-door')").fetchall()
    finally:
        db.close()
    outs = {o.get("tag"): o for o in t.get("outbounds", []) if o.get("protocol") == "vless"}
    route = {}
    for rule in t.get("routing", {}).get("rules", []):
        for tag in rule.get("inboundTag") or []:
            route.setdefault(tag, rule.get("outboundTag"))
    peers, locations, net, skipped, local = {}, [], {}, [], ""
    adopted = {}
    names = gre_names()
    for tag, port, raw in rows:
        st, o = json.loads(raw), outs.get(route.get(tag))
        address = st.get("rewriteAddress") or st.get("address")
        if not o or not address or (st.get("rewritePort") or st.get("port")) != port:
            skipped.append(port)
            continue
        server = o["settings"]["vnext"][0] if o["settings"].get("vnext") else o["settings"]
        gre = gre_of(server["address"])
        if not gre:
            skipped.append(port)
            continue
        dev, remote, local = gre
        if o["tag"] not in peers:
            taken = [p["name"] for p in peers.values()]
            keep = {k: o[k] for k in ("protocol", "settings", "streamSettings", "mux") if k in o}
            peers[o["tag"]] = {"id": len(peers) + 1, "ip": remote, "link": "", "outbound": keep,
                               "name": short_name(dev.removeprefix("gre-"), taken),
                               "port": server["port"]}
        via = peers[o["tag"]]["name"]
        loc = next((l for l in locations if l["address"] == address and l["via"] == via), None)
        if not loc:
            loc = {"name": short_name(names.get(address, "srv" + address.split(".")[-1]),
                                      [l["name"] for l in locations]),
                   "address": address, "ports": [], "via": via}
            locations.append(loc)
        loc["ports"].append(port)
        adopted[str(port)] = tag
        net[str(port)] = st.get("allowedNetwork") or st.get("network") or "tcp"
    return local, list(peers.values()), locations, net, skipped, adopted


def listening(ip, port):
    with socket.socket() as s_:
        s_.settimeout(4)
        return s_.connect_ex((ip, port)) == 0


def import_existing(cfg):
    if not cfg.get("pending"):
        if cfg:
            return print("This server is already set up.")
        local, peers, locations, net, skipped, adopted = scan()
        if not peers:
            return print("Found no tunnel inbound routed to a VLESS outbound over GRE.")
        print("\nOutbounds:")
        for p in peers:
            print(f"  {p['name']:10} {p['ip']}  (VLESS port {p['port']})")
        print("Inbounds:")
        for l in locations:
            print("  " + describe(l))
        if skipped:
            print("Not imported (no route to an outbound):", skipped)
        if ask("Is this correct? (y/n)", "n") != "y":
            return
        cfg = {"role": "iran", "index": 1, "pending": True, "peers": peers,
               "locations": locations, "net": net, "adopted": adopted,
               "irans": [local, ask_ip("Second Iran IP", True)]}
    if "adopted" not in cfg:  # import started with an older version
        cfg["adopted"] = scan()[5]
    install(cfg)  # new tunnels next to the old ones; x-ui is not touched yet
    join_commands(cfg)
    ask("\nRun the commands above, then press Enter", optional=True)
    bad = [p["name"] for p in cfg["peers"]
           if not (ping(vip(p["id"])) and listening(vip(p["id"]), p["port"]))]
    if bad:
        return print(f"No connection through: {', '.join(bad)}. x-ui was not changed; "
                     "choose Import again to retry.")
    print("New tunnels work. Your inbounds stay as they are; only their route changes.")
    if ask("Switch x-ui to gretun now? (y/n)", "n") != "y":
        return
    apply(cfg, replace=True)
    del cfg["pending"]
    save(cfg)
    print("Done. The old tunnels and outbounds were left in place for rollback.")


# ---------- view a hand-made setup (read-only) ----------
def target(p):
    """Address to ping for a relay."""
    return p.get("addr") or vip(p["id"])


def read_setup(cfg):
    """Fill relays and locations from the live GRE tunnels and x-ui. Changes nothing."""
    peers, local = [], ""
    addrs = sh("ip", "-4", "-o", "addr", "show").stdout
    found = re.findall(r"^(\S+?): gre/ip\s+remote (\d\S*)\s+local (\S+)",
                       sh("ip", "tunnel", "show").stdout, re.M)
    for dev, remote, loc in found:
        m = re.search(rf"\b{re.escape(dev)}\s+inet (\S+)", addrs)
        if re.match(r"gt\d", dev) or not m:
            continue
        own = ipaddress.ip_interface(m.group(1))
        other = next((str(h) for h in own.network.hosts() if h != own.ip), str(own.ip))
        local = loc
        peers.append({"id": len(peers) + 1, "ip": remote, "dev": dev, "addr": other,
                      "name": short_name(dev.removeprefix("gre-"), [x["name"] for x in peers])})
    for p in cfg.get("own", []):  # outbounds added later through gretun
        peers.append({"id": p["id"], "ip": p["ip"], "name": p["name"],
                      "dev": f"gt{p['id']}i1", "addr": vip(p["id"])})
    locations = []
    if os.path.exists(XUI_DB):
        db = sqlite3.connect(f"file:{XUI_DB}?mode=ro", uri=True)
        try:
            t, _ = template(db)
            rows = db.execute("SELECT tag, port, settings FROM inbounds WHERE enable "
                              "AND protocol IN ('tunnel','dokodemo-door')").fetchall()
        finally:
            db.close()
        outs = {o.get("tag"): o for o in t.get("outbounds", []) if o.get("protocol") == "vless"}
        route = {}
        for rule in t.get("routing", {}).get("rules", []):
            for tag in rule.get("inboundTag") or []:
                route.setdefault(tag, rule.get("outboundTag"))
        names, labels = gre_names(), cfg.get("labels", {})
        for tag, port, raw in rows:
            st, o, via = json.loads(raw), outs.get(route.get(tag)), "direct"
            address = st.get("rewriteAddress") or st.get("address") or "?"
            if o:
                server = o["settings"]["vnext"][0] if o["settings"].get("vnext") else o["settings"]
                gre = gre_of(server["address"])
                via = next((p["name"] for p in peers if gre and p["dev"] == gre[0]), "direct")
            loc = next((l for l in locations if l["address"] == address and l["via"] == via), None)
            if not loc:
                label = labels.get(f"{address}|{via}") or names.get(address, "srv" + address.split(".")[-1])
                loc = {"name": short_name(label, [l["name"] for l in locations]),
                       "address": address, "ports": [], "via": via}
                locations.append(loc)
            loc["ports"].append(port)
    return dict(cfg, peers=peers, locations=locations,
                irans=cfg.get("irans") or [local, ""])


def server_of(o):
    st = o["settings"]
    return st["vnext"][0] if st.get("vnext") else st


def relay_outbound(t, peer):
    """Tag of the VLESS outbound that goes through this relay's tunnel (the used one first)."""
    used = {r.get("outboundTag") for r in t.get("routing", {}).get("rules", []) if r.get("inboundTag")}
    tags = [o["tag"] for o in t.get("outbounds", []) if o.get("protocol") == "vless"
            and (gre_of(server_of(o)["address"]) or [None])[0] == peer["dev"]]
    tags.sort(key=lambda x: x not in used)
    if not tags:
        raise ValueError(f"Outbound {peer['name']} has no VLESS link yet. Add its link first.")
    return tags[0]


def port_map(locations):
    return {port: (l["address"], l["via"]) for l in locations for port in l["ports"]}


def edit_db(change):
    """Stop x-ui, back up, run change(db, template), restore the backup if xray fails."""
    must("systemctl", "stop", "x-ui")
    backup = f"{XUI_DB}.gretun-{time.time_ns()}"
    ok = False
    try:
        src, dst = sqlite3.connect(XUI_DB), sqlite3.connect(backup)
        src.backup(dst)
        dst.close()
        os.chmod(backup, 0o600)
        try:
            t, exists = template(src)
            change(src, t)
            if not exists:
                src.execute("DELETE FROM settings WHERE key='xrayTemplateConfig'")
                src.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', '')")
            src.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'",
                        (json.dumps(t, indent=2),))
            src.commit()
            ok = True
        finally:
            src.close()
    finally:
        sh("systemctl", "start", "x-ui")
    if ok:
        time.sleep(4)
        if sh("pgrep", "-f", "xray-linux").returncode == 1:  # xray did not come up
            must("systemctl", "stop", "x-ui")
            for extra in ("-wal", "-shm"):
                if os.path.exists(XUI_DB + extra):
                    os.remove(XUI_DB + extra)
            shutil.copy(backup, XUI_DB)
            must("systemctl", "start", "x-ui")
            raise RuntimeError("Xray did not start, so the previous settings were restored.")
    print("x-ui updated. Backup:", backup)


def apply_view(cfg):
    """Change only the ports that differ from what x-ui has now."""
    live = read_setup(cfg)
    now, want = port_map(live["locations"]), port_map(cfg["locations"])
    cfg.setdefault("labels", {}).update({f"{l['address']}|{l['via']}": l["name"] for l in cfg["locations"]})
    save(cfg)
    if now == want:
        return
    peers = {p["name"]: p for p in live["peers"]}

    def change(db, t):
        cols = [r[1] for r in db.execute("PRAGMA table_info(inbounds)")]
        rules = t.setdefault("routing", {}).setdefault("rules", [])
        for port in set(now) - set(want):  # removed: disable, never delete
            db.execute("UPDATE inbounds SET enable=0 WHERE port=? AND protocol IN "
                       "('tunnel','dokodemo-door')", (port,))
        for port, (address, via) in want.items():
            if now.get(port) == (address, via):
                continue
            row = db.execute("SELECT tag, protocol, settings FROM inbounds WHERE port=?",
                             (port,)).fetchone()
            if row and row[1] not in ("tunnel", "dokodemo-door"):
                raise ValueError(f"Port {port} is used by a {row[1]} inbound")
            if row:
                tag, st = row[0], json.loads(row[2])
                st["rewriteAddress" if "rewriteAddress" in st else "address"] = address
                db.execute("UPDATE inbounds SET settings=?, enable=1 WHERE tag=?",
                           (json.dumps(st), tag))
            else:
                tag = f"in-{port}-tcp"
                st = {"rewriteAddress": address, "rewritePort": port, "portMap": {},
                      "allowedNetwork": "tcp,udp", "followRedirect": False}
                new = {"user_id": 1, "up": 0, "down": 0, "total": 0, "remark": f"gretun-{port}",
                       "enable": 1, "expiry_time": 0, "listen": "", "port": port,
                       "protocol": "tunnel", "settings": json.dumps(st), "stream_settings": "",
                       "tag": tag, "sniffing": json.dumps({"enabled": False})}
                new = {k: v for k, v in new.items() if k in cols}
                db.execute(f"INSERT INTO inbounds ({','.join(new)}) VALUES "
                           f"({','.join('?' * len(new))})", list(new.values()))
            if via == "direct":
                continue
            out = relay_outbound(t, peers[via])
            current = next((r for r in rules if tag in (r.get("inboundTag") or [])), None)
            if current and current.get("outboundTag") == out:
                continue
            for rule in list(rules):
                if tag in (rule.get("inboundTag") or []):
                    rule["inboundTag"].remove(tag)
                    if not rule["inboundTag"]:
                        rules.remove(rule)
            same = next((r for r in rules if r.get("outboundTag") == out and r.get("inboundTag")
                         and set(r) <= {"type", "inboundTag", "outboundTag"}), None)
            if same:
                same["inboundTag"].append(tag)
            else:
                rules.append({"type": "field", "inboundTag": [tag], "outboundTag": out})
        for port in want:
            if "Status: active" in sh("ufw", "status").stdout:
                sh("ufw", "allow", str(port))

    edit_db(change)


def add_outbound(cfg, name, link):
    """Add (or replace) gretun's own VLESS outbound for a hand-made tunnel."""
    peer = next(p for p in cfg["peers"] if p["name"] == name)
    o = dict(parse_vless(link, peer["addr"]), tag="out-" + name)

    def change(db, t):
        try:
            o["tag"] = relay_outbound(t, peer)
        except ValueError:
            pass
        outs = t.setdefault("outbounds", [])
        at = next((n for n, x in enumerate(outs) if x.get("tag") == o["tag"]), len(outs))
        outs[at:at + 1] = [o]

    edit_db(change)


def view_add_relay(cfg, name, ip, link):
    """A new foreign server on a hand-made setup: gretun tunnel + VLESS outbound."""
    if not re.fullmatch(r"[a-z0-9-]{1,12}", name) or name in [p["name"] for p in cfg["peers"]]:
        raise ValueError("Invalid or duplicate name")
    j = max([99] + [p["id"] for p in cfg.get("own", [])]) + 1
    if link:
        parse_vless(link, vip(j))
    cfg.setdefault("own", []).append({"id": j, "name": name, "ip": ip})
    install(cfg)
    cfg["peers"].append({"id": j, "name": name, "ip": ip, "dev": f"gt{j}i1", "addr": vip(j)})
    if link:
        add_outbound(cfg, name, link)


def view_second(cfg, other):
    """Join commands and import code that rebuild this hand-made setup on a second Iran."""
    cfg["irans"] = [cfg["irans"][0], other]
    save(cfg)
    db = sqlite3.connect(f"file:{XUI_DB}?mode=ro", uri=True)
    try:
        t, _ = template(db)
        inbounds = db.execute("SELECT port, settings FROM inbounds WHERE enable").fetchall()
    finally:
        db.close()
    peers, missing = [], []
    for p in cfg["peers"]:
        try:
            tag = relay_outbound(t, p)
        except ValueError:
            missing.append(p["name"])
            continue
        o = next(x for x in t["outbounds"] if x.get("tag") == tag)
        keep = {k: o[k] for k in ("protocol", "settings", "streamSettings", "mux") if k in o}
        peers.append({"id": p["id"], "name": p["name"], "ip": p["ip"], "link": "", "outbound": keep})
    names = [p["name"] for p in peers]
    locations = [l for l in cfg["locations"] if l["via"] in names]
    ports = {port for l in locations for port in l["ports"]}
    net = {}
    for port, raw in inbounds:
        st = json.loads(raw)
        if port in ports:
            net[str(port)] = st.get("allowedNetwork") or st.get("network") or "tcp"
    clone = {"role": "iran", "index": 2, "irans": cfg["irans"], "peers": peers,
             "locations": locations, "net": net}
    text = command_text(dict(cfg, peers=peers))
    skipped = [l["name"] for l in cfg["locations"] if l["via"] not in names]
    if missing or skipped:
        text += f"\n\nNot copied (no VLESS outbound): {', '.join(missing + skipped)}"
    return text + "\n\n--- Import code for the other Iran (SECRET) ---\n" + encode(clone)


def view_existing(cfg):
    for dev, *_ in tunnels(cfg) if cfg else []:  # unused tunnels from an unfinished import
        sh("ip", "link", "del", dev)
    new = read_setup({"role": "iran", "mode": "view", "index": 1})
    if not new["peers"]:
        return print("No GRE tunnel found on this server.")
    if not new["irans"][0]:
        return print("Could not detect this server's IP.")
    install(new)
    print("Done. Nothing was changed. Edits you make later change only what you edit.")


# ---------- speed test ----------
TEST_DOWN = "https://speed.cloudflare.com/__down?bytes=25000000"
TEST_UP = "https://speed.cloudflare.com/__up"
TEST_PING = "https://speed.cloudflare.com/__down?bytes=1"
speed = {"thread": None, "rows": [], "now": "", "error": ""}


def test_outbounds(cfg):
    """(name, outbound) for every relay that has a VLESS link."""
    found, t = [], None
    if cfg.get("mode") == "view":
        db = sqlite3.connect(f"file:{XUI_DB}?mode=ro", uri=True)
        try:
            t, _ = template(db)
        finally:
            db.close()
    for p in cfg["peers"]:
        try:
            if t is not None:
                tag = relay_outbound(t, p)
                o = next(x for x in t["outbounds"] if x.get("tag") == tag)
                o = {k: o[k] for k in ("protocol", "settings", "streamSettings") if k in o}
            else:
                o = outbound(p)
        except (ValueError, KeyError):
            continue
        found.append((p["name"], o))
    return found


def free_port():
    with socket.socket() as s_:
        s_.bind(("127.0.0.1", 0))
        return s_.getsockname()[1]


def transfer(port, url, fmt, data=None):
    cmd = ["curl", "-s", "-o", "/dev/null", "--max-time", "10", "-x", f"socks5h://127.0.0.1:{port}",
           "-w", fmt]
    if data:
        cmd += ["-H", "Expect:", "--data-binary", "@" + data]
    return sh(*cmd, url).stdout.split()


def run_speed(cfg):
    """Temporary xray with one local proxy per outbound. x-ui is not touched."""
    speed.update(rows=[], now="", error="")
    try:
        outs = test_outbounds(cfg)
        if not outs:
            raise ValueError("No outbound has a VLESS link yet")
        exe = next(XUI_DIR + "/bin/" + n for n in os.listdir(XUI_DIR + "/bin")
                   if n.startswith("xray-linux"))
        for name, o in outs:
            speed["now"] = name
            port = free_port()
            conf = {"log": {"loglevel": "none"},
                    "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                                  "settings": {}}],
                    "outbounds": [o]}
            with tempfile.NamedTemporaryFile("w", suffix=".json") as f, \
                    tempfile.NamedTemporaryFile() as blob:
                json.dump(conf, f)
                f.flush()
                blob.write(os.urandom(5_000_000))
                blob.flush()
                proc = subprocess.Popen([exe, "run", "-c", f.name],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    time.sleep(1.5)
                    ping_ = transfer(port, TEST_PING, "%{http_code} %{time_total}")
                    row = {"name": name, "ms": None, "down": 0, "up": 0}
                    if ping_ and ping_[0] == "200":
                        row["ms"] = round(float(ping_[1]) * 1000)
                        down = transfer(port, TEST_DOWN, "%{speed_download}")
                        up_ = transfer(port, TEST_UP, "%{speed_upload}", blob.name)
                        row["down"] = round(float(down[0]) * 8 / 1e6, 1) if down else 0
                        row["up"] = round(float(up_[0]) * 8 / 1e6, 1) if up_ else 0
                    speed["rows"].append(row)
                finally:
                    proc.kill()
                    proc.wait()
        speed["rows"].sort(key=lambda x: -x["down"])
    except Exception as e:
        speed["error"] = str(e) or "Speed test failed"
    speed["now"] = ""


def speed_state():
    th = speed["thread"]
    return {"running": bool(th and th.is_alive()), "now": speed["now"],
            "rows": speed["rows"], "error": speed["error"]}


def speed_menu(cfg):
    print("\nTesting each outbound (about 25 seconds each, uses up to ~30 MB each)...")
    run_speed(cfg)
    if speed["error"]:
        return print(paint(speed["error"], 31))
    rows = [f"{'Outbound':12}{'Download':>14}{'Upload':>14}{'Delay':>10}"]
    for n, x in enumerate(speed["rows"]):
        line = f"{x['name']:12}{str(x['down']) + ' Mbps':>14}{str(x['up']) + ' Mbps':>14}" \
               f"{'failed' if x['ms'] is None else str(x['ms']) + ' ms':>10}"
        rows.append(paint(line, 32) if n == 0 and x["down"] else line)
    box("Speed test (fastest first)", rows)
    best = speed["rows"][0]
    if best["down"]:
        print(f"Fastest outbound: {paint(best['name'], 32)}")
        slow = [l["name"] for l in cfg["locations"] if l["via"] != best["name"]]
        if slow:
            print("Inbounds using another outbound:", ", ".join(slow))
    print("Note: measured from Iran through each outbound to the internet, not to the target.")
    ask("Press Enter to go back", optional=True)


# ---------- set up a foreign server over SSH ----------
def ssh_run(host, port, user, password, command, data=b""):
    """Password login with OpenSSH's askpass; the password is never written to disk."""
    os.makedirs(CONF_DIR, exist_ok=True)
    askpass = CONF_DIR + "/askpass.sh"
    with open(askpass, "w") as f:
        f.write('#!/bin/sh\nprintf "%s\\n" "$GT_SSH_PASS"\n')
    os.chmod(askpass, 0o700)
    env_ = dict(os.environ, SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE="force",
                DISPLAY=os.environ.get("DISPLAY", ":0"), GT_SSH_PASS=password)
    cmd = ["ssh", "-p", str(port), "-o", "StrictHostKeyChecking=accept-new",
           "-o", "UserKnownHostsFile=" + CONF_DIR + "/known_hosts", "-o", "ConnectTimeout=15",
           "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
           f"{user}@{host}", command]
    try:
        res = subprocess.run(cmd, input=data, env=env_, capture_output=True, timeout=90,
                             start_new_session=True)
    except subprocess.TimeoutExpired:
        raise ValueError("SSH timed out")
    except FileNotFoundError:
        raise ValueError("ssh client is not installed on this server")
    out = (res.stdout + res.stderr).decode(errors="replace").strip()
    if res.returncode:
        if "Permission denied" in out:
            raise ValueError("SSH: wrong username or password")
        if "IDENTIFICATION HAS CHANGED" in out:
            raise ValueError("SSH: the server key changed. Delete " + CONF_DIR + "/known_hosts")
        raise ValueError("SSH failed: " + out[-600:])
    return out


def deploy(cfg, peer, user, password, port):
    """Copy this script to the foreign server and run 'join' there."""
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) or not 0 < port < 65536 or not password:
        raise ValueError("Invalid SSH username, password or port")
    irans = cfg["irans"]
    hand_made = cfg.get("mode") == "view" and peer["name"] not in [p["name"] for p in cfg.get("own", [])]
    if hand_made and not (len(irans) > 1 and irans[1]):
        raise ValueError("This tunnel already exists. SSH setup is needed for new outbounds "
                         "or after adding a second Iran.")
    with open(os.path.abspath(__file__), "rb") as f:
        script = f.read()
    ssh_run(peer["ip"], port, user, password, "cat > gretun-join.py", script)
    sudo = "" if user == "root" else "sudo -S -p '' "
    out = ssh_run(peer["ip"], port, user, password,
                  f"{sudo}python3 gretun-join.py join {encode({'id': peer['id'], 'irans': irans})}",
                  (password + "\n").encode() if sudo else b"")
    time.sleep(1)
    ok = ping(vip(peer["id"]))
    if not hand_made and not ok:
        return out + "\n\nThe foreign side is configured, but the tunnel does not answer yet."
    return out + "\n\nTunnel is up."


# ---------- menu actions ----------
def join_commands(cfg):
    peers = cfg["peers"]
    if cfg.get("mode") == "view" and not (len(cfg["irans"]) > 1 and cfg["irans"][1]):
        own = [p["name"] for p in cfg.get("own", [])]
        peers = [p for p in peers if p["name"] in own]
        if not peers:
            return print("Your current tunnels are already set up. Nothing to run.")
    for p in peers:
        code = encode({"id": p["id"], "irans": cfg["irans"]})
        get = f"curl -Ls {UPDATE_URL} -o gretun.py && " if UPDATE_URL else ""
        print(f"\n--- Run on {p['name']} ({p['ip']}) ---\n{get}python3 gretun.py join {code}")


def join(code):
    d = decode(code)
    old = load()
    if old.get("role") == "iran":
        sys.exit("This server is set up as an Iran server.")
    if old.get("role") == "foreign" and old["irans"][0] != d["irans"][0]:
        sys.exit(f"This server already serves another Iran ({old['irans'][0]}). "
                 "Uninstall gretun here first if you want to replace it.")
    install({"role": "foreign", "id": d["id"], "irans": d["irans"]})
    for i, ip in enumerate(d["irans"], 1):
        if ip:
            ok = ping(link_ips(d["id"], i)[0])
            print(f"Iran {i} ({ip}): {'OK' if ok else 'no reply yet'}")


def setup_iran(cfg):
    if cfg.get("role") == "foreign":
        return print("This server is set up as a foreign server.")
    if cfg.get("mode") == "view":
        name = ask("Outbound name, e.g. fi").lower()
        ip = ask_ip("Foreign server public IP")
        view_add_relay(cfg, name, ip, ask("VLESS link or outbound JSON"))
        join_commands(cfg)
        return ask("\nRun the command above on that server, then press Enter", optional=True)
    if not cfg:
        cfg = {"role": "iran", "index": 1, "peers": [], "locations": [],
               "irans": [ask_ip("This Iran server public IP"),
                         ask_ip("Second Iran IP", True)]}
    print("\nOutbounds (foreign servers over GRE). One is enough; empty name to continue.")
    while True:
        name = ask("Outbound name, e.g. tr", optional=True).lower()
        if not name:
            break
        if not re.fullmatch(r"[a-z0-9-]{1,12}", name) or any(p["name"] == name for p in cfg["peers"]):
            print("Invalid or duplicate name.")
            continue
        ip = ask_ip("Foreign server public IP")
        j = max([p["id"] for p in cfg["peers"]], default=0) + 1
        cfg["peers"].append({"id": j, "name": name, "ip": ip, "link": ""})
    if not cfg["peers"]:
        return
    install(cfg)
    join_commands(cfg)
    input("\nRun the commands above, then press Enter...")
    for p in cfg["peers"]:
        print(f"{p['name']}: tunnel {'OK' if ping(vip(p['id'])) else 'NOT responding'}")
        while not (p["link"] or p.get("outbound")):
            link = ask(f"VLESS link or outbound JSON for {p['name']}")
            try:
                parse_vless(link, vip(p["id"]))
                p["link"] = link
                save(cfg)
            except ValueError as e:
                print(e)
    save(cfg)
    add_locations(cfg)


def choose(title, items):
    """Numbered picker. Enter goes back."""
    print()
    box(title, [paint(str(n), "1;33") + f"  {item}" for n, item in enumerate(items, 1)]
        + [paint("Enter = back", 90)])
    while True:
        v = ask("Number (Enter = back)")
        if v.isdigit() and 0 < int(v) <= len(items):
            return int(v) - 1
        print("Invalid number.")


def has_out(p):
    return bool(p.get("link") or p.get("outbound"))


def ready(cfg):
    if cfg.get("mode") == "view":
        return bool(cfg.get("peers"))
    return any(has_out(p) for p in cfg.get("peers", []))


def add_locations(cfg):
    if not ready(cfg):
        return print("Finish the setup first (Outbounds -> Add outbound).")
    names = [p["name"] for p in cfg["peers"] if cfg.get("mode") == "view" or has_out(p)]
    changed = False
    print("\nAdd an inbound. Empty name when you are done.")
    while True:
        name = ask("Inbound name, e.g. germany", optional=True).lower()
        if not name:
            break
        old = next((l for l in cfg["locations"] if l["name"] == name), {})
        addr = ask("Target address", old.get("address", ""), True)
        try:
            ports = [int(x) for x in ask(
                "Ports, comma separated", ",".join(map(str, old.get("ports", []))), True).split(",")]
        except ValueError:
            print("Invalid ports.")
            continue
        via = names[0]
        if len(names) > 1:
            via = names[choose("Route to which outbound?", names)]
        used = {p for l in cfg["locations"] if l["name"] != name for p in l["ports"]}
        if not addr or used & set(ports) or len(set(ports)) != len(ports) \
                or not all(0 < p < 65536 for p in ports):
            print("Empty address, invalid port, or port already used.")
            continue
        cfg["locations"] = [l for l in cfg["locations"] if l["name"] != name]
        cfg["locations"].append({"name": name, "address": addr, "ports": ports, "via": via})
        changed = True
    if changed:
        save(cfg)
        apply(cfg)


def describe(l):
    return f"{l['name']:10} {l['address']:18} ports {','.join(map(str, l['ports']))}  via {l['via']}"


def remove_location(cfg):
    if not cfg["locations"]:
        return print("No inbounds yet.")
    n = choose("Remove which inbound?", [describe(l) for l in cfg["locations"]])
    if ask(f"Remove {cfg['locations'][n]['name']}? (y/n)", "n") == "y":
        del cfg["locations"][n]
        save(cfg)
        apply(cfg)


def change_link(cfg):
    if cfg.get("mode") == "view":
        p = cfg["peers"][choose("Add the VLESS link of:", [x["name"] for x in cfg["peers"]])]
        return add_outbound(cfg, p["name"], ask("VLESS link or outbound JSON"))
    p = cfg["peers"][choose("Change the VLESS link of:", [x["name"] for x in cfg["peers"]])]
    link = ask("New VLESS link or outbound JSON")
    parse_vless(link, vip(p["id"]))
    p["link"] = link
    p.pop("outbound", None)
    save(cfg)
    apply(cfg)


def second_iran(cfg):
    if cfg.get("role") != "iran":
        return print("Run this on an Iran server.")
    if cfg.get("mode") == "view":
        return print(view_second(cfg, ask_ip("Second Iran public IP")))
    other = 2 - cfg["index"]  # list position of the other server
    cfg["irans"][other] = ask_ip("Other Iran server public IP")
    install(cfg)
    join_commands(cfg)
    clone = dict(cfg, index=other + 1)
    print("\n--- On the other Iran server: menu 'Import', paste this (SECRET) ---")
    print(encode(clone))


def import_iran():
    cfg = decode(ask("Paste export code"))
    install(cfg)
    apply(cfg)


def status(cfg):
    if not cfg:
        return print("Not configured.")
    if cfg["role"] == "foreign":
        for i, ip in enumerate(cfg["irans"], 1):
            if ip:
                print(f"Iran {i} {ip}: {'UP' if ping(link_ips(cfg['id'], i)[0]) else 'DOWN'}")
        return
    print(f"Iran server #{cfg['index']}")
    for p in cfg["peers"]:
        print(f"  {p['name']:8} {p['ip']:16} {'UP' if ping(target(p)) else 'DOWN'}")
    for l in cfg["locations"]:
        print(f"  {l['name']:8} {l['address']:16} via {l['via']}  ports {l['ports']}")
    print("x-ui:", sh("systemctl", "is-active", "x-ui").stdout.strip())


def cf(token, method, path, body=None):
    req = urllib.request.Request(
        "https://api.cloudflare.com/client/v4" + path, method=method,
        data=json.dumps(body).encode() if body else None,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)["result"]


def switch_dns(cfg):
    if cfg.get("role") != "iran":
        return print("Run this on the Iran server you want to activate.")
    d = cfg.get("dns") or {"token": ask("Cloudflare API token (DNS edit)"),
                           "zone": ask("Zone, e.g. example.com"),
                           "name": ask("Full record, e.g. ir.example.com")}
    ip = cfg["irans"][cfg["index"] - 1]
    zone = cf(d["token"], "GET", "/zones?name=" + d["zone"])[0]["id"]
    path = f"/zones/{zone}/dns_records"
    found = cf(d["token"], "GET", f"{path}?type=A&name={d['name']}")
    body = {"type": "A", "name": d["name"], "content": ip, "ttl": 60, "proxied": False}
    cf(d["token"], "PUT" if found else "POST",
       path + ("/" + found[0]["id"] if found else ""), body)
    cfg["dns"] = d
    save(cfg)
    print(f"{d['name']} -> {ip}")


def latest_url():
    """Pin the download to the newest commit: the branch URL is cached by GitHub."""
    try:
        req = urllib.request.Request(
            "https://api.github.com/repos/HonorPing/mmd-tun/commits/main",
            headers={"Accept": "application/vnd.github.sha"})
        with urllib.request.urlopen(req, timeout=15) as r:
            sha = r.read().decode().strip()
        if re.fullmatch(r"[0-9a-f]{40}", sha):
            return UPDATE_URL.replace("/main/", f"/{sha}/")
    except OSError:
        pass
    return UPDATE_URL


def update():
    with urllib.request.urlopen(latest_url(), timeout=30) as r:
        new = r.read().decode()
    compile(new, "gretun", "exec")
    if "gretun - GRE" not in new:
        return print("That file is not gretun.")
    if os.path.exists(BIN):
        shutil.copy(BIN, BIN + ".bak")
    with open(BIN + ".new", "w") as f:
        f.write(new)
    os.chmod(BIN + ".new", 0o755)
    os.replace(BIN + ".new", BIN)
    sh("systemctl", "try-restart", "gretun-web")
    v = re.search(r'^VERSION = "([^"]+)"', new, re.M).group(1)
    print(f"Updated: {VERSION} -> {v}. Run 'gretun' again.")
    sys.exit(0)


def uninstall(cfg):
    if ask("Remove tunnels and gretun settings? (y/n)", "n") != "y":
        return
    if cfg.get("role") == "iran" and cfg.get("mode") != "view" and os.path.exists(XUI_DB):
        apply(dict(cfg, peers=[], locations=[]))
    for t in tunnels(cfg) if cfg else []:
        sh("ip", "link", "del", t[0])
    if cfg.get("role") == "foreign":
        sh("ip", "addr", "del", vip(cfg["id"]) + "/32", "dev", "lo")
    sh("systemctl", "disable", "gretun.service")
    web_stop(cfg)
    for p in (CONF_DIR + "/web.crt", CONF_DIR + "/web.key", "/etc/systemd/system/gretun-web.service"):
        if os.path.exists(p):
            os.remove(p)
    for p in (CONF, "/etc/systemd/system/gretun.service", BIN):
        if os.path.exists(p):
            os.remove(p)
    sys.exit(0)


# ---------- web panel (mini app) ----------
WEB_SERVICE = """[Unit]
Description=gretun mini app
After=network-online.target gretun.service
[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/gretun web
Restart=always
[Install]
WantedBy=multi-user.target
"""

PAGE = r"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>gretun</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;700&display=swap" media="print" onload="this.media='all'"><style>
:root{--bg:#101216;--s1:#181b21;--s2:#21252d;--ln:#2a2f39;--tx:#eef0f4;--mu:#98a0ae;--ac:#5eead4;--on:#06201c;--up:#60a5fa;--ok:#4ade80;--bad:#f87171;color-scheme:dark}
:root[data-t=light]{--bg:#f4f5f7;--s1:#fff;--s2:#eceef2;--ln:#dde0e6;--tx:#14171d;--mu:#5b6270;--ac:#0f766e;--on:#fff;--up:#2563eb;--ok:#15803d;--bad:#c62828;color-scheme:light}
*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.7 Vazirmatn,system-ui,Tahoma,sans-serif}
main{max-width:640px;margin:auto;padding:14px 14px calc(100px + env(safe-area-inset-bottom))}header{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:14px}
h1{font-size:18px;margin:0;direction:ltr}h2{font-size:15px;margin:0}h3{font-size:13px;margin:22px 0 8px;color:var(--mu);font-weight:500}p{margin:4px 0 12px;color:var(--mu);font-size:13px}small{color:var(--mu);font-size:12px}
.ltr{direction:ltr;unicode-bidi:isolate}.card{background:var(--s1);border:1px solid var(--ln);border-radius:18px;padding:16px;margin-bottom:10px}
button{font:inherit;cursor:pointer;border:0;border-radius:12px;padding:9px 14px;background:var(--s2);color:var(--tx);transition:transform .1s}button:active{transform:scale(.97)}button:disabled{opacity:.6;cursor:wait}
button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--ac);outline-offset:2px}
.pri{background:var(--ac);color:var(--on);font-weight:700}.bad{color:var(--bad)}.w{display:block;width:100%;margin-top:14px;padding:12px}.ic{padding:8px;line-height:0}
svg{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px}.grow{flex:1;min-width:0;overflow-wrap:anywhere}
.speed{display:grid;grid-template-columns:1fr 1fr;gap:12px}.speed b{display:block;font-size:24px;font-weight:700;direction:ltr;unicode-bidi:isolate}[dir=rtl] .speed b{text-align:right}.speed i{display:inline-block;width:9px;height:9px;border-radius:3px;margin-inline-end:6px}
#chart{width:100%;height:72px;margin-top:10px;display:block;direction:ltr}#chart polyline{stroke-width:2;vector-effect:non-scaling-stroke}
.res{display:flex;justify-content:space-between;border-top:1px solid var(--ln);margin-top:10px;padding-top:10px}
.root{display:inline-flex;gap:8px;align-items:center;background:var(--tx);color:var(--bg);border-radius:12px;padding:8px 14px;font-weight:700}
.tree{margin-inline-start:20px}.branch{position:relative;padding-inline-start:26px;padding-top:12px}
.branch:before{content:"";position:absolute;inset-inline-start:0;top:0;bottom:0;border-inline-start:2px solid var(--ln)}.branch:last-child:before{bottom:auto;height:38px}
.branch>.wire{position:absolute;inset-inline-start:2px;top:36px;width:24px;height:3px;background:repeating-linear-gradient(90deg,var(--ok) 0 6px,transparent 6px 10px);animation:flow .7s linear infinite}
.branch.off>.wire{background:repeating-linear-gradient(90deg,var(--bad) 0 3px,transparent 3px 8px);animation:none}
@keyframes flow{to{background-position:-10px 0}}[dir=ltr] .wire{animation-direction:reverse}@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
.branch .card{margin:0}.dest{display:flex;gap:10px;align-items:center;border-top:1px solid var(--ln);margin-top:10px;padding-top:10px}
.chip{display:inline-block;background:var(--s2);border-radius:7px;padding:0 8px;font-size:12px;margin:2px;direction:ltr}
.pill{font-size:12px;border-radius:99px;padding:2px 10px;background:color-mix(in srgb,currentColor 14%,transparent);white-space:nowrap}.ok{color:var(--ok)}
nav{position:fixed;bottom:calc(12px + env(safe-area-inset-bottom));left:12px;right:12px;max-width:612px;margin:auto;display:flex;gap:4px;padding:6px;background:var(--s1);border:1px solid var(--ln);border-radius:20px;box-shadow:0 10px 30px #0006}
nav button{flex:1;display:flex;flex-direction:column;align-items:center;background:none;color:var(--mu);font-size:11px;padding:6px 2px}nav button.on{background:var(--ac);color:var(--on);font-weight:700}
label{display:block;margin-top:12px;font-size:13px;color:var(--mu)}textarea{min-height:120px;resize:vertical;font-size:12px}input,select,textarea{width:100%;padding:12px;margin-top:4px;border:1px solid var(--ln);border-radius:12px;background:var(--bg);color:var(--tx);font:inherit;direction:ltr}
#veil{position:fixed;inset:0;background:#000a;display:flex;align-items:flex-end;justify-content:center;z-index:5}
#sheet{width:100%;max-width:640px;max-height:88vh;overflow:auto;background:var(--s1);border-radius:24px 24px 0 0;padding:18px 18px calc(22px + env(safe-area-inset-bottom));animation:rise .2s ease-out}@keyframes rise{from{transform:translateY(40px)}}
pre{direction:ltr;text-align:left;white-space:pre-wrap;word-break:break-all;background:var(--bg);padding:12px;border-radius:12px;font-size:11px;max-height:220px;overflow:auto}pre:empty{display:none}
#toast{position:fixed;top:12px;left:12px;right:12px;max-width:480px;margin:auto;background:var(--tx);color:var(--bg);border-radius:14px;padding:11px 16px;z-index:9;white-space:pre-line}#toast:empty{display:none}#toast.err{background:var(--bad);color:#fff}
.empty{text-align:center;padding:30px 16px}
</style></head><body><main id="app"></main><div id="veil" hidden><div id="sheet" role="dialog" aria-modal="true"></div></div><div id="toast" role="status"></div><script>
const T={fa:{pass:"رمز عبور",login:"ورود",logout:"خروج",home:"نقشه",locs:"اینباندها",relays:"تانل‌ها",iran:"ایران دوم",tools:"تنظیمات",
down:"دریافت",upl:"ارسال",speed:"تست سرعت اوتباندها",h_speed:"سرعت هر اوتباند از ایران تا اینترنت (نه تا تارگت). هر کدام تا ۳۰ مگابایت مصرف می‌کند.",start:"شروع تست",testing:"در حال تست",fastest:"سریع‌ترین",failtest:"وصل نشد",sshu:"یوزر SSH سرور خارج",sshp:"رمز SSH (ذخیره نمی‌شود)",sshport:"پورت SSH",connect:"ساخت تانل روی خارج",h_ssh:"پنل با SSH وارد سرور خارج می‌شود و سمت خارج تانل را می‌سازد. برای نصب دستی، رمز را خالی بگذارید.",connecting:"در حال ساخت تانل، تا یک دقیقه طول می‌کشد…",result:"نتیجه",steps:"راه‌اندازی",st1:"نصب x-ui",st2:"ایجاد تانل",st3:"تعیین اوتباند تانل",st4:"افزودن اینباند",go:"انجام",setout:"تعیین اوتباند",noout:"بدون اوتباند",existing:"از اوتباندهای موجود x-ui",newone:"— کانفیگ جدید —",h_out:"کانفیگ VLESS همین سرور خارج. آدرسش خودکار با IP تانل عوض می‌شود.",needout:"اول اوتباند یک تانل را تعیین کنید.",cpu:"پردازنده",mem:"حافظه",disk:"دیسک",ir:"ایران",map:"مسیر ترافیک",on:"وصل",off:"قطع",nodest:"اینباندی به این اوتباند روت نشده",
add:"افزودن اینباند",editing:"ویرایش اینباند",name:"نام (انگلیسی)",addr:"آدرس تارگت",ports:"پورت‌ها، با کاما",via:"اوتباند",save:"ذخیره",del:"حذف",edit:"ویرایش",cancel:"انصراف",yes:"بله، انجام بده",
h_locs:"اینباند تانل روی ایران: پورت‌ها، آدرس تارگت و اوتباندی که به آن روت می‌شود.",none:"هنوز اینباندی ندارید. اولین اینباند را اضافه کنید.",
h_relays:"اول تانل را بسازید، بعد اوتباند همان تانل را تعیین کنید.",addrelay:"ایجاد تانل",ip:"IP عمومی سرور",link:"لینک VLESS یا JSON اوتباند این سرور",chlink:"تغییر کانفیگ",cmds:"دستور نصب",h_cmds:"هر دستور را روی همان سرور خارج اجرا کنید.",ping:"پینگ",total:"مصرف",
s1:"۱. آماده کردن ایران دوم",h_s1:"دستورها را روی سرورهای خارج و کد را روی ایران دوم (Copy setup) وارد کنید. کد محرمانه است.",otherip:"IP ایران دیگر",export:"ساخت کد",
s2:"۲. انتقال کاربرها به این سرور",h_s2:"رکورد دامنه به IP همین سرور تغییر می‌کند. اگر قبلاً ذخیره شده، خالی بگذارید.",token:"توکن کلادفلر",zone:"دامنه اصلی",record:"رکورد کامل",switch:"انتقال به این سرور",
restart:"راه‌اندازی مجدد تانل‌ها",run:"روشن",stop:"خاموش",missing:"x-ui روی این سرور نصب نیست و تانل بدون آن کار نمی‌کند.",install:"نصب x-ui",installing:"در حال نصب… چند دقیقه طول می‌کشد.",failed:"نصب ناموفق بود. گزارش را ببینید.",creds:"ورود به پنل x-ui",apply:"اعمال تنظیمات روی x-ui",
theme:"تم روشن / تیره",copy:"کپی",copied:"کپی شد",ok:"انجام شد",wait:"در حال انجام…",clash:"این پورت‌ها اینباند دیگری دارند. غیرفعال شوند؟",restartq:"تانل‌ها چند ثانیه قطع می‌شوند.",applyq:"x-ui ری‌استارت می‌شود و کاربرها چند ثانیه قطع می‌شوند."},
en:{pass:"Password",login:"Sign in",logout:"Sign out",home:"Map",locs:"Inbounds",relays:"Tunnels",iran:"Second Iran",tools:"Settings",
down:"Received",upl:"Sent",speed:"Outbound speed test",h_speed:"Speed of each outbound from Iran to the internet (not to the target). Uses up to 30 MB each.",start:"Start test",testing:"Testing",fastest:"Fastest",failtest:"failed",sshu:"SSH user of the foreign server",sshp:"SSH password (not stored)",sshport:"SSH port",connect:"Build tunnel on foreign",h_ssh:"The panel logs in over SSH and builds the foreign side. Leave the password empty to install by hand.",connecting:"Building the tunnel, up to a minute…",result:"Result",steps:"Setup",st1:"Install x-ui",st2:"Create a tunnel",st3:"Set the tunnel outbound",st4:"Add an inbound",go:"Go",setout:"Set outbound",noout:"No outbound",existing:"Use an outbound x-ui already has",newone:"— new config —",h_out:"VLESS config of this same foreign server. Its address is replaced by the tunnel IP.",needout:"Set the outbound of a tunnel first.",cpu:"CPU",mem:"Memory",disk:"Disk",ir:"Iran",map:"Traffic paths",on:"Up",off:"Down",nodest:"No inbound is routed to this outbound",
add:"Add inbound",editing:"Edit inbound",name:"Name",addr:"Target address",ports:"Ports, comma separated",via:"Outbound",save:"Save",del:"Delete",edit:"Edit",cancel:"Cancel",yes:"Yes, do it",
h_locs:"Tunnel inbounds on Iran: ports, target address and the outbound they route to.",none:"No inbounds yet. Add your first one.",
h_relays:"Create the tunnel first, then set its outbound.",addrelay:"Create tunnel",ip:"Server public IP",link:"VLESS link or outbound JSON of this server",chlink:"Change config",cmds:"Install commands",h_cmds:"Run each command on that foreign server.",ping:"Ping",total:"Usage",
s1:"1. Prepare the second Iran",h_s1:"Run the commands on the foreign servers, then paste the code on the second Iran (Copy setup). The code is secret.",otherip:"Other Iran IP",export:"Make code",
s2:"2. Move users to this server",h_s2:"Points the DNS record to this server. Leave empty if already saved.",token:"Cloudflare token",zone:"Zone",record:"Full record",switch:"Switch to this server",
restart:"Restart tunnels",run:"Running",stop:"Stopped",missing:"x-ui is not installed and the tunnel needs it.",install:"Install x-ui",installing:"Installing… this takes a few minutes.",failed:"Install failed. See the log.",creds:"x-ui panel sign-in",apply:"Apply settings to x-ui",
theme:"Light / dark theme",copy:"Copy",copied:"Copied",ok:"Done",wait:"Working…",clash:"Other inbounds use these ports. Disable them?",restartq:"Tunnels drop for a few seconds.",applyq:"x-ui restarts and users drop for a few seconds."}};
let lang="fa",theme="dark",tab="home",S=null,last=null,hist=[],rate=[0,0],timer;try{lang=localStorage.lang||"fa";theme=localStorage.theme||"dark"}catch(e){}
const $=id=>document.getElementById(id),t=k=>T[lang][k],val=id=>$(id).value.trim();
const esc=v=>String(v).replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
const size=n=>{const u=["B","KB","MB","GB","TB"];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+" "+u[i]};
const icons={home:"M5 4h6v5H5zM13 15h6v5h-6zM8 9v8h5",locs:"M12 21s7-6 7-11a7 7 0 10-14 0c0 5 7 11 7 11zM12 12.5a2.5 2.5 0 100-5 2.5 2.5 0 000 5z",relays:"M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01",iran:"M4 8h13l-3-3M20 16H7l3 3",tools:"M4 7h10M18 7h2M4 17h2M10 17h10M16 5v4M8 15v4",edit:"M4 20l4-1L19 8l-3-3L5 16zM14 7l3 3",del:"M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13"};
const icon=k=>`<svg viewBox="0 0 24 24"><path d="${icons[k]}"/></svg>`;
function toast(m,err){clearTimeout(timer);const e=$("toast");e.textContent=m;e.className=err?"err":"";if(m)timer=setTimeout(()=>e.textContent="",err?8000:3000)}
async function api(a,d={}){const r=await fetch("api/"+a,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(d)});
const j=await r.json();if(r.status==401&&a!="login"){S=null;closeSheet();draw()}if(!r.ok)throw Error(j.error||r.status);return j}
function sheet(html){$("sheet").innerHTML=html;$("veil").hidden=false}
function closeSheet(){$("veil").hidden=true;$("sheet").innerHTML=""}
$("veil").onclick=e=>{if(e.target.id=="veil")closeSheet()};addEventListener("keydown",e=>{if(e.key=="Escape")closeSheet()});
function ask(msg){return new Promise(res=>{sheet(`<h2>${esc(msg)}</h2><button class="pri w" id="y">${t("yes")}</button><button class="w" id="n">${t("cancel")}</button>`);
const done=v=>{closeSheet();res(v)};$("y").onclick=()=>done(true);$("n").onclick=()=>done(false)})}
async function run(btn,a,d={},out){if(btn)btn.disabled=true;toast(t("wait"));clearTimeout(timer);
try{let j=await api(a,d);if(j.clash){const keep=$("sheet").innerHTML;if(!await ask(t("clash")+" "+j.clash))return toast("");j=await api(a,{...d,replace:true})}
if(out){$(out).textContent=j.text;$(out+"c").hidden=false}else{closeSheet();await load()}toast(t("ok"))}catch(e){toast(e.message,true)}finally{if(btn)btn.disabled=false}}
async function copy(id){try{await navigator.clipboard.writeText($(id).textContent);toast(t("copied"))}catch(e){toast(e.message,true)}}
const output=id=>`<pre id="${id}"></pre><button class="w" id="${id}c" hidden onclick="copy('${id}')">${t("copy")}</button>`;
function sample(){const rx=S.peers.reduce((a,p)=>a+p.rx,0),tx=S.peers.reduce((a,p)=>a+p.tx,0);
if(last&&S.time>last[0]){const dt=S.time-last[0];rate=[Math.max(0,(rx-last[1])/dt),Math.max(0,(tx-last[2])/dt)];hist.push(rate);if(hist.length>40)hist.shift()}last=[S.time,rx,tx]}
async function load(){try{S=await api("state");sample()}catch(e){S=null}draw();if(S&&!S.xui.installed)poll()}
async function poll(){let x;try{x=await api("xui_log")}catch(e){return}
if($("log"))$("log").textContent=x.log;if($("ist"))$("ist").textContent=x.running?t("installing"):x.failed?t("failed"):"";
if($("ib"))$("ib").disabled=x.running;if(x.running)setTimeout(poll,3000);else if(x.installed&&S&&!S.xui.installed)load()}
function go(x){tab=x;draw();scrollTo(0,0)}
function setLang(){lang=lang=="fa"?"en":"fa";try{localStorage.lang=lang}catch(e){}draw()}
function setTheme(){theme=theme=="dark"?"light":"dark";try{localStorage.theme=theme}catch(e){}draw()}
const field=(id,label,type="text",v="")=>`<label>${t(label)}<input id="${id}" type="${type}" value="${esc(v)}" autocapitalize="off" autocomplete="off"></label>`;
const area=(id,label)=>`<label>${t(label)}<textarea id="${id}" dir="ltr" spellcheck="false" autocapitalize="off" placeholder="vless://…  /  { &quot;protocol&quot;: &quot;vless&quot;, … }"></textarea></label>`;
const pill=ok=>`<span class="pill ${ok?"ok":"bad"}">${t(ok?"on":"off")}</span>`;
const chips=ports=>ports.map(p=>`<span class="chip">${p}</span>`).join("");
function locSheet(i){const ok=S.peers.filter(p=>p.out);if(!ok.length){toast(t("needout"),true);return go("relays")}
const l=S.locations[i]||{name:"",address:"",ports:[],via:ok[0].name};
sheet(`<h2>${t(i<0?"add":"editing")}</h2>${field("ln","name","text",l.name)}${field("la","addr","text",l.address)}${field("lp","ports","text",l.ports.join(","))}
<label>${t("via")}<select id="lv">${ok.map(p=>`<option ${p.name==l.via?"selected":""}>${esc(p.name)}</option>`).join("")}</select></label>
<button class="pri w" onclick="run(this,'location',{name:val('ln'),address:val('la'),ports:val('lp'),via:val('lv')})">${t("save")}</button>`)}
async function delLoc(i){const n=S.locations[i].name;if(await ask(t("del")+" "+n+"?"))run(null,"delete",{name:n})}
async function linkSheet(i){const n=S.peers[i].name;let tags=[];try{tags=(await api("outbounds")).tags}catch(e){}
sheet(`<h2>${t("setout")}: ${esc(n)}</h2><p>${t("h_out")}</p>${tags.length?`<label>${t("existing")}<select id="kf"><option value="">${t("newone")}</option>${tags.map(x=>`<option>${esc(x)}</option>`).join("")}</select></label>`:""}
${area("kl","link")}<button class="pri w" onclick="run(this,'link',{name:S.peers[${i}].name,link:val('kl'),from:$('kf')?$('kf').value:''})">${t("save")}</button>`)}
const sshFields=()=>`<p>${t("h_ssh")}</p>${field("su","sshu","text","root")}${field("sp_","sshp","password")}${field("so","sshport","text","22")}`;
async function sshRun(btn,a,d){btn.disabled=true;toast(t("connecting"));clearTimeout(timer);
d={...d,ssh_user:val("su"),ssh_pass:$("sp_").value,ssh_port:val("so")};
try{const j=await api(a,d);toast("");await load();if(j.text)sheet(`<h2>${t("result")}</h2><pre>${esc(j.text)}</pre>`);else{closeSheet();toast(t("ok"))}}
catch(e){toast(e.message,true)}finally{btn.disabled=false}}
function deploySheet(i){sheet(`<h2>${t("connect")}: ${esc(S.peers[i].name)}</h2>${sshFields()}<button class="pri w" onclick="sshRun(this,'deploy',{name:S.peers[${i}].name})">${t("connect")}</button>`)}
function relaySheet(){sheet(`<h2>${t("addrelay")}</h2>${field("rn","name")}${field("ri","ip")}${sshFields()}<button class="pri w" onclick="sshRun(this,'relay',{name:val('rn'),ip:val('ri')})">${t("save")}</button>`)}
async function speedPoll(){let x;try{x=await api("speed")}catch(e){return}if(!$("sp"))return;
$("sp").innerHTML=x.rows.map((r,i)=>`<div class="dest"><div class="grow"><b>${esc(r.name)}</b> ${!x.running&&i==0&&r.down?`<span class="pill ok">${t("fastest")}</span>`:""}</div>
<small class="ltr">${r.ms==null?t("failtest"):"↓ "+r.down+"  ↑ "+r.up+" Mbps · "+r.ms+" ms"}</small></div>`).join("")+(x.running?`<p>${t("testing")} ${esc(x.now)}…</p>`:x.error?`<p class="bad">${esc(x.error)}</p>`:"");
if(x.running)setTimeout(speedPoll,2000)}
function speedSheet(){sheet(`<h2>${t("speed")}</h2><p>${t("h_speed")}</p><button class="pri w" onclick="api('speed_start').then(speedPoll).catch(e=>toast(e.message,true))">${t("start")}</button><div id="sp"></div>`);speedPoll()}
function cmdSheet(){sheet(`<h2>${t("cmds")}</h2><p>${t("h_cmds")}</p>${output("oc")}`);run(null,"commands",{},"oc")}
async function confirmRun(a,q,d){if(await ask(t(q)))run(null,a,d)}
async function dns(){const d={token:val("dt"),zone:val("dz"),name:val("dn")};if(await ask(t("switch")+"?"))run(null,"dns",d)}
function chart(){const max=Math.max(1024,...hist.flat()),line=(k,c)=>`<polyline stroke="var(${c})" points="${hist.map((h,i)=>`${(i+40-hist.length)*10},${68-h[k]/max*62}`).join(" ")}"/>`;
return `<svg id="chart" viewBox="0 0 390 72" preserveAspectRatio="none">${line(0,"--ac")}${line(1,"--up")}</svg>`}
function xuiCard(){if(S.xui.installed)return "";return `<div class="card"><h2 class="bad">x-ui</h2><p>${t("missing")}</p><button class="pri w" id="ib" onclick="installXui()">${t("install")}</button><p id="ist"></p><pre id="log"></pre></div>`}
async function installXui(){if(await ask(t("install")+"?"))api("xui_install").then(poll).catch(e=>toast(e.message,true))}
const addBtn=(label,fn)=>`<button class="pri w" onclick="${fn}">+ ${t(label)}</button>`;
function steps(){const done=[S.xui.installed,S.peers.length>0,S.peers.some(p=>p.out),S.locations.length>0];if(done.every(x=>x))return "";
const acts=["go('tools')","go('relays');relaySheet()","go('relays')","go('locs');locSheet(-1)"],next=done.indexOf(false);
return `<div class="card"><h2>${t("steps")}</h2>${done.map((d,i)=>`<div class="dest"><span class="pill ${d?"ok":""}">${d?"✓":i+1}</span><div class="grow">${t("st"+(i+1))}</div>${i==next&&i?`<button class="pri" onclick="${acts[i]}">${t("go")}</button>`:""}</div>`).join("")}</div>`}
const pages={
home:()=>`${steps()}${xuiCard()}<div class="card"><div class="speed">${[["down","--ac",0],["upl","--up",1]].map(([k,c,i])=>`<div><small><i style="background:var(${c})"></i>${t(k)}</small><b>${size(rate[i])}/s</b></div>`).join("")}</div>${chart()}
<div class="res">${["cpu","mem","disk"].map(k=>`<small>${t(k)} <span class="ltr">${S.metrics[k]}%</span></small>`).join("")}</div></div>
<h3>${t("map")}</h3><div class="root">${t("ir")} ${S.index}<span class="ltr">${esc(S.ip)}</span></div><div class="tree">${S.peers.concat(S.locations.some(l=>l.via=="direct")?[{name:"direct",up:true,ms:null}]:[]).map(p=>{const ls=S.locations.filter(l=>l.via==p.name);
return `<div class="branch ${p.up?"":"off"}"><span class="wire"></span><div class="card"><div class="row"><h2>${esc(p.name)}</h2><span>${p.ms==null?"":`<small class="ltr">${Math.round(p.ms)} ms</small> `}${pill(p.up)}</span></div>
${ls.map(l=>`<div class="dest">${icon("locs")}<div class="grow"><b>${esc(l.name)}</b><br><small class="ltr">${esc(l.address)}</small></div><div>${chips(l.ports)}</div></div>`).join("")||`<div class="dest"><small>${t("nodest")}</small></div>`}</div></div>`}).join("")}</div>`,
locs:()=>`<p>${t("h_locs")}</p>${S.locations.map((l,i)=>`<div class="card row"><div class="grow"><h2>${esc(l.name)} <small>${esc(l.via)}</small></h2><small class="ltr">${esc(l.address)}</small><div>${chips(l.ports)}</div></div>
<button class="ic" aria-label="${t("edit")}" onclick="locSheet(${i})">${icon("edit")}</button><button class="ic bad" aria-label="${t("del")}" onclick="delLoc(${i})">${icon("del")}</button></div>`).join("")||`<div class="card empty">${t("none")}</div>`}${addBtn("add","locSheet(-1)")}`,
relays:()=>`<p>${t("h_relays")}</p>${S.peers.map((p,i)=>`<div class="card"><div class="row"><div><h2>${esc(p.name)}</h2><small class="ltr">${esc(p.ip)}</small></div>${pill(p.up)}</div>
<div class="row" style="margin-top:10px"><small>${t("ping")} <span class="ltr">${p.ms==null?"—":Math.round(p.ms)+" ms"}</span></small><small>${t("total")} <span class="ltr">${size(p.rx+p.tx)}</span></small>${p.out?`<button onclick="linkSheet(${i})">${t("chlink")}</button>`:`<span class="pill bad">${t("noout")}</span>`}</div>${p.out?"":`<button class="pri w" onclick="linkSheet(${i})">${t("setout")}</button>`}<button class="w" onclick="deploySheet(${i})">${t("connect")}</button></div>`).join("")}
<button class="w" onclick="speedSheet()">${t("speed")}</button><button class="w" onclick="cmdSheet()">${t("cmds")}</button>${addBtn("addrelay","relaySheet()")}`,
iran:()=>`<div class="card"><h2>${t("s1")}</h2><p>${t("h_s1")}</p>${field("oi","otherip","text",S.other)}<button class="pri w" onclick="run(this,'iran2',{ip:val('oi')},'oe')">${t("export")}</button>${output("oe")}</div>
<div class="card"><h2>${t("s2")}</h2><p>${t("h_s2")}</p>${field("dt","token","password")}${field("dz","zone")}${field("dn","record")}<button class="pri w" onclick="dns()">${t("switch")}</button></div>`,
tools:()=>`${xuiCard()}${S.xui.installed?`<div class="card"><div class="row"><h2>x-ui</h2><span class="pill ${S.xui.active?"ok":"bad"}">${t(S.xui.active?"run":"stop")}</span></div>
${S.xui.creds?`<p>${t("creds")}</p><pre id="cr">${esc(S.xui.creds)}</pre><button class="w" onclick="copy('cr')">${t("copy")}</button>`:""}<button class="w" onclick="confirmRun('apply','applyq')">${t("apply")}</button></div>`:""}
<div class="card"><button class="w" style="margin:0" onclick="confirmRun('restart','restartq')">${t("restart")}</button><button class="w" onclick="setTheme()">${t("theme")}</button><button class="w bad" onclick="run(this,'logout')">${t("logout")}</button></div>`};
function draw(){const h=document.documentElement;h.lang=lang;h.dir=lang=="fa"?"rtl":"ltr";h.dataset.t=theme;
const top=`<header><div class="row"><h1>gretun</h1>${S?`<small class="ltr">v${esc(S.version)}</small>`:""}</div><button onclick="setLang()">${lang=="fa"?"English":"فارسی"}</button></header>`;
if(!S){$("app").innerHTML=top+`<div class="card" style="max-width:380px;margin:60px auto">${field("pw","pass","password")}<button class="pri w" onclick="login()">${t("login")}</button></div>`;$("pw").onkeydown=e=>{if(e.key=="Enter")login()};return}
$("app").innerHTML=top+pages[tab]()+`<nav>${["home","locs","relays","iran","tools"].map(k=>`<button class="${tab==k?"on":""}" onclick="go('${k}')">${icon(k)}${t(k)}</button>`).join("")}</nav>`}
async function login(){try{await api("login",{password:val("pw")});await load()}catch(e){toast(e.message,true)}}
setInterval(async()=>{if(S&&tab=="home"&&!document.hidden&&S.xui.installed){try{S=await api("state");sample();if(tab=="home")draw()}catch(e){}}},3000);
load();</script></body></html>"""

NAME_RE = r"[a-z0-9-]{1,12}"


def check_ip(v):
    try:
        return str(ipaddress.IPv4Address(v))
    except ValueError:
        raise ValueError("Invalid IPv4 address")


def command_text(cfg):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        join_commands(cfg)
    return out.getvalue().strip()


def commit_xui(cfg, d):
    """Apply to x-ui first; save only when it succeeded."""
    if not ready(cfg) or not os.path.exists(XUI_DB):
        save(cfg)
        return {}
    clash = apply(cfg, replace=bool(d.get("replace")), interactive=False)
    if clash:
        return {"clash": ", ".join(f"{port} ({remark})" for _, port, remark in clash)}
    save(cfg)
    return {}


def web_action(name, d):
    if name == "deploy" or (name == "relay" and d.get("ssh_pass")):
        if name == "relay":
            web_action("relay", dict(d, ssh_pass=""))
        cfg = load()
        peer = next((p for p in cfg["peers"] if p["name"] == str(d.get("name", "")).strip().lower()), None)
        if not peer:
            raise ValueError("Outbound not found")
        args = (cfg, peer, str(d.get("ssh_user") or "root").strip(), str(d.get("ssh_pass", "")),
                int(str(d.get("ssh_port") or 22)))
        try:
            return {"text": deploy(*args)}
        except ValueError as e:
            if name == "deploy":
                raise
            return {"text": f"Outbound saved, but SSH setup failed: {e}\nUse 'Connect' on its card to retry."}
    cfg = load()
    if cfg.get("role") != "iran":
        raise ValueError("Set up this server from the terminal first")
    text = lambda k: str(d.get(k, "")).strip()
    relays = [p["name"] for p in cfg["peers"]]
    if name == "outbounds":
        return {"tags": [o["tag"] for o in xui_outbounds()]}
    if name == "link" and text("from"):  # copy an outbound that x-ui already has
        o = next((o for o in xui_outbounds() if o["tag"] == text("from")), None)
        if not o:
            raise ValueError("Outbound not found")
        d = dict(d, link=json.dumps(o), **{"from": ""})
    if name == "state":
        outs = with_outbound(cfg)
        return {"index": cfg["index"], "ip": cfg["irans"][cfg["index"] - 1],
                "xui": xui_state(cfg), "other": cfg["irans"][2 - cfg["index"]],
                "version": VERSION, "metrics": metrics(), "time": time.time(),
                "peers": [{"name": p["name"], "ip": p["ip"], "out": p["name"] in outs, **relay_stats(cfg, p)}
                          for p in cfg["peers"]], "locations": cfg["locations"]}
    if name == "xui_log":
        return xui_log()
    if name == "xui_install":
        th = installing["thread"]
        if xui_installed() or (th and th.is_alive()):
            raise ValueError("x-ui is already installed or installing")
        installing["failed"] = False
        installing["thread"] = threading.Thread(target=run_xui_install, daemon=True)
        installing["thread"].start()
        return {}
    if name == "apply":
        return commit_xui(cfg, d)
    if name == "location":
        lname, addr, via = text("name").lower(), text("address"), text("via")
        ports = [int(x) for x in text("ports").split(",")]
        used = {p for l in cfg["locations"] if l["name"] != lname for p in l["ports"]}
        if not re.fullmatch(NAME_RE, lname) or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", addr):
            raise ValueError("Invalid name or address")
        if cfg.get("mode") != "view" and not any(p["name"] == via and has_out(p) for p in cfg["peers"]):
            raise ValueError("Set the outbound of this tunnel first")
        if via not in relays or used & set(ports) or len(set(ports)) != len(ports) \
                or not all(0 < p < 65536 for p in ports):
            raise ValueError("Invalid outbound or port (already used?)")
        cfg["locations"] = [l for l in cfg["locations"] if l["name"] != lname]
        cfg["locations"].append({"name": lname, "address": addr, "ports": ports, "via": via})
        return commit_xui(cfg, d)
    if name == "delete":
        cfg["locations"] = [l for l in cfg["locations"] if l["name"] != text("name")]
        return commit_xui(cfg, d)
    if name == "link" and cfg.get("mode") == "view":
        add_outbound(cfg, text("name"), text("link"))
        return {}
    if name == "link":
        p = next(p for p in cfg["peers"] if p["name"] == text("name"))
        parse_vless(text("link"), vip(p["id"]))
        p["link"] = text("link")
        p.pop("outbound", None)
        return commit_xui(cfg, d)
    if name == "speed_start":
        if not speed_state()["running"]:
            speed["thread"] = threading.Thread(target=run_speed, args=(cfg,), daemon=True)
            speed["thread"].start()
        return {}
    if name == "speed":
        return speed_state()
    if name == "relay" and cfg.get("mode") == "view":
        view_add_relay(cfg, text("name").lower(), check_ip(text("ip")), text("link"))
        return {}
    if name == "iran2" and cfg.get("mode") == "view":
        return {"text": view_second(cfg, check_ip(text("ip")))}
    if name == "relay":
        rname = text("name").lower()
        if not re.fullmatch(NAME_RE, rname) or rname in relays:
            raise ValueError("Invalid or duplicate name")
        j = max([p["id"] for p in cfg["peers"]], default=0) + 1
        if text("link"):
            parse_vless(text("link"), vip(j))
        cfg["peers"].append({"id": j, "name": rname, "ip": check_ip(text("ip")), "link": text("link")})
        install(cfg)
        return commit_xui(cfg, d)
    if name == "commands":
        return {"text": command_text(cfg)}
    if name == "iran2":
        cfg["irans"][2 - cfg["index"]] = check_ip(text("ip"))
        install(cfg)
        code = encode(dict(cfg, index=3 - cfg["index"]))
        return {"text": command_text(cfg) + "\n\n--- Import code for the other Iran (SECRET) ---\n" + code}
    if name == "dns":
        if text("token"):
            cfg["dns"] = {"token": text("token"), "zone": text("zone"), "name": text("name")}
        if not cfg.get("dns"):
            raise ValueError("Cloudflare details are required")
        switch_dns(cfg)
        return {}
    if name == "restart":
        up(cfg)
        return {}
    raise ValueError("Unknown action")


XUI_INSTALLER = "https://raw.githubusercontent.com/MHSanaei/3x-ui/master/install.sh"
XUI_LOG = CONF_DIR + "/xui-install.log"
XUI_RESULT = "/etc/x-ui/install-result.env"
installing = {"thread": None, "failed": False}


def xui_installed():
    return os.path.exists(XUI_DIR + "/x-ui") and os.path.exists(XUI_DB)


def run_xui_install():
    try:
        with urllib.request.urlopen(XUI_INSTALLER, timeout=60) as r:
            script = r.read()
        env_ = dict(os.environ, HOME="/root", XUI_NONINTERACTIVE="1",
                    XUI_SSL_MODE="none", XUI_DB_TYPE="sqlite")
        with tempfile.NamedTemporaryFile(suffix=".sh") as f, open(XUI_LOG, "w") as log:
            os.chmod(XUI_LOG, 0o600)
            f.write(script)
            f.flush()
            code = subprocess.run(["bash", f.name], env=env_, stdin=subprocess.DEVNULL,
                                  stdout=log, stderr=log, timeout=1200).returncode
        if code or not xui_installed():
            raise RuntimeError(f"installer exit code {code}")
        # serve the x-ui panel over HTTPS with the mini app certificate
        must(XUI_DIR + "/x-ui", "cert", "-webCert", CONF_DIR + "/web.crt",
             "-webCertKey", CONF_DIR + "/web.key")
        must("systemctl", "restart", "x-ui")
        cfg = load()
        if ready(cfg) and cfg.get("locations"):
            apply(cfg, interactive=False)
            save(cfg)
    except Exception as e:
        installing["failed"] = True
        with open(XUI_LOG, "a") as log:
            log.write(f"\nERROR: {e}\n")


def xui_log():
    try:
        with open(XUI_LOG, errors="replace") as f:
            text = re.sub(r"\x1b\[[0-9;]*m", "", f.read()[-4000:])
    except FileNotFoundError:
        text = ""
    th = installing["thread"]
    return {"log": text, "installed": xui_installed(),
            "running": bool(th and th.is_alive()), "failed": installing["failed"]}


def xui_state(cfg):
    creds = ""
    try:
        with open(XUI_RESULT) as f:
            kv = dict(l.strip().split("=", 1) for l in f if "=" in l)
        ip = cfg["irans"][cfg["index"] - 1]
        creds = (f"https://{ip}:{kv['XUI_PANEL_PORT']}/{kv['XUI_WEB_BASE_PATH'].strip('/')}/\n"
                 f"user: {kv['XUI_USERNAME']}\npass: {kv['XUI_PASSWORD']}")
    except (OSError, KeyError):
        pass
    return {"installed": xui_installed(), "creds": creds,
            "active": sh("systemctl", "is-active", "x-ui").stdout.strip() == "active"}


cpu_last = [0, 0]


def metrics():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:9]]
    total, idle = sum(v), v[3] + v[4]
    dt, di = total - cpu_last[0], idle - cpu_last[1]
    cpu_last[:] = total, idle
    with open("/proc/meminfo") as f:
        mem = {l.split(":")[0]: int(l.split()[1]) for l in f}
    disk = shutil.disk_usage("/")
    return {"cpu": round(100 * (dt - di) / dt) if dt else 0,
            "mem": round(100 - 100 * mem["MemAvailable"] / mem["MemTotal"]),
            "disk": round(100 * disk.used / disk.total)}


def relay_stats(cfg, p):
    """ping time (ms, None when down) and traffic counters of the GRE device"""
    out = sh("ping", "-c", "1", "-W", "1", *(["-I", p["dev"]] if p.get("dev") else []), target(p))
    m = re.search(r"time=([\d.]+)", out.stdout)
    st = {"ms": float(m.group(1)) if m else None, "up": out.returncode == 0, "rx": 0, "tx": 0}
    for key in ("rx", "tx"):
        dev = p.get("dev") or f"gt{p['id']}i{cfg['index']}"
        try:
            with open(f"/sys/class/net/{dev}/statistics/{key}_bytes") as f:
                st[key] = int(f.read())
        except OSError:
            pass
    return st


def xui_outbounds():
    """VLESS outbounds x-ui already has, to reuse for a tunnel."""
    if not os.path.exists(XUI_DB):
        return []
    db = sqlite3.connect(f"file:{XUI_DB}?mode=ro", uri=True)
    try:
        t, _ = template(db)
    finally:
        db.close()
    return [o for o in t.get("outbounds", []) if o.get("protocol") == "vless"]


def with_outbound(cfg):
    """Names of the tunnels that already have a VLESS outbound."""
    if cfg.get("mode") != "view":
        return {p["name"] for p in cfg["peers"] if has_out(p)}
    try:
        return {n for n, _ in test_outbounds(cfg)}
    except (OSError, sqlite3.Error):
        return set()


def pw_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200000).hex()


def make_server(web):
    sessions, fails, lock = {}, {}, threading.Lock()
    base = f"/{web['path']}/"

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, body, ctype="application/json", cookie=None):
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            if cookie is not None:
                self.send_header("Set-Cookie",
                                 f"gt={cookie}; Path={base}; HttpOnly; Secure; SameSite=Strict")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path != base:
                return self.reply(404, {"error": "not found"})
            self.reply(200, PAGE, "text/html")

        def do_POST(self):
            if not self.path.startswith(base + "api/") or \
                    self.headers.get("Content-Type") != "application/json":
                return self.reply(404, {"error": "not found"})
            name = self.path[len(base) + 4:]
            try:
                size = int(self.headers.get("Content-Length", 0))
                if not 0 <= size <= 20000:
                    raise ValueError("Request too large")
                d = json.loads(self.rfile.read(size) or b"{}")
                m = re.search(r"\bgt=([\w-]+)", self.headers.get("Cookie", ""))
                token, ip, now = m.group(1) if m else "", self.client_address[0], time.time()
                if name == "login":
                    count, since = fails.get(ip, (0, now))
                    if now - since > 300:
                        count, since = 0, now
                    if count >= 5:
                        return self.reply(429, {"error": "Too many attempts. Wait 5 minutes."})
                    fails[ip] = (count + 1, since)
                    if not hmac.compare_digest(pw_hash(str(d.get("password", "")), web["salt"]), web["hash"]):
                        return self.reply(401, {"error": "Wrong password"})
                    fails.pop(ip, None)
                    token = secrets.token_urlsafe(32)
                    sessions[token] = now + 43200
                    return self.reply(200, {}, cookie=token)
                if sessions.get(token, 0) < now:
                    return self.reply(401, {"error": "Sign in required"})
                if name == "logout":
                    sessions.pop(token, None)
                    return self.reply(200, {}, cookie="")
                with lock:
                    result = web_action(name, d)
                self.reply(200, result)
            except Exception as e:
                self.reply(400, {"error": str(e) or "Invalid request"})

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True

        def finish_request(self, request, address):  # TLS handshake in the worker thread
            request.settimeout(30)
            try:
                with ctx.wrap_socket(request, server_side=True) as s:
                    Handler(s, address, self)
            except OSError:
                pass

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CONF_DIR + "/web.crt", CONF_DIR + "/web.key")
    return Server(("0.0.0.0", web["port"]), Handler)


def first_config():
    """Empty Iran setup (or the existing hand-made one) so everything can be done in the app."""
    m = re.search(r"src (\S+)", sh("ip", "-4", "route", "get", "1.1.1.1").stdout)
    ip = ask("This server public IP", m.group(1) if m else "")
    if re.search(r"^(?!gt\d|gre0)\S+: gre/ip\s+remote \d", sh("ip", "tunnel", "show").stdout, re.M):
        cfg = read_setup({"role": "iran", "mode": "view", "index": 1, "irans": [ip, ""]})
    else:
        cfg = {"role": "iran", "index": 1, "irans": [ip, ""], "peers": [], "locations": []}
    install(cfg)
    return cfg


def web_start(cfg):
    if not cfg:
        cfg = first_config()
    if cfg.get("role") != "iran":
        return print("The mini app runs on an Iran server.")
    web = cfg.get("web") or {"port": 20000 + secrets.randbelow(30000),
                             "path": secrets.token_hex(8)}
    password, web["salt"] = secrets.token_urlsafe(12), secrets.token_hex(16)
    web["hash"] = pw_hash(password, web["salt"])
    ip = cfg["irans"][cfg["index"] - 1]
    if not os.path.exists(CONF_DIR + "/web.crt"):
        old = os.umask(0o077)
        try:
            must("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825",
                 "-keyout", CONF_DIR + "/web.key", "-out", CONF_DIR + "/web.crt",
                 "-subj", "/CN=" + ip, "-addext", "subjectAltName=IP:" + ip)
        finally:
            os.umask(old)
    cfg["web"] = web
    save(cfg)
    with open("/etc/systemd/system/gretun-web.service", "w") as f:
        f.write(WEB_SERVICE)
    must("systemctl", "daemon-reload")
    must("systemctl", "enable", "gretun-web")
    must("systemctl", "restart", "gretun-web")
    if "Status: active" in sh("ufw", "status").stdout:
        sh("ufw", "allow", f"{web['port']}/tcp")
    print(paint("\nMini app is running", 32))
    print(f"  Link:     https://{ip}:{web['port']}/{web['path']}/")
    print(f"  Password: {password}")
    print("The browser warns about the certificate: Advanced -> Proceed.")
    ask("Press Enter to continue", optional=True)


def web_stop(cfg):
    sh("systemctl", "disable", "--now", "gretun-web")
    print("Mini app stopped.")


def paint(text, color):
    return f"\033[{color}m{text}\033[0m" if sys.stdout.isatty() else text


def dot(ok):
    return paint("UP", 32) if ok else paint("DOWN", 31)


def quick(ip):
    return sh("ping", "-c", "1", "-W", "1", ip).returncode == 0


def width(text):
    return len(re.sub(r"\033\[[0-9;]*m", "", text))


def box(title, rows):
    inner = max([width(title) + 2] + [width(x) for x in rows] + [52])
    print(paint("╭─ ", 36) + paint(title, "1;36") + paint(" " + "─" * (inner - width(title) - 1) + "╮", 36))
    for row in rows:
        print(paint("│ ", 36) + row + " " * (inner - width(row)) + paint(" │", 36))
    print(paint("╰" + "─" * (inner + 2) + "╯", 36))


def state_mark(ok):
    return paint("● UP  ", 32) if ok else paint("● DOWN", 31)


def header(cfg):
    print()
    if not cfg:
        return box(f"gretun {VERSION}", ["This server is not set up yet."])
    if cfg["role"] == "foreign":
        rows = [f"{'Iran':8}{'IP':18}Tunnel"]
        rows += [f"{i:<8}{ip:18}{state_mark(quick(link_ips(cfg['id'], i)[0]))}"
                 for i, ip in enumerate(cfg["irans"], 1) if ip]
        return box(f"gretun {VERSION} · foreign server", rows)
    active = sh("systemctl", "is-active", "x-ui").stdout.strip() == "active"
    box(f"gretun {VERSION}", [f"Server : Iran #{cfg['index']}",
                             "x-ui   : " + (paint("running", 32) if active else paint("stopped", 31))])
    rows = [f"{'Name':12}{'Server IP':18}Tunnel"]
    rows += [f"{p['name']:12}{p['ip']:18}{state_mark(quick(target(p)))}" for p in cfg["peers"]]
    box("Outbounds (tunnels to foreign servers)", rows)
    rows = [f"{'Name':12}{'Target':18}{'Outbound':10}Ports"]
    for l in cfg["locations"]:
        rows.append(f"{l['name']:12}{l['address']:18}{l['via']:10}{','.join(map(str, l['ports']))}")
    box("Inbounds (what users connect to)", rows if cfg["locations"] else ["None yet."])


HINTS = {
    "Mini App (web panel)": "open the panel in a browser",
    "Inbounds": "add, edit, remove ports",
    "Outbounds": "add a server, change VLESS link",
    "Speed test": "find the fastest outbound",
    "Second Iran & switching": "backup server, move users",
    "Tools": "restart, update, uninstall",
}


def submenu(title, entries):
    """entries: list of (label, function). Enter goes back."""
    n = choose(title, [label for label, _ in entries])
    entries[n][1](load())


def entries_for(cfg):
    tools = [("Update script", lambda c: update()), ("Uninstall", uninstall)]
    view = ("Manage my current setup as it is", view_existing)
    if cfg.get("pending"):
        return [view, ("Continue import (new gretun tunnels)", import_existing)] + tools
    if not cfg:
        return [("Start the Mini App (do everything there)", web_start), view,
                ("Set up this server as Iran in the terminal", setup_iran),
                ("Import the existing setup of this server", import_existing),
                ("Copy setup from the first Iran server", lambda c: import_iran())] + tools
    tools = [("Restart tunnels", up)] + tools
    if cfg["role"] == "foreign":
        return tools
    locations = [("Add or edit", add_locations), ("Remove", remove_location)]
    relays = [("Add outbound / finish setup", setup_iran), ("Change VLESS link", change_link),
              ("Show install commands", join_commands)]
    backup = [("Add second Iran / show its code", second_iran),
              ("Point domain to THIS server", switch_dns)]
    app = [("Start / get link and new password", web_start), ("Stop", web_stop)]
    return [("Mini App (web panel)", lambda c: submenu("Mini App", app)),
            ("Inbounds", lambda c: submenu("Inbounds", locations)),
            ("Outbounds", lambda c: submenu("Outbounds", relays)),
            ("Speed test", speed_menu),
            ("Second Iran & switching", lambda c: submenu("Second Iran", backup)),
            ("Tools", lambda c: submenu("Tools", tools))]


def main():
    if os.geteuid() != 0:
        sys.exit("Run as root.")
    args = sys.argv[1:]
    if args[:1] == ["up"]:
        return up()
    if args[:1] == ["app"]:
        return web_start(load())
    if args[:1] == ["web"]:
        return make_server(load()["web"]).serve_forever()
    if args[:1] == ["join"] and len(args) == 2:
        return join(args[1])
    while True:
        try:
            cfg = load()
            header(cfg)
            entries = entries_for(cfg)
            rows = [paint(f"{n}", "1;33") + f"  {label:26}" + paint(HINTS.get(label, ""), 90)
                    for n, (label, _) in enumerate(entries, 1)]
            box("Menu", rows + [paint("0", "1;33") + "  Exit" + " " * 22 + paint("Enter = refresh", 90)])
            v = ask("Choose", optional=True)
            if v == "0":
                return
            if v.isdigit() and 0 < int(v) <= len(entries):
                entries[int(v) - 1][1](cfg)
        except Back:
            continue
        except (KeyboardInterrupt, EOFError):
            return print()
        except Exception as e:
            print(paint("ERROR: " + str(e), 31))


if __name__ == "__main__":
    main()
