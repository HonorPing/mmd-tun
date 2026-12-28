#!/usr/bin/env python3
"""gretun - GRE + x-ui tunnel manager (Iran <-> foreign relays)."""
import base64, collections, contextlib, hashlib, hmac, http.server, io, ipaddress, json, os, re
import secrets, shutil, socket, sqlite3, ssl, subprocess, sys, tempfile, threading, time
import urllib.parse, urllib.request

VERSION = "4.2.0"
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
    if cfg.get("mode") == "view":  # the old read-only mode was removed: offer conversion again
        cfg = dict({k: cfg[k] for k in ("irans", "web") if k in cfg},
                   role="iran", index=1, peers=[], locations=[])
    return cfg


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
    if cfg.get("role") == "iran":
        i = cfg["index"]
        return [(f"gt{p['id']}i{i}", p["ip"], link_ips(p["id"], i)[0],
                 p["id"] * 10 + i, vip(p["id"])) for p in cfg["peers"] if not p.get("external")]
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
        return parse_vless(p["link"], target(p))
    o = json.loads(json.dumps(p["outbound"]))
    st = o["settings"]
    (st["vnext"][0] if st.get("vnext") else st)["address"] = target(p)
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
        if not has_out(p) or not (p.get("relay") or p.get("link")
                                  or any(l["via"] == p["name"] for l in cfg["locations"])):
            continue
        o = outbound(p)
        o["tag"] = "gt-out-" + p["name"]
        outs.append(o)
    ins, rules, seen = [], [], set()
    by_relay = {}
    for loc in cfg["locations"]:
        if loc["via"] == "direct":  # no relay chosen yet: nothing is created for it
            continue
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
            if loc["via"] not in by_relay:  # one routing rule per relay
                by_relay[loc["via"]] = {"type": "field", "inboundTag": [],
                                        "outboundTag": "gt-out-" + loc["via"]}
                rules.append(by_relay[loc["via"]])
            by_relay[loc["via"]]["inboundTag"].append(tag)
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
        wanted = {x["port"] for x in ins}
        for port, tag in adopted.items():
            db.execute("UPDATE inbounds SET enable=? WHERE tag=?", (int(port in wanted), tag))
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
                rule["inboundTag"] = [tag if i == x["tag"] else i for i in rule["inboundTag"]]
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
    if not os.path.exists(XUI_DB):
        raise RuntimeError("x-ui database not found. Install 3x-ui (SQLite) first.")
    xray_test(*build(cfg))
    must("systemctl", "stop", "x-ui")
    try:
        backup = f"{XUI_DB}.gretun-{time.time_ns()}"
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


def target(p):
    """Address to ping for a relay."""
    return p.get("addr") or vip(p["id"])


def adopt(cfg):
    """Take over hand-made tunnels as they are. Reads x-ui and ip only; changes neither."""
    if cfg.get("role") != "iran" or (cfg.get("peers") and not cfg.get("pending")) \
            or not os.path.exists(XUI_DB):
        return cfg
    local, used, locations, net, _, adopted = scan()
    if not used:
        return cfg
    if cfg.get("pending"):  # tunnels left over from an unfinished conversion
        for dev, *_ in tunnels(cfg):
            sh("ip", "link", "del", dev)
    db = sqlite3.connect(f"file:{XUI_DB}?mode=ro", uri=True)
    try:
        t, _ = template(db)
    finally:
        db.close()
    addrs = sh("ip", "-4", "-o", "addr", "show").stdout
    peers = []
    for dev, remote in re.findall(r"^(\S+?): gre/ip\s+remote (\d\S*)",
                                  sh("ip", "tunnel", "show").stdout, re.M):
        m = re.search(rf"\b{re.escape(dev)}(?:@\S+)?\s+inet (\S+)", addrs)
        if re.match(r"gt\d", dev) or not m:
            continue
        own = ipaddress.ip_interface(m.group(1))
        other = next((str(h) for h in own.network.hosts() if h != own.ip), str(own.ip))
        mine = next((u for u in used if u["ip"] == remote), None)
        if mine:
            out = mine["outbound"]
        elif any(gre_of(server_of(u["outbound"])["address"])[0] != dev and server_of(u["outbound"])["address"] == other
                 for u in used):  # same inner IP as another tunnel: unusable
            out = None
        else:  # an unused tunnel may still have an outbound in x-ui
            out = next(({k: o[k] for k in ("protocol", "settings", "streamSettings", "mux") if k in o}
                        for o in t.get("outbounds", [])
                        if o.get("protocol") == "vless" and server_of(o)["address"] == other), None)
        name = mine["name"] if mine else short_name(dev.removeprefix("gre-"), [p["name"] for p in peers])
        peers.append({"id": len(peers) + 1, "name": name, "ip": remote, "link": "", "outbound": out,
                      "dev": dev, "addr": other, "external": True})
    new = {k: v for k, v in cfg.items() if k != "pending"}
    new.update(peers=peers, locations=locations, net=net, adopted=adopted,
               irans=cfg.get("irans") or [local, ""])
    save(new)
    return new


def server_of(o):
    st = o["settings"]
    return st["vnext"][0] if st.get("vnext") else st


# ---------- speed test ----------
TEST_DOWN = "https://speed.cloudflare.com/__down?bytes=25000000"
TEST_UP = "https://speed.cloudflare.com/__up"
TEST_PING = "https://speed.cloudflare.com/__down?bytes=1"
speed = {"thread": None, "rows": [], "now": "", "error": ""}


def test_outbounds(cfg):
    """(name, outbound) for every tunnel that has a VLESS config."""
    return [(p["name"], outbound(p)) for p in cfg["peers"] if has_out(p)]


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
    if peer.get("external") and not (len(irans) > 1 and irans[1]):
        return "This tunnel already exists and is in use. Nothing needed to be built."
    with open(os.path.abspath(__file__), "rb") as f:
        script = f.read()
    ssh_run(peer["ip"], port, user, password, "cat > gretun-join.py", script)
    sudo = "" if user == "root" else "sudo -S -p '' "
    out = ssh_run(peer["ip"], port, user, password,
                  f"{sudo}python3 gretun-join.py join {encode({'id': peer['id'], 'irans': irans})}",
                  (password + "\n").encode() if sudo else b"")
    if peer.get("external"):  # this Iran already has its own tunnel to that server
        return out
    time.sleep(1)
    ok = ping(vip(peer["id"]))
    if not ok:
        return out + "\n\nThe foreign side is configured, but the tunnel does not answer yet."
    return out + "\n\nTunnel is up."


# ---------- menu actions ----------
def join_commands(cfg):
    for p in cfg["peers"]:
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
    return bool(cfg.get("locations")) or any(has_out(p) for p in cfg.get("peers", []))


def add_locations(cfg):
    if not ready(cfg):
        return print("Finish the setup first (Outbounds -> Add outbound).")
    names = ["direct"] + [p["name"] for p in cfg["peers"] if has_out(p)]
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
    other = 2 - cfg["index"]  # list position of the other server
    cfg["irans"][other] = ask_ip("Other Iran server public IP")
    install(cfg)
    join_commands(cfg)
    peers = [{k: v for k, v in p.items() if k not in ("external", "dev", "addr")}
             for p in cfg["peers"]]
    clone = {k: v for k, v in cfg.items() if k not in ("adopted", "web", "dns")}
    clone.update(index=other + 1, peers=peers)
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
    print(f"Updated: {VERSION} -> {v}")
    sys.stdout.flush()
    os.execv(sys.executable, [sys.executable, BIN])


def uninstall(cfg):
    if ask("Remove tunnels and gretun settings? (y/n)", "n") != "y":
        return
    if cfg.get("role") == "iran" and os.path.exists(XUI_DB):
        apply(dict(cfg, peers=[], locations=[], adopted={}))  # leaves your own inbounds alone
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
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;700;800&display=swap" media="print" onload="this.media='all'"><style>
:root{--bg:#f5f6f8;--panel:#fff;--soft:#eef0f4;--line:#e3e6ec;--tx:#111622;--mu:#646d80;--ac:#3461f0;--onac:#fff;--ok:#0f8f62;--bad:#d03a45;--shadow:0 1px 2px #1116220d,0 12px 32px -18px #11162233;color-scheme:light}
:root[data-t=dark]{--bg:#11141b;--panel:#181c25;--soft:#222734;--line:#2a3040;--tx:#eceef4;--mu:#949cae;--ac:#6c8cff;--onac:#0a0f22;--ok:#47d19a;--bad:#ff737d;--shadow:0 16px 40px -24px #000a;color-scheme:dark}
*{box-sizing:border-box;margin:0;padding:0}[hidden]{display:none!important}body{background:var(--bg);color:var(--tx);font:14px/1.75 Vazirmatn,system-ui,"Segoe UI",Tahoma,sans-serif;min-height:100vh;-webkit-font-smoothing:antialiased}
h1{font-size:20px;font-weight:800;letter-spacing:-.01em}h2{font-size:15px;font-weight:700}h3{font-size:13px;font-weight:600;margin-top:20px}p{color:var(--mu);font-size:13px;margin-top:4px}small{color:var(--mu);font-size:12px}.ltr{direction:ltr;unicode-bidi:isolate}
main{max-width:1120px;margin:auto;padding:24px 20px 110px}
.top{position:sticky;top:0;z-index:3;background:color-mix(in srgb,var(--bg) 82%,transparent);backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}
.top>div{max-width:1120px;margin:auto;padding:12px 20px;display:flex;align-items:center;gap:18px}.logo{display:flex;align-items:center;gap:9px;font-weight:800;font-size:17px;direction:ltr}.logo i{display:grid;place-items:center;width:30px;height:30px;border-radius:9px;background:var(--ac);color:var(--onac)}.top .sp{flex:1}
nav{display:flex;gap:3px;padding:3px;background:var(--soft);border-radius:12px}nav button{display:flex;align-items:center;gap:7px;background:none;border:0;color:var(--mu);padding:6px 13px;border-radius:9px}nav button.on{background:var(--panel);color:var(--tx);box-shadow:var(--shadow)}
@media(max-width:760px){nav{position:fixed;left:10px;right:10px;bottom:calc(10px + env(safe-area-inset-bottom));z-index:4;background:var(--panel);border:1px solid var(--line);box-shadow:var(--shadow);border-radius:18px}nav button{flex:1;flex-direction:column;gap:2px;font-size:11px;padding:7px 2px}nav button.on{background:var(--soft)}.top>div{gap:10px}.top{backdrop-filter:none;background:var(--bg)}main{padding-left:10px;padding-right:10px}.card{padding:14px}.board{gap:12px;grid-template-columns:1.35fr 1fr 1fr}.node{padding:7px 5px}.node small{font-size:9.5px;letter-spacing:-.2px}.chip{font-size:11px;padding:0 5px;margin:1px}}
button,.btn{font:inherit;font-weight:500;cursor:pointer;border:1px solid var(--line);border-radius:10px;padding:8px 14px;background:var(--panel);color:var(--tx);transition:background .15s,border-color .15s,transform .1s;text-decoration:none;display:inline-block;text-align:center}button:hover,.btn:hover{border-color:var(--mu)}button:active{transform:scale(.98)}button:disabled{opacity:.55;cursor:wait}
:focus-visible{outline:2px solid var(--ac);outline-offset:2px}
.pri{background:var(--ac);border-color:var(--ac);color:var(--onac);font-weight:700}.pri:hover{filter:brightness(1.08);border-color:var(--ac)}.bad{color:var(--bad)}.ok{color:var(--ok)}.w{display:block;width:100%;margin-top:14px;padding:11px}
svg.i{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:20px;min-width:0;box-shadow:var(--shadow)}.stack{display:grid;gap:16px}.grid{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(min(300px,100%),1fr))}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px}.wrap{flex-wrap:wrap}.grow{flex:1;min-width:0;overflow-wrap:anywhere}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:currentColor;margin-inline-end:6px;box-shadow:0 0 0 3px color-mix(in srgb,currentColor 18%,transparent)}
.chip{display:inline-block;background:var(--soft);border-radius:7px;padding:0 9px;font-size:12px;margin:2px;direction:ltr;font-variant-numeric:tabular-nums}
.step{display:flex;gap:14px;align-items:center;border-top:1px solid var(--line);padding:13px 0}.step:last-child{padding-bottom:0}.num{width:28px;height:28px;border-radius:50%;background:var(--soft);display:grid;place-items:center;font-weight:700;flex:none}
.board{position:relative;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:clamp(22px,7vw,110px);align-items:center;margin-top:18px;background-image:radial-gradient(var(--line) 1px,transparent 1px);background-size:18px 18px;border-radius:12px;padding:14px 4px}
.col{display:grid;gap:10px;position:relative;z-index:1}.node{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:9px 12px;box-shadow:var(--shadow);overflow-wrap:anywhere}.node b{display:block}.node small{display:block;font-size:11px}.node.hub{background:var(--ac);border-color:var(--ac);color:var(--onac)}.node.hub small{color:inherit;opacity:.8}.node.off{border-style:dashed}
#beams{position:absolute;inset:0;width:100%;height:100%;pointer-events:none}#beams path{fill:none;stroke:var(--line);stroke-width:2}#beams path.run{stroke:var(--ac);stroke-dasharray:14 90;stroke-linecap:round;animation:beam 2.4s linear infinite}#beams path.down{stroke:var(--bad);stroke-dasharray:4 6}@keyframes beam{from{stroke-dashoffset:104}to{stroke-dashoffset:0}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:1px;background:var(--line);padding:0;overflow:hidden}.stats div{background:var(--panel);padding:16px 20px}.stats b{display:block;font-size:22px;font-weight:700;font-variant-numeric:tabular-nums}
label{display:block;margin-top:12px;font-size:13px;font-weight:500}input,select,textarea{width:100%;padding:10px 12px;margin-top:5px;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--tx);font:inherit;direction:ltr}input:focus,select:focus,textarea:focus{border-color:var(--ac)}textarea{min-height:110px;font-size:12px}
.login{min-height:100vh;display:grid;place-items:center;padding:20px;background:radial-gradient(700px 420px at 50% 0,color-mix(in srgb,var(--ac) 16%,transparent),transparent 70%)}.login form{width:100%;max-width:360px}.login .logo{justify-content:center;margin-bottom:18px;font-size:22px}
#veil{position:fixed;inset:0;background:#0b0e1580;backdrop-filter:blur(4px);display:flex;align-items:flex-end;justify-content:center;z-index:5}@media(min-width:640px){#veil{align-items:center}}
#sheet{width:100%;max-width:500px;max-height:90vh;overflow:auto;background:var(--panel);border:1px solid var(--line);border-radius:20px 20px 0 0;padding:22px;box-shadow:var(--shadow);animation:rise .18s ease-out}@media(min-width:640px){#sheet{border-radius:20px}}@keyframes rise{from{opacity:0;transform:translateY(14px)}}
pre{direction:ltr;text-align:left;white-space:pre-wrap;word-break:break-all;background:var(--soft);padding:12px;border-radius:10px;font-size:11px;max-height:220px;overflow:auto;margin-top:10px}pre:empty{display:none}
#toast{position:fixed;top:14px;left:14px;right:14px;max-width:440px;margin:auto;background:var(--tx);color:var(--bg);border-radius:12px;padding:10px 16px;z-index:9;white-space:pre-line;box-shadow:var(--shadow)}#toast:empty{display:none}#toast.err{background:var(--bad);color:#fff}
.speedhead{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}.now{display:flex;gap:16px;align-items:center;flex-wrap:wrap}.now b{direction:ltr;unicode-bidi:isolate;font-variant-numeric:tabular-nums}.now select{width:auto;margin:0;padding:5px 10px}
.upc{color:var(--ac)}.dnc{color:var(--mu)}#chart{display:block;width:100%;height:190px;margin-top:14px;direction:ltr}#chart *{vector-effect:non-scaling-stroke}
.totals{display:grid;grid-template-columns:1fr 1fr 1.6fr;border-top:1px solid var(--line);margin-top:12px;padding-top:12px;gap:14px}.totals b{display:block;font-size:17px;direction:ltr;unicode-bidi:isolate;font-variant-numeric:tabular-nums}[dir=rtl] .totals b{text-align:right}@media(max-width:560px){.totals{grid-template-columns:1fr 1fr}}
</style></head><body><div id="top"></div><main id="app"></main><div id="veil" hidden><div id="sheet" role="dialog" aria-modal="true"></div></div><div id="toast" role="status"></div><script>
const T={fa:{pass:"رمز عبور",login:"ورود",logout:"خروج",map:"نقشه",servers:"سرورها",relays:"واسطه‌ها",settings:"تنظیمات",
add:"ایجاد تانل",name:"نام سرور (انگلیسی)",ip:"IP سرور خارج",sshu:"یوزر SSH",sshp:"رمز SSH (ذخیره نمی‌شود)",sshport:"پورت SSH",ports:"پورت‌ها، با کاما",h_add:"تانل روی هر دو طرف ساخته می‌شود و پورت‌ها بعد از انتخاب واسطه فعال می‌شوند. اگر رمز را خالی بگذارید، دستور نصب دستی می‌گیرید.",
h_servers:"سرورهای خارج شما و پورت‌هایشان.",h_relays:"واسطه کانفیگ VLESS یک سرور خارج است. هر تانل از یکی از واسطه‌ها می‌رود.",addrelay:"تعریف واسطه",which:"این کانفیگ مال کدام سرور است",cfg:"لینک VLESS یا JSON (از پنل اصلی، مال همین سرور)",keep:"کانفیگ فعلی بماند",existing:"کانفیگ‌های موجود x-ui",newone:"— کانفیگ جدید —",members:"کدام لوکیشن‌ها از این واسطه رد شوند",needserver:"اول یک تانل ایجاد کنید.",norelay:"هنوز واسطه‌ای ندارید. همه مستقیم وصل می‌شوند.",
direct:"مستقیم",via:"از طریق",on:"وصل",off:"قطع",tunnels:"تانل برقرار",nothing:"هنوز تانلی نیست",allok:"همه‌چیز وصل است",some:"بعضی تانل‌ها قطع‌اند",two:"دو قدم تا اولین تانل",t1:"سرور خارج را اضافه کنید",t2:"واسطه تعریف کنید",h_t2:"هر تانل باید از یک واسطه (VLESS یک سرور خارج) برود.",
editports:"پورت‌ها",edit:"ویرایش",del:"حذف",save:"ذخیره",cancel:"انصراف",yes:"بله",delq:"پورت‌های این سرور غیرفعال و تانلش حذف شود؟",connect:"ساخت دوباره تانل",noports:"بدون پورت",
down:"دریافت",upl:"ارسال",s_one:"۱. واسطه‌ها",s_two:"۲. هر تانل از کدام واسطه برود",h_one:"سرور را انتخاب کنید و کانفیگ VLESS همان سرور را بدهید. مسیر تانل‌ها را بعداً در بخش ۲ انتخاب می‌کنید.",delrelay:"این واسطه حذف شود؟ تانل‌های آن تا انتخاب واسطهٔ دیگر غیرفعال می‌شوند.",nor:"واسطه انتخاب نشده (غیرفعال)",pick:"انتخاب واسطه",user:"نام کاربری",iran:"ایران",relay1:"واسطه",cert:"دانلود گواهی",newpass:"تغییر رمز پنل",short:"رمز باید حداقل ۱۰ حرف باشد",h_cert:"برای اینکه کروم رمز را ذخیره کند، گواهی را دانلود و در سیستم خود به‌عنوان معتبر نصب کنید.",overall:"سرعت کل",peak:"بیشترین",sent:"ارسال‌شده",received:"دریافت‌شده",avg:"میانگین بازه",h_ssl:"گواهی معتبر برای پنل. با توکن کلادفلر (دسترسی Edit zone DNS) رکورد دامنه هم خودکار ساخته می‌شود و پورت ۸۰ لازم نیست.",domain:"دامنهٔ پنل",getssl:"گرفتن SSL",sslwait:"در حال گرفتن گواهی، حدود یک دقیقه…",sslnew:"چند ثانیه صبر کنید، بعد پنل را از این آدرس باز کنید:",open:"باز کردن",cpu:"پردازنده",mem:"حافظه",disk:"دیسک",
xmissing:"x-ui روی این سرور نصب نیست.",install:"نصب x-ui",installing:"در حال نصب، چند دقیقه طول می‌کشد…",failed:"نصب ناموفق بود. گزارش را ببینید.",creds:"ورود به پنل x-ui",copy:"کپی",copied:"کپی شد",restart:"راه‌اندازی مجدد تانل‌ها",theme:"تم روشن / تیره",
speed:"تست سرعت واسطه‌ها",h_speed:"سرعت هر کانفیگ از ایران تا اینترنت. هر کدام تا ۳۰ مگابایت مصرف می‌کند.",start:"شروع تست",testing:"در حال تست",fastest:"سریع‌ترین",failtest:"وصل نشد",
iran2:"ایران دوم",h_iran2:"IP ایران دوم را بدهید؛ دستورها را روی سرورهای خارج و کد را روی ایران دوم وارد کنید. کد محرمانه است.",otherip:"IP ایران دوم",export:"ساخت کد",dns:"انتقال دامنه به این سرور",token:"توکن کلادفلر",zone:"دامنه اصلی",record:"رکورد کامل",
ok:"انجام شد",wait:"در حال انجام…",building:"در حال ساخت تانل، تا یک دقیقه…",clash:"این پورت‌ها در x-ui استفاده شده‌اند. غیرفعال شوند؟",result:"نتیجه"},
en:{pass:"Password",login:"Sign in",logout:"Sign out",map:"Map",servers:"Servers",relays:"Relays",settings:"Settings",
add:"Create tunnel",name:"Server name",ip:"Foreign server IP",sshu:"SSH user",sshp:"SSH password (not stored)",sshport:"SSH port",ports:"Ports, comma separated",h_add:"The tunnel is built on both sides; ports turn on once you pick a relay. Leave the password empty to get a manual command.",
h_servers:"Your foreign servers and their ports.",h_relays:"A relay sends a location's traffic through another server (e.g. Germany through Turkey).",addrelay:"Set up a relay",which:"Which server is this config for",cfg:"VLESS link or JSON (from your main panel, for that server)",keep:"Keep the current config",existing:"Configs already in x-ui",newone:"— new config —",members:"Locations that go through this relay",needserver:"Create a tunnel first.",norelay:"No relay yet. Everything connects directly.",
direct:"Direct",via:"Via",on:"Up",off:"Down",tunnels:"tunnels up",nothing:"No tunnel yet",allok:"Everything is connected",some:"Some tunnels are down",two:"Two steps to your first tunnel",t1:"Add a foreign server",t2:"Set up a relay",h_t2:"Every tunnel goes through a relay (the VLESS of a foreign server).",
editports:"Ports",edit:"Edit",del:"Delete",save:"Save",cancel:"Cancel",yes:"Yes",delq:"Disable this server's ports and remove its tunnel?",connect:"Rebuild tunnel",noports:"No ports",
down:"Received",upl:"Sent",s_one:"1. Relays",s_two:"2. Which relay each tunnel uses",h_one:"Pick the server and give its VLESS config. Choose tunnel routes afterwards in section 2.",delrelay:"Delete this relay? Its tunnels stay off until you pick another.",nor:"No relay chosen (off)",pick:"Choose a relay",user:"Username",iran:"Iran",relay1:"Relay",cert:"Download certificate",newpass:"Change panel password",short:"At least 10 characters",h_cert:"Chrome saves the password only after you install this certificate as trusted on your device.",overall:"Overall speed",peak:"Peak",sent:"Sent",received:"Received",avg:"Average over window",h_ssl:"Trusted certificate for the panel. With a Cloudflare token (Edit zone DNS) the record is created too and port 80 is not needed.",domain:"Panel domain",getssl:"Get SSL",sslwait:"Getting the certificate, about a minute…",sslnew:"Wait a few seconds, then open the panel here:",open:"Open",cpu:"CPU",mem:"Memory",disk:"Disk",
xmissing:"x-ui is not installed on this server.",install:"Install x-ui",installing:"Installing, a few minutes…",failed:"Install failed. See the log.",creds:"x-ui panel sign-in",copy:"Copy",copied:"Copied",restart:"Restart tunnels",theme:"Light / dark theme",
speed:"Relay speed test",h_speed:"Speed of each config from Iran to the internet. Up to 30 MB each.",start:"Start test",testing:"Testing",fastest:"Fastest",failtest:"failed",
iran2:"Second Iran",h_iran2:"Give the second Iran IP; run the commands on the foreign servers and paste the code on the second Iran. The code is secret.",otherip:"Second Iran IP",export:"Make code",dns:"Point the domain to this server",token:"Cloudflare token",zone:"Zone",record:"Full record",
ok:"Done",wait:"Working…",building:"Building the tunnel, up to a minute…",clash:"These ports are used in x-ui. Disable them?",result:"Result"}};
let lang="fa",theme=matchMedia("(prefers-color-scheme: light)").matches?"light":"dark",tab="map",S=null,timer;try{lang=localStorage.lang||"fa";theme=localStorage.theme||theme}catch(e){}
const $=id=>document.getElementById(id),t=k=>T[lang][k],val=id=>$(id).value.trim();
const esc=v=>String(v).replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
const size=n=>{const u=["B","KB","MB","GB","TB"];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+" "+u[i]};
const icons={map:"M9 4L3 6v14l6-2 6 2 6-2V4l-6 2zM9 4v14M15 6v14",servers:"M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01",relays:"M5 19a2 2 0 100-4 2 2 0 000 4zM19 9a2 2 0 100-4 2 2 0 000 4zM12 14a2 2 0 100-4 2 2 0 000 4zM6.500 16l4-3M13.500 11l4-3",settings:"M4 7h10M18 7h2M4 17h2M10 17h10M16 5v4M8 15v4"};
const icon=k=>`<svg class="i" viewBox="0 0 24 24"><path d="${icons[k]}"/></svg>`;
function toast(m,err){clearTimeout(timer);const e=$("toast");e.textContent=m;e.className=err?"err":"";if(m)timer=setTimeout(()=>e.textContent="",err?9000:3000)}
function busy(m){toast(m);clearTimeout(timer)}
async function api(a,d={}){const r=await fetch("api/"+a,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(d)});
const j=await r.json();if(r.status==401&&a!="login"){S=null;closeSheet();draw()}if(!r.ok)throw Error(j.error||r.status);return j}
function sheet(h){$("sheet").innerHTML=h;$("veil").hidden=false}
function closeSheet(){$("veil").hidden=true;$("sheet").innerHTML=""}
$("veil").onclick=e=>{if(e.target.id=="veil")closeSheet()};addEventListener("keydown",e=>{if(e.key=="Escape")closeSheet()});
async function call(a,d){let j=await api(a,d);if(j.clash){if(!confirm(t("clash")+" "+j.clash))throw Error(t("cancel"));j=await api(a,{...d,replace:true})}return j}
async function run(btn,a,d={},out,msg){if(btn)btn.disabled=true;busy(t(msg||"wait"));
try{const j=await call(a,d);if(out){$(out).textContent=j.text;toast(t("ok"))}else{closeSheet();await load();toast(t("ok"));if(j.text)sheet(`<h2>${t("result")}</h2><pre>${esc(j.text)}</pre>`)}}
catch(e){toast(e.message,true)}finally{if(btn)btn.disabled=false}}
const field=(id,label,type="text",v="")=>`<label>${t(label)}<input id="${id}" type="${type}" value="${esc(v)}" autocapitalize="off" autocomplete="off"></label>`;
const state=ok=>`<span class="${ok?"ok":"bad"}"><span class="dot"></span>${t(ok?"on":"off")}</span>`;
const chips=p=>p.map(x=>`<span class="chip">${x}</span>`).join("")||`<small>${t("noports")}</small>`;
/* one "server" = a tunnel plus the ports whose target is that server */
function servers(){const used=new Set();const list=S.peers.map(p=>{const locs=S.locations.filter(l=>l.address==p.ip);locs.forEach(l=>used.add(l));return {name:p.name,ip:p.ip,peer:p,locs}});
S.locations.filter(l=>!used.has(l)).forEach(l=>{let s=list.find(x=>x.ip==l.address);if(!s){s={name:l.name,ip:l.address,peer:null,locs:[]};list.push(s)}s.locs.push(l)});
return list.map(s=>({...s,ports:s.locs.flatMap(l=>l.ports),via:(s.locs.find(l=>l.via!="direct"&&l.via!=s.name)||s.locs[0]||{}).via||"direct"}))}
const viaName=(s,l)=>l.via=="direct"?`<span class="bad">${t("nor")}</span>`:t("via")+" "+esc(l.via);
function addSheet(){sheet(`<h2>${t("add")}</h2><p>${t("h_add")}</p>${field("rn","name")}${field("ri","ip")}${field("su","sshu","text","root")}${field("sp_","sshp","password")}${field("so","sshport","text","22")}${field("wp","ports")}<button class="pri w" onclick="create(this)">${t("add")}</button>`)}
async function create(btn){const d={name:val("rn").toLowerCase(),ip:val("ri"),ssh_user:val("su"),ssh_pass:$("sp_").value,ssh_port:val("so")},ports=val("wp");
btn.disabled=true;busy(t("building"));try{const have=S.peers.find(p=>p.name==d.name&&p.ip==d.ip);let j={};
if(!have)j=await api("relay",d);else if(d.ssh_pass)j=await api("deploy",d);
if(ports){const old=S.locations.find(l=>l.name==d.name);await call("location",{name:d.name,address:d.ip,ports,via:old?old.via:"direct"})}
closeSheet();await load();toast(t("ok"));if(j.text)sheet(`<h2>${t("result")}</h2><pre>${esc(j.text)}</pre>`);else if(!d.ssh_pass&&!have){sheet(`<h2>${t("result")}</h2><pre id="oc"></pre>`);run(null,"commands",{},"oc")}}
catch(e){await load();toast(e.message,true)}finally{btn.disabled=false}}
function portSheet(i,k){const s=servers()[i],l=s.locs[k]||{ports:[]};
sheet(`<h2>${t("editports")}: ${esc(s.name)}</h2>${field("wp","ports","text",l.ports.join(","))}<button class="pri w" onclick="savePorts(this,${i},${k})">${t("save")}</button>`)}
function savePorts(b,i,k){const s=servers()[i],l=s.locs[k]||{name:s.name,address:s.ip,via:"direct"};run(b,"location",{name:l.name,address:l.address,via:l.via,ports:val("wp")})}
function delServer(i){const s=servers()[i];if(confirm(s.name+": "+t("delq")))run(null,"delserver",{name:s.peer?s.peer.name:"",ip:s.ip})}
function deploySheet(i){const s=servers()[i];sheet(`<h2>${t("connect")}: ${esc(s.name)}</h2>${field("su","sshu","text","root")}${field("sp_","sshp","password")}${field("so","sshport","text","22")}<button class="pri w" onclick="run(this,'deploy',{name:servers()[${i}].peer.name,ssh_user:val('su'),ssh_pass:$('sp_').value,ssh_port:val('so')},null,'building')">${t("connect")}</button>`)}
let tags=[];
async function relaySheet(name){if(!S.peers.length){toast(t("needserver"),true);return addSheet()}try{tags=(await api("outbounds")).tags}catch(e){tags=[]}
sheet(`<h2>${t("addrelay")}</h2><p>${t("h_one")}</p><label>${t("which")}<select id="rp" onchange="relayForm()">${S.peers.map(p=>`<option ${p.name==name?"selected":""}>${esc(p.name)}</option>`).join("")}</select></label><div id="rf"></div>`);relayForm()}
function relayForm(){const p=S.peers.find(x=>x.name==val("rp"));
$("rf").innerHTML=`${p.out||tags.length?`<label>${t("existing")}<select id="kf"><option value="">${p.out?t("keep"):t("newone")}</option>${tags.map(x=>`<option>${esc(x)}</option>`).join("")}</select></label>`:""}
<label>${t("cfg")}<textarea id="kl" spellcheck="false" placeholder="vless://…"></textarea></label><button class="pri w" onclick="run(this,'via',{name:val('rp'),link:val('kl'),from:$('kf')?$('kf').value:''})">${t("save")}</button>`}
function delRelay(n){if(confirm(n+": "+t("delrelay")))run(null,"relay_del",{name:n})}
function setRoute(el,i){const l=S.locations[i];el.disabled=true;run(null,"route",{name:l.name,via:el.value}).then(draw)}
function scene(){const rel=S.peers.filter(p=>p.relay),list=servers();
const relNodes=rel.map(p=>`<div class="node" data-r="${esc(p.name)}"><b><span class="${p.up?"ok":"bad"}"><span class="dot"></span></span>${esc(p.name)}</b><small>${t("relay1")}${p.ms!=null?` <span class="ltr">${Math.round(p.ms)} ms</span>`:""}</small></div>`).join("")||`<div class="node off"><small>${t("norelay")}</small></div>`;
const srv=list.map((s,i)=>`<div class="node ${s.locs.every(l=>l.via=="direct")?"off":""}" data-s="${i}"><b>${esc(s.name)}</b><small class="ltr">${esc(s.ip)}</small>${chips(s.ports)}</div>`).join("")||`<div class="node off"><small>${t("nothing")}</small></div>`;
return `<div class="board" id="board"><svg id="beams"></svg><div class="col"><div class="node hub" id="hub"><b>${t("iran")}</b><small class="ltr">${esc(S.ip)}</small></div></div><div class="col">${relNodes}</div><div class="col">${srv}</div></div>`}
function beams(){const svg=$("beams");if(!svg)return;const box=$("board").getBoundingClientRect(),rtl=lang=="fa";
const pt=(el,end)=>{const r=el.getBoundingClientRect(),right=end!=rtl;return [(right?r.right:r.left)-box.left,r.top+r.height/2-box.top]};
const line=(a,b,up)=>{const [x1,y1]=pt(a,true),[x2,y2]=pt(b,false),m=(x1+x2)/2,d=`M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}`;return `<path d="${d}"/><path class="${up?"run":"down"}" d="${d}"/>`};
let h="";const relEl=n=>[...document.querySelectorAll("[data-r]")].find(e=>e.dataset.r==n);
S.peers.filter(p=>p.relay).forEach(p=>h+=line($("hub"),relEl(p.name),p.up));
servers().forEach((s,i)=>new Set(s.locs.map(l=>l.via)).forEach(v=>{const a=relEl(v),p=S.peers.find(x=>x.name==v);if(a)h+=line(a,document.querySelector(`[data-s="${i}"]`),p.up&&(!s.peer||s.peer.up))}));
svg.innerHTML=h}
addEventListener("resize",beams);document.fonts.ready.then(beams);
function xui(){if(S.xui.installed)return "";return `<div class="card"><h2 class="bad">x-ui</h2><p>${t("xmissing")}</p><button class="pri w" id="ib" onclick="installXui()">${t("install")}</button><p id="ist"></p><pre id="log"></pre></div>`}
function installXui(){api("xui_install").then(poll).catch(e=>toast(e.message,true))}
async function poll(){let x;try{x=await api("xui_log")}catch(e){return}if($("log"))$("log").textContent=x.log;if($("ist"))$("ist").textContent=x.running?t("installing"):x.failed?t("failed"):"";if($("ib"))$("ib").disabled=x.running;if(x.running)setTimeout(poll,3000);else if(x.installed&&S&&!S.xui.installed)load()}
const step=(n,title,hint,btn)=>`<div class="step"><span class="num">${n}</span><div class="grow"><b>${t(title)}</b>${hint?`<p>${t(hint)}</p>`:""}</div>${btn||""}</div>`;
const pages={
map:()=>{const up=S.peers.filter(p=>p.up).length,n=S.peers.length;return `${xui()}${n?"":`<div class="card"><h2>${t("two")}</h2>${step(1,"t1","h_add",`<button class="pri" onclick="addSheet()">${t("add")}</button>`)}${step(2,"t2","h_t2")}</div>`}
<div class="card"><h2>${t(!n?"nothing":up==n?"allok":"some")}</h2><small>${up} / ${n} ${t("tunnels")}</small>${scene()}</div>
<div class="card" id="traffic">${speedCard()}</div>
<div class="card stats">${["cpu","mem","disk"].map(k=>`<div><small>${t(k)}</small><b>${S.metrics[k]}%</b></div>`).join("")}</div>`},
servers:()=>`${xui()}<div class="grid">${servers().map((s,i)=>`<div class="card"><div class="row"><div class="grow"><h2>${esc(s.name)}</h2><small class="ltr">${esc(s.ip)}</small></div>${s.peer?state(s.peer.up):""}</div>
${(s.locs.length?s.locs:[null]).map((l,k)=>`<div class="step"><div class="grow">${l?chips(l.ports)+`<br><small>${viaName(s,l)}</small>`:`<small>${t("noports")}</small>`}</div><button onclick="portSheet(${i},${k})">${t("editports")}</button></div>`).join("")}${s.peer&&s.peer.ms!=null?`<p class="ltr">${Math.round(s.peer.ms)} ms</p>`:""}
<div class="row wrap" style="margin-top:12px">${s.peer?`<button onclick="deploySheet(${i})">${t("connect")}</button>`:""}<button class="bad" onclick="delServer(${i})">${t("del")}</button></div></div>`).join("")}</div>`,
relays:()=>{const rel=S.peers.filter(p=>p.relay);
return `<h2>${t("s_one")}</h2>${rel.length?`<div class="grid">${rel.map(p=>`<div class="card"><div class="row"><h2>${esc(p.name)}</h2>${state(p.up)}</div><small class="ltr">${esc(p.ip)}</small>
<div class="row wrap" style="margin-top:12px"><button onclick="relaySheet('${esc(p.name)}')">${t("edit")}</button><button class="bad" onclick="delRelay('${esc(p.name)}')">${t("del")}</button></div></div>`).join("")}</div>`:`<div class="card"><p>${t("norelay")}</p></div>`}
<button class="pri w" style="margin:0" onclick="relaySheet()">+ ${t("addrelay")}</button>
<h2>${t("s_two")}</h2><div class="card">${S.locations.map((l,i)=>{const opts=rel,cur=opts.some(p=>p.name==l.via)?l.via:"direct";
return `<div class="step"><div class="grow"><b>${esc(l.name)}</b> <small class="ltr">${esc(l.address)}</small><br>${chips(l.ports)}</div><select style="width:150px" aria-label="${t("via")} ${esc(l.name)}" onchange="setRoute(this,${i})"><option value="direct">${t("pick")}</option>${opts.map(p=>`<option value="${esc(p.name)}" ${cur==p.name?"selected":""}>${t("via")} ${esc(p.name)}</option>`).join("")}</select></div>`}).join("")||`<p>${t("needserver")}</p>`}</div>
<div class="card"><h2>${t("speed")}</h2><p>${t("h_speed")}</p><button class="w" onclick="api('speed_start').then(speedPoll).catch(e=>toast(e.message,true))">${t("start")}</button><div id="sp"></div></div>`},
settings:()=>`${xui()}<div class="grid">${S.xui.installed&&S.xui.creds?`<div class="card"><h2>x-ui</h2><p>${t("creds")}</p><pre id="cr">${esc(S.xui.creds)}</pre><button class="w" onclick="copy('cr')">${t("copy")}</button></div>`:""}
<div class="card"><h2>${t("iran2")}</h2><p>${t("h_iran2")}</p>${field("oi","otherip","text",S.other)}<button class="w" onclick="run(this,'iran2',{ip:val('oi')},'oe')">${t("export")}</button><pre id="oe"></pre><button class="w" onclick="copy('oe')">${t("copy")}</button></div>
<div class="card"><h2>${t("dns")}</h2>${field("dt","token","password")}${field("dz","zone")}${field("dn","record")}<button class="w" onclick="run(this,'dns',{token:val('dt'),zone:val('dz'),name:val('dn')})">${t("save")}</button></div>
<div class="card"><h2>SSL</h2><p>${t("h_ssl")}</p>${field("sd","domain")}${field("st","token","password")}<button class="pri w" onclick="getSsl(this)">${t("getssl")}</button><pre id="ssl"></pre></div>
<form class="card" onsubmit="changePass();return false"><h2>${t("newpass")}</h2><input name="username" autocomplete="username" value="admin" hidden><label>${t("pass")}<input id="np" type="password" autocomplete="new-password" minlength="10"></label><button class="w" type="submit">${t("save")}</button><p>${t("h_cert")}</p><a class="btn w" href="gretun.crt" download>${t("cert")}</a></form>
<div class="card"><button class="w" style="margin:0" onclick="run(this,'restart')">${t("restart")}</button><button class="w" onclick="setTheme()">${t("theme")}</button><button class="w bad" onclick="run(this,'logout')">${t("logout")}</button></div></div>`};
async function copy(id){try{await navigator.clipboard.writeText($(id).textContent);toast(t("copied"))}catch(e){toast(e.message,true)}}
async function speedPoll(){let x;try{x=await api("speed")}catch(e){return}if(!$("sp"))return;
$("sp").innerHTML=x.rows.map((r,i)=>`<div class="step"><div class="grow"><b>${esc(r.name)}</b> ${!x.running&&i==0&&r.down?`<small class="ok">${t("fastest")}</small>`:""}</div><small class="ltr">${r.ms==null?t("failtest"):"↓ "+r.down+"  ↑ "+r.up+" Mbps · "+r.ms+" ms"}</small></div>`).join("")+(x.running?`<p>${t("testing")} ${esc(x.now)}…</p>`:x.error?`<p class="bad">${esc(x.error)}</p>`:"");if(x.running)setTimeout(speedPoll,2000)}
let tr=null,win=120;try{win=+localStorage.win||120}catch(e){}
function chart(){const p=tr?tr.points:[],W=600,H=180,max=Math.max(1024,...p.flat())*1.1,n=p.length;
const xy=(v,i)=>[n<2?W:i*W/(n-1),H-4-v/max*(H-12)];
const path=k=>p.map((row,i)=>{const [x,y]=xy(row[k],i);if(!i)return `M${x} ${y}`;const [a,b]=xy(p[i-1][k],i-1),m=(a+x)/2;return `C${m} ${b} ${m} ${y} ${x} ${y}`}).join("");
const series=(k,c,avg)=>n<2?"":`<path d="${path(k)}L${W} ${H}L0 ${H}Z" fill="var(${c})" opacity=".09"/><path d="${path(k)}" fill="none" stroke="var(${c})" stroke-width="1.6"/><line x1="0" x2="${W}" y1="${xy(avg,0)[1]}" y2="${xy(avg,0)[1]}" stroke="var(${c})" stroke-dasharray="1 5" stroke-linecap="round" stroke-width="1.6"/>`;
return `<svg id="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${[1,2,3,4].map(i=>`<line x1="0" x2="${W}" y1="${i*H/5}" y2="${i*H/5}" stroke="var(--line)" stroke-dasharray="4 4"/>`).join("")}${series(1,"--mu",tr?tr.avg_down:0)}${series(0,"--ac",tr?tr.avg_up:0)}</svg>`}
function speedCard(){const x=tr||{up:0,down:0,peak:0,sent:0,received:0,avg_up:0,avg_down:0};
return `<div class="speedhead"><div><h2>${t("overall")}</h2><small>${t("peak")} <span class="ltr">${size(x.peak)}/s</span></small></div><div class="now"><span class="upc">↑ ${t("upl")} <b>${size(x.up)}/s</b></span><span class="dnc">↓ ${t("down")} <b>${size(x.down)}/s</b></span>
<select aria-label="${t("overall")}" onchange="setWin(this.value)">${[[120,"2m"],[600,"10m"],[3600,"1h"]].map(([v,l])=>`<option value="${v}" ${v==win?"selected":""}>${l}</option>`).join("")}</select></div></div>${chart()}
<div class="totals"><div><small>${t("sent")}</small><b>${size(x.sent)}</b></div><div><small>${t("received")}</small><b>${size(x.received)}</b></div><div><small>${t("avg")}</small><b>↑ ${size(x.avg_up)}/s   ↓ ${size(x.avg_down)}/s</b></div></div>`}
async function pull(){if(!S||tab!="map"||document.hidden)return;try{tr=await api("traffic",{window:win})}catch(e){return}const el=$("traffic");if(el&&!el.contains(document.activeElement))el.innerHTML=speedCard()}
function setWin(v){win=+v;try{localStorage.win=v}catch(e){}document.activeElement.blur();pull()}
setInterval(pull,2000);
async function load(){try{S=await api("state")}catch(e){S=null}draw();pull();if(S&&!S.xui.installed)poll()}
function go(x){tab=x;draw();scrollTo(0,0);if(x=="relays")speedPoll()}
function setLang(){lang=lang=="fa"?"en":"fa";try{localStorage.lang=lang}catch(e){}draw()}
function setTheme(){theme=theme=="dark"?"light":"dark";try{localStorage.theme=theme}catch(e){}draw()}
const logo=`<span class="logo"><i>${icon("relays")}</i>gretun</span>`;
function draw(){const h=document.documentElement;h.lang=lang;h.dir=lang=="fa"?"rtl":"ltr";h.dataset.t=theme;const lb=`<button type="button" onclick="setLang()">${lang=="fa"?"EN":"فا"}</button>`;
const app=$("app");app.style.cssText=S?"":"max-width:none;padding:0";
if(!S){$("top").innerHTML="";app.innerHTML=`<div class="login"><form class="card" method="post" action="#" onsubmit="login();return false">${logo}
<label>${t("user")}<input name="username" autocomplete="username" value="admin" readonly></label><label>${t("pass")}<input id="pw" name="password" type="password" autocomplete="current-password" required autofocus></label>
<button class="pri w" type="submit">${t("login")}</button><div class="row" style="margin-top:14px"><a href="gretun.crt" download><small>${t("cert")}</small></a>${lb}</div></form></div>`;return}
$("top").innerHTML=`<div class="top"><div>${logo}<nav>${["map","servers","relays","settings"].map(k=>`<button class="${tab==k?"on":""}" onclick="go('${k}')">${icon(k)}${t(k)}</button>`).join("")}</nav><span class="sp"></span>${lb}</div></div>`;
app.innerHTML=`<div class="row" style="margin-bottom:18px"><div><h1>${t(tab)}</h1><small>${tab=="servers"?t("h_servers"):tab=="relays"?t("h_relays"):`<span class="ltr">v${esc(S.version)}</span>`}</small></div>${tab=="map"||tab=="servers"?`<button class="pri" onclick="addSheet()">+ ${t("add")}</button>`:""}</div><div class="stack">${pages[tab]()}</div>`;beams()}
async function login(){try{await api("login",{password:$("pw").value});await load()}catch(e){toast(e.message,true)}}
async function getSsl(b){const d={domain:val("sd"),token:val("st")};if(!d.domain)return;b.disabled=true;busy(t("sslwait"));
try{const j=await api("ssl",d);toast(t("ok"));sheet(`<h2>SSL ✓</h2><p>${t("sslnew")}</p><pre>${esc(j.text)}</pre><a class="btn pri w" href="${esc(j.text)}">${t("open")}</a>`)}catch(e){toast(e.message,true)}finally{b.disabled=false}}
function changePass(){const v=$("np").value;if(v.length<10)return toast(t("short"),true);api("password",{password:v}).then(()=>toast(t("ok"))).catch(e=>toast(e.message,true))}
setInterval(async()=>{if(S&&tab=="map"&&!document.hidden&&S.xui.installed&&$("veil").hidden){try{S=await api("state");if(tab=="map")draw()}catch(e){}}},4000);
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
            return {"text": f"Server saved, but SSH setup failed: {e}\nUse 'Connect' on its card to retry."}
    cfg = load()
    if cfg.get("role") != "iran":
        raise ValueError("Set up this server from the terminal first")
    cfg = adopt(cfg)
    text = lambda k: str(d.get(k, "")).strip()
    relays = [p["name"] for p in cfg["peers"]]
    if name == "outbounds":
        return {"tags": [o["tag"] for o in xui_outbounds()]}
    if name in ("link", "relay", "via") and text("from"):  # copy an outbound that x-ui already has
        o = next((o for o in xui_outbounds() if o["tag"] == text("from")), None)
        if not o:
            raise ValueError("Outbound not found")
        d = dict(d, link=json.dumps(o), **{"from": ""})
    if name == "state":
        outs = with_outbound(cfg)
        return {"index": cfg["index"], "ip": cfg["irans"][cfg["index"] - 1],
                "xui": xui_state(cfg), "other": cfg["irans"][2 - cfg["index"]],
                "version": VERSION, "metrics": metrics(), "time": time.time(),
                "peers": [{"name": p["name"], "ip": p["ip"], "out": p["name"] in outs,
                           "relay": bool(p.get("relay") or p.get("link")) or any(
                               l["via"] == p["name"] for l in cfg["locations"]), **relay_stats(cfg, p)}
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
        if via != "direct" and not any(p["name"] == via and has_out(p) for p in cfg["peers"]):
            raise ValueError("Set up this relay first")
        if via not in relays + ["direct"] or used & set(ports) or len(set(ports)) != len(ports) \
                or not all(0 < p < 65536 for p in ports):
            raise ValueError("Invalid outbound or port (already used?)")
        cfg["locations"] = [l for l in cfg["locations"] if l["name"] != lname]
        cfg["locations"].append({"name": lname, "address": addr, "ports": ports, "via": via})
        return commit_xui(cfg, d)
    if name == "delete":
        cfg["locations"] = [l for l in cfg["locations"] if l["name"] != text("name")]
        return commit_xui(cfg, d)
    if name in ("via", "route", "relay_del"):
        key = text("via") if name == "route" else text("name")
        p = next((p for p in cfg["peers"] if p["name"] == key), None)
        if name == "route":  # which relay one location goes through
            loc = next((l for l in cfg["locations"] if l["name"] == text("name")), None)
            if not loc or (key != "direct" and not (p and has_out(p))):
                raise ValueError("Add this relay first")
            loc["via"] = key
        elif not p:
            raise ValueError("Server not found")
        elif name == "via":
            if text("link"):
                parse_vless(text("link"), target(p))
                p["link"] = text("link")
                p.pop("outbound", None)
            if not has_out(p):
                raise ValueError("Give the VLESS config of this server")
            p["relay"] = True
        else:
            for l in cfg["locations"]:
                if l["via"] == key:
                    l["via"] = "direct"
            p.pop("relay", None)
            p["link"] = ""
            if not p.get("external"):
                p.pop("outbound", None)
        return commit_xui(cfg, d)
    if name == "delserver":
        p = next((p for p in cfg["peers"] if p["name"] == text("name")), None)
        cfg["locations"] = [l for l in cfg["locations"] if l["address"] != text("ip")]
        if p:
            for l in cfg["locations"]:
                if l["via"] == p["name"]:
                    l["via"] = "direct"
        if os.path.exists(XUI_DB):
            clash = apply(cfg, replace=False, interactive=False)
            if clash:
                raise ValueError("Port conflict in x-ui")
        if p:
            if not p.get("external"):
                sh("ip", "link", "del", f"gt{p['id']}i{cfg['index']}")
            cfg["peers"] = [x for x in cfg["peers"] if x is not p]
        save(cfg)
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
    if name == "ssl":
        if not cfg.get("web"):
            raise ValueError("Start the Mini App from the terminal first")
        return {"text": get_cert(cfg, text("domain"), text("token"))}
    if name == "relay":
        rname = text("name").lower()
        if not re.fullmatch(NAME_RE, rname) or rname in relays:
            raise ValueError("Invalid or duplicate name")
        j = max([p["id"] for p in cfg["peers"]], default=0) + 1
        if text("link"):
            parse_vless(text("link"), vip(j))
        cfg["peers"].append({"id": j, "name": rname, "ip": check_ip(text("ip")), "link": text("link")})
        install(cfg)
        return commit_xui(cfg, d) if text("link") else {}
    if name == "commands":
        return {"text": command_text(cfg)}
    if name == "iran2":
        cfg["irans"][2 - cfg["index"]] = check_ip(text("ip"))
        install(cfg)
        peers = [{k: v for k, v in p.items() if k not in ("external", "dev", "addr")}
                 for p in cfg["peers"]]
        clone = {k: v for k, v in cfg.items() if k not in ("adopted", "web", "dns")}
        code = encode(dict(clone, index=3 - cfg["index"], peers=peers))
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
    return {p["name"] for p in cfg["peers"] if has_out(p)}


def pw_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200000).hex()


# ---------- traffic (counted the same way as the x-ui overview) ----------
VIRTUAL_IFACES = ("loopback", "docker", "br-", "veth", "virbr", "tun", "tap", "wg", "tailscale", "zt")
history = collections.deque(maxlen=1800)  # one hour of 2 second samples


def net_totals():
    """(sent, received) bytes since boot over the interfaces x-ui counts."""
    sent = received = 0
    with open("/proc/net/dev") as f:
        for line in f.readlines()[2:]:
            name, data = line.split(":", 1)
            name = name.strip()
            if name in ("lo", "lo0") or name.startswith(VIRTUAL_IFACES):
                continue
            v = data.split()
            received += int(v[0])
            sent += int(v[8])
    return sent, received


def sample_traffic(last):
    now, totals = time.time(), net_totals()
    if last:
        dt = now - last[0]
        history.append((now, max(0, totals[0] - last[1][0]) / dt, max(0, totals[1] - last[1][1]) / dt))
    return now, totals


def watch_traffic():
    last = None
    while True:
        try:
            last = sample_traffic(last)
        except (OSError, ValueError, IndexError, ZeroDivisionError):
            last = None
        time.sleep(2)


def traffic(window):
    window = window if window in (120, 600, 3600) else 120
    rows = [x for x in list(history) if x[0] >= time.time() - window]
    step = max(1, -(-len(rows) // 60))  # at most 60 points on the chart
    points = [[sum(x[k] for x in rows[i:i + step]) / len(rows[i:i + step]) for k in (1, 2)]
              for i in range(0, len(rows), step)]
    sent, received = net_totals()
    return {"points": points, "sent": sent, "received": received,
            "up": rows[-1][1] if rows else 0, "down": rows[-1][2] if rows else 0,
            "peak": max((max(x[1], x[2]) for x in rows), default=0),
            "avg_up": sum(x[1] for x in rows) / len(rows) if rows else 0,
            "avg_down": sum(x[2] for x in rows) / len(rows) if rows else 0}


# ---------- trusted certificate for the mini app ----------
ACME = env("GT_ACME", "/root/.acme.sh/acme.sh")


def point_record(token, domain, ip):
    """Create or update the A record in the Cloudflare zone that owns the domain."""
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        zones = cf(token, "GET", "/zones?name=" + ".".join(parts[i:]))
        if zones:
            path = f"/zones/{zones[0]['id']}/dns_records"
            found = cf(token, "GET", f"{path}?type=A&name={domain}")
            body = {"type": "A", "name": domain, "content": ip, "ttl": 60, "proxied": False}
            return cf(token, "PUT" if found else "POST",
                      path + ("/" + found[0]["id"] if found else ""), body)
    raise ValueError("This Cloudflare token has no access to the zone of that domain")


def get_cert(cfg, domain, token=""):
    """Let's Encrypt certificate: DNS-01 with a Cloudflare token, else HTTP-01 on port 80."""
    domain = domain.strip().lower()
    if not re.fullmatch(r"([a-z0-9-]+\.)+[a-z]{2,}", domain):
        raise ValueError("Invalid domain")
    ip = cfg["irans"][cfg["index"] - 1]
    env_ = dict(os.environ, HOME="/root")
    if token:
        env_["CF_Token"] = token
        try:
            point_record(token, domain, ip)
        except (OSError, KeyError) as e:
            raise ValueError(f"Cloudflare API failed: {e}")
    elif not shutil.which("socat"):
        raise ValueError("Without a Cloudflare token port 80 and socat are needed: apt install socat")

    def step(*cmd, data=None, ok=(0,)):
        try:
            res = subprocess.run(cmd, input=data, env=env_, capture_output=True, timeout=300)
        except subprocess.TimeoutExpired:
            raise ValueError("Certificate request timed out")
        if res.returncode not in ok:
            raise ValueError((res.stdout + res.stderr).decode(errors="replace")[-700:])

    if not os.path.exists(ACME):
        with urllib.request.urlopen("https://get.acme.sh", timeout=60) as resp:
            step("sh", data=resp.read())
    how = ["--dns", "dns_cf"] if token else ["--standalone"]
    step(ACME, "--issue", *how, "-d", domain, "--server", "letsencrypt", ok=(0, 2))  # 2: still valid
    # restart a few seconds later, so the answer to this request still arrives
    step(ACME, "--install-cert", "-d", domain, "--fullchain-file", CONF_DIR + "/web.crt",
         "--key-file", CONF_DIR + "/web.key",
         "--reloadcmd", "systemd-run --on-active=5 systemctl restart gretun-web")
    os.chmod(CONF_DIR + "/web.key", 0o600)
    cfg["web"]["domain"] = domain
    save(cfg)
    return f"https://{domain}:{cfg['web']['port']}/{cfg['web']['path']}/"


def ssl_menu(cfg):
    if not cfg.get("web"):
        return print("Start the Mini App first.")
    domain = ask("Domain for the panel, e.g. panel.example.com")
    token = ask("Cloudflare API token (Enter = use port 80 instead)", optional=True)
    print("Requesting the certificate, about a minute...")
    print("New panel link:", get_cert(cfg, domain, token))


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
                                 f"gt={cookie}; Path={base}; Max-Age=43200; HttpOnly; Secure; SameSite=Strict")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == base + "gretun.crt":  # public part only
                with open(CONF_DIR + "/web.crt") as f:
                    return self.reply(200, f.read(), "application/x-x509-ca-cert")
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
                if name == "traffic":  # not behind the lock: keeps updating during long jobs
                    return self.reply(200, traffic(int(d.get("window", 120))))
                if name == "password":
                    new = str(d.get("password", ""))
                    if len(new) < 10:
                        raise ValueError("At least 10 characters")
                    with lock:
                        web["salt"] = secrets.token_hex(16)
                        web["hash"] = pw_hash(new, web["salt"])
                        cfg = load()
                        cfg["web"] = web
                        save(cfg)
                    for other in [x for x in sessions if x != token]:
                        sessions.pop(other, None)
                    return self.reply(200, {})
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
    cfg = {"role": "iran", "index": 1, "irans": [ip, ""], "peers": [], "locations": []}
    install(cfg)
    return cfg


def web_start(cfg, reset=False):
    if not cfg:
        cfg = first_config()
    if cfg.get("role") != "iran":
        return print("The mini app runs on an Iran server.")
    web = cfg.get("web") or {"port": 20000 + secrets.randbelow(30000),
                             "path": secrets.token_hex(8)}
    password = None
    if reset or not web.get("hash"):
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
    print(f"  Link:     https://{web.get('domain') or ip}:{web['port']}/{web['path']}/")
    print(f"  Password: {password or 'unchanged (use New password in this menu to reset it)'}")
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
    if not cfg:
        return [("Start the Mini App (do everything there)", web_start),
                ("Set up this server as Iran in the terminal", setup_iran),
                ("Copy setup from the first Iran server", lambda c: import_iran())] + tools
    tools = [("Restart tunnels", up)] + tools
    if cfg["role"] == "foreign":
        return tools
    locations = [("Add or edit", add_locations), ("Remove", remove_location)]
    relays = [("Add outbound / finish setup", setup_iran), ("Change VLESS link", change_link),
              ("Show install commands", join_commands)]
    backup = [("Add second Iran / show its code", second_iran),
              ("Point domain to THIS server", switch_dns)]
    app = [("Start / show link", web_start), ("New password", lambda c: web_start(c, True)), ("SSL certificate (domain)", ssl_menu), ("Stop", web_stop)]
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
        threading.Thread(target=watch_traffic, daemon=True).start()
        return make_server(load()["web"]).serve_forever()
    if args[:1] == ["join"] and len(args) == 2:
        return join(args[1])
    while True:
        try:
            cfg = load()
            try:
                cfg = adopt(cfg)
            except Exception as e:
                print(paint(f"Could not read the existing tunnels: {e}", 31))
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
