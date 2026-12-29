#!/usr/bin/env python3
"""gretun - GRE + x-ui tunnel manager (Iran <-> foreign relays)."""
import base64, collections, contextlib, hashlib, hmac, http.server, io, ipaddress, json, os, re
import secrets, shutil, socket, sqlite3, ssl, subprocess, sys, tempfile, threading, time
import urllib.parse, urllib.request

VERSION = "5.0.0"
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

PAGE = r"""<!doctype html>
<html lang="fa" dir="rtl" data-t="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<title>gretun — کنسول ریل مسیرها</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@500;600;700;800&display=swap" media="print" onload="this.media=\'all\'">
<style>
/* ============ 1. Tokens ============ */
:root{
  --bg:#0B1017; --bg-2:#0E1621;
  --heading:#F5FAFF; --text:#E8EEF7; --muted:#93A2B8; --faint:#7E8EA5;
  --accent:#35D6C4; --accent-ink:#35D6C4; --on-accent:#04211E;
  --info:#7AA2FF; --info-ink:#9DB8FF; --warn:#FFB454; --warn-ink:#FFB454; --bad:#FF6B7F; --bad-ink:#FF8595;
  --ok-ink:#35D6C4;
  --glass:rgba(18,28,41,.62); --glass-2:rgba(255,255,255,.045); --glass-3:rgba(255,255,255,.075);
  --glass-border:rgba(255,255,255,.105); --glass-border-2:rgba(255,255,255,.18);
  --surface:rgba(19,29,43,.66); --surface-2:rgba(255,255,255,.045); --input:rgba(6,12,20,.55);
  --border:rgba(255,255,255,.085); --border-2:rgba(255,255,255,.15);
  --node:rgba(9,15,24,.52); --track:rgba(255,255,255,.07); --ring-track:rgba(255,255,255,.08);
  --grid:rgba(255,255,255,.035); --dock:rgba(14,22,34,.78); --sheet:rgba(15,24,37,.93);
  --sk-shine:rgba(255,255,255,.08); --veil:rgba(3,7,12,.62);
  --shadow-1:0 1px 0 rgba(255,255,255,.07) inset, 0 16px 34px -22px rgba(0,0,0,.85);
  --shadow-2:0 1px 0 rgba(255,255,255,.09) inset, 0 32px 80px -28px rgba(0,0,0,.92);
  --glow:0 0 0 1px color-mix(in srgb,var(--accent) 18%, transparent), 0 18px 50px -24px color-mix(in srgb,var(--accent) 45%, transparent);

  --r-sm:10px; --r-md:14px; --r-lg:20px; --r-xl:26px;
  --s1:4px; --s2:8px; --s3:12px; --s4:16px; --s5:20px; --s6:24px; --s8:32px; --s10:40px; --s12:48px;

  --font-body:"Vazirmatn","Segoe UI",Tahoma,system-ui,sans-serif;
  --font-mono:"JetBrains Mono",ui-monospace,"SFMono-Regular",Consolas,monospace;
  --ease-out:cubic-bezier(.2,.8,.25,1);
  --pri-grad:linear-gradient(180deg,color-mix(in srgb,var(--accent) 86%, #fff),var(--accent) 62%,color-mix(in srgb,var(--accent) 88%, #000));
  color-scheme:dark;
}
:root[data-t="light"]{
  --bg:#EDF2F5; --bg-2:#E4ECF1;
  --heading:#09151F; --text:#182A38; --muted:#4F6174; --faint:#506478;
  --accent:#087C70; --accent-ink:#055E57; --on-accent:#FFFFFF;
  --pri-grad:linear-gradient(180deg,var(--accent),color-mix(in srgb,var(--accent) 86%, #000));
  --info:#4569D4; --info-ink:#254CB5; --warn:#C77A12; --warn-ink:#874F00; --bad:#D13A52; --bad-ink:#AD2137;
  --ok-ink:#05645C;
  --glass:rgba(255,255,255,.62); --glass-2:rgba(255,255,255,.55); --glass-3:rgba(255,255,255,.8);
  --glass-border:rgba(255,255,255,.85); --glass-border-2:rgba(11,32,46,.14);
  --surface:rgba(255,255,255,.66); --surface-2:rgba(11,32,46,.045); --input:rgba(255,255,255,.72);
  --border:rgba(11,32,46,.1); --border-2:rgba(11,32,46,.18);
  --node:rgba(255,255,255,.62); --track:rgba(11,32,46,.09); --ring-track:rgba(11,32,46,.09);
  --grid:rgba(11,32,46,.045); --dock:rgba(255,255,255,.78); --sheet:rgba(248,251,253,.96);
  --sk-shine:rgba(255,255,255,.7); --veil:rgba(12,24,34,.36);
  --shadow-1:0 1px 0 rgba(255,255,255,.85) inset, 0 16px 34px -24px rgba(16,42,60,.36);
  --shadow-2:0 1px 0 rgba(255,255,255,.9) inset, 0 32px 80px -30px rgba(16,42,60,.42);
  color-scheme:light;
}

/* ============ 2. Base ============ */
*,*::before,*::after{box-sizing:border-box}
*{margin:0;padding:0}
html{-webkit-text-size-adjust:100%}
body{
  min-height:100vh; background:var(--bg); color:var(--text);
  font:400 14px/1.7 var(--font-body);
  -webkit-font-smoothing:antialiased; overflow-x:hidden;
}
body::before{
  content:""; position:fixed; inset:0; z-index:-2; pointer-events:none;
  background:
    radial-gradient(920px 560px at 86% -8%, color-mix(in srgb,var(--accent) 18%, transparent), transparent 66%),
    radial-gradient(820px 560px at 2% 12%, color-mix(in srgb,var(--info) 16%, transparent), transparent 68%),
    radial-gradient(760px 560px at 52% 112%, color-mix(in srgb,var(--accent) 9%, transparent), transparent 72%),
    linear-gradient(180deg,var(--bg),var(--bg-2));
}
body::after{
  content:""; position:fixed; inset:0; z-index:-1; pointer-events:none; opacity:.8;
  background-image:linear-gradient(var(--grid) 1px,transparent 1px),linear-gradient(90deg,var(--grid) 1px,transparent 1px);
  background-size:58px 58px;
  -webkit-mask-image:radial-gradient(ellipse 85% 62% at 50% 16%,#000 18%,transparent 78%);
  mask-image:radial-gradient(ellipse 85% 62% at 50% 16%,#000 18%,transparent 78%);
}
[hidden]{display:none!important}
button,input,select,textarea{font:inherit;color:inherit}
button{cursor:pointer;background:none;border:0}
a{color:var(--accent-ink)}
::selection{background:color-mix(in srgb,var(--accent) 35%, transparent)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:8px}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.mono{font-family:var(--font-mono);font-variant-numeric:tabular-nums}
.ltr{direction:ltr;unicode-bidi:isolate}
.muted{color:var(--muted)}
.icon{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
h1,h2,h3{color:var(--heading);line-height:1.3}
h2{font-size:18px;font-weight:800;letter-spacing:-.025em}
h3{font-size:15px;font-weight:800;letter-spacing:-.015em}
small{font-size:11.5px;color:var(--muted)}

/* ============ 3. Glass shell ============ */
.top{
  position:sticky; top:0; z-index:40;
  background:color-mix(in srgb,var(--bg) 64%, transparent);
  -webkit-backdrop-filter:blur(24px) saturate(170%); backdrop-filter:blur(24px) saturate(170%);
  border-bottom:1px solid var(--border);
}
.top-in{max-width:1200px;margin:0 auto;height:66px;padding:0 var(--s5);display:flex;align-items:center;gap:16px}
.brand{display:inline-flex;align-items:center;gap:10px;text-decoration:none;color:var(--heading);flex:none;border-radius:12px}
.brand-mark{
  width:38px;height:38px;border-radius:12px;display:grid;place-items:center;color:var(--on-accent);
  background:linear-gradient(160deg,color-mix(in srgb,var(--accent) 78%, #fff),var(--accent) 55%,color-mix(in srgb,var(--accent) 72%, #000));
  box-shadow:0 10px 24px -10px color-mix(in srgb,var(--accent) 75%, transparent), inset 0 1px 0 rgba(255,255,255,.45);
}
.brand-mark .icon{width:21px;height:21px;stroke-width:2}
.brand-txt{display:flex;flex-direction:column;line-height:1.15;direction:ltr}
.brand-txt b{font:800 18px/1.1 var(--font-mono);letter-spacing:-.04em}
.brand-txt small{font:700 8.5px var(--font-mono);letter-spacing:.16em;text-transform:uppercase;color:var(--faint);margin-top:3px}
.tabs{
  display:flex;gap:2px;padding:4px;border-radius:999px;margin-inline-start:12px;
  background:var(--glass-2);border:1px solid var(--glass-border);
  -webkit-backdrop-filter:blur(18px) saturate(150%); backdrop-filter:blur(18px) saturate(150%);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.1), 0 12px 30px -22px rgba(0,0,0,.8);
}
.tab{
  display:inline-flex;align-items:center;justify-content:center;gap:7px;min-height:38px;padding:0 15px;border-radius:999px;
  color:var(--muted);font-size:12.5px;font-weight:700;border:1px solid transparent;white-space:nowrap;
  transition:color .18s var(--ease-out),background .18s var(--ease-out),border-color .18s var(--ease-out),transform .12s var(--ease-out);
}
.tab:hover{color:var(--text);background:var(--glass-3)}
.tab:active{transform:scale(.97)}
.tab.on{
  color:var(--heading);
  background:linear-gradient(180deg,rgba(255,255,255,.16),rgba(255,255,255,.055));
  border-color:var(--glass-border-2);
  box-shadow:0 10px 24px -14px rgba(0,0,0,.8), inset 0 1px 0 rgba(255,255,255,.2);
}
:root[data-t="light"] .tab.on{background:linear-gradient(180deg,#fff,rgba(255,255,255,.72));box-shadow:0 8px 20px -14px rgba(16,42,60,.5), inset 0 1px 0 #fff}
.tab.on .icon{color:var(--accent-ink)}
.top-sp{flex:1}
.top-actions{display:flex;align-items:center;gap:8px}
.clock{font:600 11.5px var(--font-mono);color:var(--faint);letter-spacing:.03em;padding-inline-end:4px}
.icon-btn{
  width:40px;height:40px;border-radius:12px;display:grid;place-items:center;color:var(--muted);
  background:var(--glass-2);border:1px solid var(--glass-border);
  transition:color .18s,background .18s,border-color .18s,transform .12s;
}
.icon-btn:hover{color:var(--heading);background:var(--glass-3);border-color:var(--glass-border-2)}
.icon-btn:active{transform:scale(.95)}
.dock{display:none}
main{max-width:1200px;margin:0 auto;padding:var(--s6) var(--s5) 64px;outline:none}

/* ============ 4. Buttons, cards, chips ============ */
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:42px;padding:0 16px;border-radius:12px;
  border:1px solid var(--border-2);background:var(--glass-2);color:var(--text);font-size:13px;font-weight:700;text-decoration:none;white-space:nowrap;
  transition:background .18s var(--ease-out),border-color .18s var(--ease-out),transform .12s var(--ease-out),box-shadow .18s var(--ease-out),filter .18s;
}
.btn:hover{background:var(--glass-3);border-color:var(--glass-border-2)}
.btn:active{transform:scale(.975)}
.btn:disabled{opacity:.55;cursor:not-allowed;transform:none}
.btn .icon{width:17px;height:17px}
.btn.pri{
  background:var(--pri-grad);
  color:var(--on-accent);border-color:transparent;font-weight:800;
  box-shadow:0 14px 30px -14px color-mix(in srgb,var(--accent) 70%, transparent), inset 0 1px 0 rgba(255,255,255,.42), inset 0 -1px 0 rgba(0,0,0,.14);
}
.btn.pri:hover{filter:brightness(1.06)}
.btn.ghost{background:transparent;border-color:var(--border)}
.btn.danger{color:var(--bad-ink);border-color:color-mix(in srgb,var(--bad) 38%, transparent);background:color-mix(in srgb,var(--bad) 8%, transparent)}
.btn.danger:hover{background:color-mix(in srgb,var(--bad) 14%, transparent)}
.btn.sm{min-height:36px;padding:0 12px;font-size:12px;border-radius:10px}
.btn.w{width:100%}
.card{
  position:relative;background:var(--glass);border:1px solid var(--glass-border);border-radius:var(--r-lg);padding:var(--s5);
  -webkit-backdrop-filter:blur(22px) saturate(150%); backdrop-filter:blur(22px) saturate(150%);
  box-shadow:var(--shadow-1);min-width:0;
}
.card::before{
  content:"";position:absolute;inset:0 0 auto 0;height:1px;border-radius:inherit;pointer-events:none;
  background:linear-gradient(90deg,transparent,rgba(255,255,255,.28) 30%,rgba(255,255,255,.28) 70%,transparent);
}
:root[data-t="light"] .card::before{background:linear-gradient(90deg,transparent,rgba(255,255,255,.95) 30%,rgba(255,255,255,.95) 70%,transparent)}
.stack{display:grid;gap:var(--s4)}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px}
.wrap{flex-wrap:wrap}
.grow{flex:1;min-width:0}
.gap8{gap:8px}
.chip{
  display:inline-flex;align-items:center;justify-content:center;min-height:24px;padding:0 8px;border-radius:8px;
  background:var(--surface-2);border:1px solid var(--border);color:var(--text);
  font:600 10.5px var(--font-mono);direction:ltr;unicode-bidi:isolate;white-space:nowrap;
}
.chip.port{color:var(--info-ink);border-color:color-mix(in srgb,var(--info) 26%, transparent);background:color-mix(in srgb,var(--info) 9%, transparent)}
.badge{
  display:inline-flex;align-items:center;gap:6px;min-height:24px;padding:2px 9px;border-radius:999px;
  font-size:11px;font-weight:800;white-space:nowrap;border:1px solid transparent;line-height:1.4;
}
.badge.ok{color:var(--ok-ink);background:color-mix(in srgb,var(--accent) 12%, transparent);border-color:color-mix(in srgb,var(--accent) 28%, transparent)}
.badge.warn{color:var(--warn-ink);background:color-mix(in srgb,var(--warn) 12%, transparent);border-color:color-mix(in srgb,var(--warn) 30%, transparent)}
.badge.bad{color:var(--bad-ink);background:color-mix(in srgb,var(--bad) 12%, transparent);border-color:color-mix(in srgb,var(--bad) 30%, transparent)}
.badge.mu{color:var(--muted);background:var(--surface-2);border-color:var(--border)}
.badge.info{color:var(--info-ink);background:color-mix(in srgb,var(--info) 12%, transparent);border-color:color-mix(in srgb,var(--info) 28%, transparent)}
.dot{width:6px;height:6px;border-radius:50%;background:currentColor;display:inline-block;flex:none}
.dot.pulse{animation:pulse 1.8s ease-out infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 color-mix(in srgb,currentColor 55%, transparent)}70%,100%{box-shadow:0 0 0 7px transparent}}
.section-head{display:flex;align-items:flex-end;justify-content:space-between;gap:12px;flex-wrap:wrap}
.section-head .sub{margin-top:2px}
.eyebrow{display:inline-flex;align-items:center;gap:8px;font-size:11px;font-weight:800;letter-spacing:.06em;color:var(--accent-ink)}
.eyebrow .dot{animation:pulse 1.8s ease-out infinite}

/* ============ 5. Hero ============ */
.hero{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(300px,.82fr);gap:18px;align-items:stretch;margin-bottom:var(--s4)}
.hero-copy{display:flex;flex-direction:column;justify-content:center;align-items:flex-start;padding:10px 2px 6px;min-width:0}
.hero h1{font-size:clamp(27px,4.3vw,46px);line-height:1.28;letter-spacing:-.05em;font-weight:900;margin:12px 0 12px;max-width:15ch;text-wrap:balance}
.hero .lead{font-size:14.5px;line-height:1.95;color:var(--muted);max-width:58ch}
.hero-cta{display:flex;gap:10px;flex-wrap:wrap;margin-top:22px}
.hero-card{display:grid;grid-template-columns:auto minmax(0,1fr);gap:18px;align-items:center;padding:20px}
.ring-wrap{position:relative;width:132px;height:132px;flex:none;display:grid;place-items:center}
.ring{display:block;transform:rotate(0)}
.ring-center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;line-height:1.1}
.ring-center b{font:800 30px/1 var(--font-mono);letter-spacing:-.05em;color:var(--heading);direction:ltr}
.ring-center small{font:600 9.5px var(--font-mono);letter-spacing:.1em;color:var(--faint);margin-top:4px}
.hero-card h2{font-size:17px;margin-bottom:2px}
.counts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:12px}
.count{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;border-radius:12px;background:var(--surface-2);border:1px solid var(--border);font-size:11.5px;color:var(--muted);font-weight:600}
.count b{font:700 15px var(--font-mono);color:var(--heading)}
.count.ok b{color:var(--ok-ink)} .count.warn b{color:var(--warn-ink)} .count.bad b{color:var(--bad-ink)}

/* ============ 6. Dashboard layout ============ */
.dash{display:grid;grid-template-columns:minmax(0,1fr) 304px;gap:16px;align-items:start}
.side{display:grid;gap:16px;min-width:0}
.filters{display:flex;gap:6px;flex-wrap:wrap}
.filter{
  display:inline-flex;align-items:center;gap:6px;min-height:36px;padding:0 12px;border-radius:999px;
  border:1px solid var(--border);background:var(--surface-2);color:var(--muted);font-size:12px;font-weight:700;
  transition:background .18s,border-color .18s,color .18s,transform .12s;
}
.filter:hover{color:var(--text);border-color:var(--border-2)}
.filter:active{transform:scale(.97)}
.filter b{font:700 10.5px var(--font-mono);padding:1px 6px;border-radius:999px;background:var(--glass-2);color:inherit}
.filter.on{color:var(--heading);border-color:color-mix(in srgb,var(--accent) 48%, transparent);background:color-mix(in srgb,var(--accent) 13%, transparent)}
.filter.on b{color:var(--accent-ink)}
.legend{display:flex;align-items:center;gap:16px;flex-wrap:wrap;font-size:11.5px;color:var(--muted);margin-top:2px}
.legend span{display:inline-flex;align-items:center;gap:7px}
.legend i{display:inline-block;width:28px;height:4px;border-radius:99px;flex:none}
.legend .l-up{background:linear-gradient(90deg,var(--accent),color-mix(in srgb,var(--accent) 25%, transparent));box-shadow:0 0 10px -1px var(--accent)}
.legend .l-warn{background:repeating-linear-gradient(90deg,var(--warn) 0 5px,transparent 5px 9px)}
.legend .l-down{height:6px;background:repeating-linear-gradient(135deg,var(--bad) 0 2px,transparent 2px 7px)}

/* ---- Route rail ---- */
.rail-board{display:grid;gap:12px}
.route{
  position:relative;padding:14px 16px 12px;border-radius:var(--r-lg);min-width:0;overflow:hidden;
  background:linear-gradient(135deg,rgba(255,255,255,.06),rgba(255,255,255,.015) 45%),var(--glass);
  border:1px solid var(--glass-border);
  -webkit-backdrop-filter:blur(20px) saturate(150%); backdrop-filter:blur(20px) saturate(150%);
  box-shadow:var(--shadow-1);
  transition:border-color .2s var(--ease-out),box-shadow .2s var(--ease-out),transform .2s var(--ease-out);
  animation:routeIn .42s var(--ease-out) both; animation-delay:calc(var(--i,0) * 34ms);
}
@keyframes routeIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.route::before{content:"";position:absolute;inset:0 0 auto 0;height:1px;pointer-events:none;background:linear-gradient(90deg,transparent,rgba(255,255,255,.25),transparent)}
:root[data-t="light"] .route::before{background:linear-gradient(90deg,transparent,rgba(255,255,255,.95),transparent)}
.route:hover{border-color:var(--glass-border-2);box-shadow:var(--shadow-2)}
.route.s-down{border-color:color-mix(in srgb,var(--bad) 32%, var(--glass-border))}
.route.s-warn{border-color:color-mix(in srgb,var(--warn) 30%, var(--glass-border))}
.route.s-down::after,.route.s-warn::after{content:"";position:absolute;inset-block:14px;inset-inline-start:0;width:3px;border-radius:0 4px 4px 0;background:var(--bad)}
[dir="ltr"] .route.s-down::after,[dir="ltr"] .route.s-warn::after{border-radius:4px 0 0 4px}
.route.s-warn::after{background:var(--warn)}
.route-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px}
.route-title{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}
.route-title .flag{font-size:19px;line-height:1}
.route-title h3{font-size:15.5px}
.route-id{font:700 10px var(--font-mono);letter-spacing:.07em;color:var(--faint);padding:2px 6px;border-radius:6px;background:var(--surface-2);border:1px solid var(--border);direction:ltr}
.route-total{font:600 11px var(--font-mono);color:var(--muted);white-space:nowrap;direction:ltr}
.rail{
  display:grid;align-items:stretch;min-width:0;
  grid-template-columns:minmax(88px,.68fr) minmax(50px,.5fr) minmax(142px,1.12fr) minmax(50px,.5fr) minmax(162px,1.3fr);
}
.node{
  display:flex;flex-direction:column;justify-content:center;gap:3px;min-width:0;padding:9px 11px;border-radius:12px;
  background:var(--node);border:1px solid var(--border);
  transition:border-color .18s,background .18s;
}
.node.hub{
  background:linear-gradient(160deg,color-mix(in srgb,var(--accent) 20%, transparent),rgba(255,255,255,.02));
  border-color:color-mix(in srgb,var(--accent) 36%, transparent);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.12), 0 10px 24px -18px color-mix(in srgb,var(--accent) 60%, transparent);
}
.node.relay{background:color-mix(in srgb,var(--info) 8%, var(--node));border-color:color-mix(in srgb,var(--info) 24%, var(--border))}
.node.exit{background:var(--node)}
.node.bad{border-color:color-mix(in srgb,var(--bad) 42%, transparent);background:color-mix(in srgb,var(--bad) 8%, var(--node))}
.node .n-top{display:flex;align-items:center;gap:6px;min-width:0;font-size:12.5px;font-weight:800;color:var(--heading);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.node .n-top .flag{font-size:14px;line-height:1}
.node .n-top .n-role{font-size:9.5px;font-weight:700;color:var(--muted);letter-spacing:.02em;flex:none}
.node .n-sub{font:500 10px var(--font-mono);color:var(--muted);direction:ltr;unicode-bidi:isolate;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.node .n-meta{display:flex;align-items:center;gap:5px;flex-wrap:wrap;margin-top:1px}
.node .n-meta .chip{min-height:19px;padding:0 5px;font-size:9.5px;border-radius:6px}
.node .n-state{font:700 9.5px var(--font-mono);color:var(--accent-ink);direction:ltr}
.node.bad .n-state{color:var(--bad-ink)}
.seg{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;min-width:0;padding:0 7px}
.seg .track{
  position:relative;display:block;width:100%;height:4px;border-radius:99px;overflow:hidden;
  background-color:var(--track);
  background-image:repeating-linear-gradient(90deg,color-mix(in srgb,var(--muted) 40%, transparent) 0 5px,transparent 5px 11px);
  background-size:11px 100%;
}
.seg .seg-ms{font:700 10.5px var(--font-mono);color:var(--muted);white-space:nowrap;direction:ltr;unicode-bidi:isolate;line-height:1}
.seg.s-up .track{
  background-color:transparent;
  background-image:linear-gradient(90deg,transparent 0%,var(--accent) 50%,transparent 100%),repeating-linear-gradient(90deg,color-mix(in srgb,var(--accent) 36%, transparent) 0 6px,transparent 6px 12px);
  background-size:46% 100%,12px 100%;background-repeat:no-repeat,repeat;
  box-shadow:0 0 14px -2px color-mix(in srgb,var(--accent) 60%, transparent);
  animation:packet 1.8s linear infinite;
}
.seg.s-up .seg-ms{color:var(--accent-ink)}
.seg.s-warn .track{
  background-color:transparent;
  background-image:linear-gradient(90deg,transparent 0%,var(--warn) 50%,transparent 100%),repeating-linear-gradient(90deg,color-mix(in srgb,var(--warn) 42%, transparent) 0 5px,transparent 5px 10px);
  background-size:46% 100%,10px 100%;background-repeat:no-repeat,repeat;
  box-shadow:0 0 14px -2px color-mix(in srgb,var(--warn) 55%, transparent);
  animation:packet 2.8s linear infinite;
}
.seg.s-warn .seg-ms{color:var(--warn-ink)}
.seg.s-down .track{
  height:6px;background-color:color-mix(in srgb,var(--bad) 10%, transparent);
  background-image:repeating-linear-gradient(135deg,var(--bad) 0 3px,transparent 3px 8px);background-size:auto;
}
.seg.s-down .seg-ms{color:var(--bad-ink)}
.seg.s-off .track{background-image:repeating-linear-gradient(90deg,color-mix(in srgb,var(--muted) 55%, transparent) 0 3px,transparent 3px 9px)}
@keyframes packet{from{background-position:-70% 0,0 0}to{background-position:170% 0,24px 0}}
@keyframes packetRtl{from{background-position:170% 0,0 0}to{background-position:-70% 0,-24px 0}}
[dir="rtl"] .seg.s-up .track,[dir="rtl"] .seg.s-warn .track{animation-name:packetRtl}
.route-foot{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:10px}
.reason{
  display:inline-flex;align-items:center;gap:6px;padding:4px 9px;border-radius:8px;font-size:11.5px;font-weight:700;line-height:1.55;
  color:var(--bad-ink);background:color-mix(in srgb,var(--bad) 10%, transparent);border:1px solid color-mix(in srgb,var(--bad) 24%, transparent);
}
.reason.warn{color:var(--warn-ink);background:color-mix(in srgb,var(--warn) 10%, transparent);border-color:color-mix(in srgb,var(--warn) 26%, transparent)}
.reason.mu{color:var(--muted);background:var(--surface-2);border-color:var(--border)}
.reason .icon{width:14px;height:14px}
.traffic{display:inline-flex;align-items:center;gap:8px;font:600 10.5px var(--font-mono);color:var(--muted);direction:ltr;white-space:nowrap}
.traffic .bar{width:74px;flex:none}

/* ---- Side cards ---- */
.side .card{padding:16px}
.side h2{font-size:15px}
.peer{display:grid;gap:6px;padding:11px 0;border-top:1px solid var(--border)}
.peer:first-of-type{border-top:0;padding-top:4px}
.peer:last-of-type{padding-bottom:0}
.peer-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.peer-name{display:flex;align-items:center;gap:7px;min-width:0;font-size:13px;font-weight:800;color:var(--heading)}
.peer-name .flag{font-size:15px;line-height:1}
.peer-name .mono{font-size:10.5px;color:var(--muted);font-weight:600}
.peer-meta{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:10.5px;color:var(--muted)}
.peer-meta .mono{direction:ltr}
.side-note{font-size:11.5px;color:var(--muted);line-height:1.8;margin-top:10px}

/* ---- Bars ---- */
.bar{display:block;height:6px;border-radius:99px;background:var(--track);overflow:hidden;min-width:40px}
.bar>i{display:block;height:100%;border-radius:inherit;background:linear-gradient(90deg,color-mix(in srgb,var(--accent) 55%, #000),var(--accent));transition:width .55s var(--ease-out)}
.bar.blue>i{background:linear-gradient(90deg,#3f5cc2,var(--info))}
.bar.warn>i{background:linear-gradient(90deg,#b06a0e,var(--warn))}
.bar.bad>i{background:linear-gradient(90deg,#b82a42,var(--bad))}

/* ---- KPI band ---- */
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:16px}
.kpi{position:relative;display:flex;flex-direction:column;justify-content:space-between;gap:8px;min-height:132px;padding:15px 16px;border-radius:18px;background:var(--glass);border:1px solid var(--glass-border);-webkit-backdrop-filter:blur(20px) saturate(150%);backdrop-filter:blur(20px) saturate(150%);box-shadow:var(--shadow-1);overflow:hidden;min-width:0}
.kpi::before{content:"";position:absolute;inset:0 0 auto 0;height:1px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.26),transparent)}
:root[data-t="light"] .kpi::before{background:linear-gradient(90deg,transparent,rgba(255,255,255,.95),transparent)}
.kpi.accent{border-color:color-mix(in srgb,var(--accent) 28%, var(--glass-border));background:linear-gradient(160deg,color-mix(in srgb,var(--accent) 13%, transparent),var(--glass) 58%)}
.k-label{display:flex;align-items:center;gap:7px;font-size:11px;font-weight:700;color:var(--muted);letter-spacing:.02em}
.k-label .icon{width:15px;height:15px;color:var(--accent-ink)}
.k-val{display:flex;align-items:baseline;gap:5px;font:800 26px/1.1 var(--font-mono);letter-spacing:-.045em;color:var(--heading);direction:ltr;unicode-bidi:isolate;white-space:nowrap}
.k-val small{font:600 10.5px var(--font-mono);color:var(--muted);letter-spacing:0}
.k-val .live-dot{width:7px;height:7px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 0 var(--accent);animation:pulse 1.8s ease-out infinite;align-self:center;margin-inline-end:2px}
.k-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:10.5px;color:var(--muted)}
.spark{display:block;width:100%;height:32px;overflow:visible}
.spark polyline{fill:none;stroke:var(--accent);stroke-width:2;stroke-linecap:round;stroke-linejoin:round;vector-effect:non-scaling-stroke}
.spark.blue polyline{stroke:var(--info)}
.spark polygon{fill:color-mix(in srgb,var(--accent) 14%, transparent);stroke:none}
.spark.blue polygon{fill:color-mix(in srgb,var(--info) 14%, transparent)}
.host-meters{display:grid;gap:7px;margin-top:2px}
.meter{display:grid;grid-template-columns:auto 1fr 32px;align-items:center;gap:8px;font-size:10.5px;color:var(--muted)}
.meter b{font:700 10.5px var(--font-mono);color:var(--text);text-align:end;direction:ltr}

/* ============ 7. Lists, grids, forms ============ */
.grid{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(min(330px,100%),1fr));align-items:start}
.step{display:flex;align-items:center;gap:12px;padding:12px 0;border-top:1px solid var(--border);min-width:0}
.step:first-child{border-top:0;padding-top:2px}
.step:last-child{padding-bottom:0}
.step .grow{min-width:0}
.step b{color:var(--heading);font-size:13px}
.step .sub{font-size:11.5px;color:var(--muted)}
.num{width:28px;height:28px;border-radius:50%;display:grid;place-items:center;flex:none;background:var(--surface-2);border:1px solid var(--border);font:700 11.5px var(--font-mono);color:var(--accent-ink)}
.tunnel-card h3{display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.card .section-gap{margin-top:var(--s6)}
.divider{height:1px;background:var(--border);margin:14px 0}
.field{display:grid;gap:6px;margin-top:12px}
.field>label{font-size:12.5px;font-weight:600;color:var(--text)}
.field .hint{font-size:11px;color:var(--muted);line-height:1.7}
.field .err{font-size:11.5px;color:var(--bad-ink);font-weight:600}
.field .err:empty{display:none}
input,select,textarea{
  width:100%;min-height:44px;padding:9px 12px;border-radius:12px;border:1px solid var(--border-2);
  background:var(--input);color:var(--text);font:inherit;font-size:13px;outline:none;
  transition:border-color .18s,box-shadow .18s,background .18s;
}
input::placeholder,textarea::placeholder{color:var(--faint);opacity:.8}
input:hover,select:hover,textarea:hover{border-color:var(--glass-border-2)}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px color-mix(in srgb,var(--accent) 18%, transparent)}
input.invalid,select.invalid,textarea.invalid{border-color:var(--bad);box-shadow:0 0 0 3px color-mix(in srgb,var(--bad) 16%, transparent)}
input.ltr,textarea.ltr{direction:ltr;unicode-bidi:plaintext;font-family:var(--font-mono);font-size:12px}
textarea{min-height:96px;resize:vertical;line-height:1.7}
select{appearance:none;background-image:linear-gradient(45deg,transparent 50%,var(--muted) 50%),linear-gradient(135deg,var(--muted) 50%,transparent 50%);background-position:calc(0% + 14px) 50%,calc(0% + 19px) 50%;background-size:5px 5px,5px 5px;background-repeat:no-repeat;padding-inline-start:30px}
pre{
  direction:ltr;text-align:left;white-space:pre-wrap;word-break:break-all;background:var(--input);border:1px solid var(--border);
  padding:12px;border-radius:12px;font:500 11px/1.75 var(--font-mono);color:var(--text);max-height:220px;overflow:auto;margin-top:10px;
}
pre:empty{display:none}
.code-line{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.empty{display:grid;justify-items:center;gap:8px;text-align:center;padding:34px 18px;border:1px dashed var(--border-2);border-radius:16px;background:var(--surface-2)}
.empty .e-ico{width:46px;height:46px;border-radius:14px;display:grid;place-items:center;color:var(--accent-ink);background:color-mix(in srgb,var(--accent) 12%, transparent);border:1px solid color-mix(in srgb,var(--accent) 24%, transparent)}
.empty .e-ico .icon{width:22px;height:22px}
.empty b{color:var(--heading);font-size:14.5px}
.empty p{max-width:42ch;font-size:12px;color:var(--muted);line-height:1.8}
.empty .btn{margin-top:4px}
.switch{display:inline-flex;align-items:center;width:48px;height:28px;padding:3px;border-radius:999px;background:var(--track);border:1px solid var(--border-2);flex:none;transition:background .2s,border-color .2s}
.switch i{display:block;width:20px;height:20px;border-radius:50%;background:var(--heading);box-shadow:0 2px 6px rgba(0,0,0,.35);transition:transform .2s var(--ease-out)}
.switch.on{background:var(--accent);border-color:transparent}
.switch.on i{background:#fff}
.setting-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:11px 0;border-top:1px solid var(--border)}
.setting-row:first-of-type{border-top:0;padding-top:0}
.setting-row:last-of-type{padding-bottom:0}
.setting-row b{display:block;font-size:13px;color:var(--heading)}
.setting-row small{display:block;font-size:11px;margin-top:1px}
.setting-actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}

/* ============ 8. Sheet, toast, login, skeleton ============ */
#veil{position:fixed;inset:0;z-index:80;display:flex;align-items:flex-end;justify-content:center;padding:0;background:var(--veil);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px)}
#sheet{
  width:100%;max-width:540px;max-height:91vh;overflow:auto;padding:20px;
  background:var(--sheet);border:1px solid var(--glass-border-2);border-bottom:0;border-radius:26px 26px 0 0;
  -webkit-backdrop-filter:blur(30px) saturate(160%); backdrop-filter:blur(30px) saturate(160%);
  box-shadow:var(--shadow-2);animation:rise .24s var(--ease-out);
  overscroll-behavior:contain;
}
#sheet::before{content:"";display:block;width:42px;height:4px;border-radius:99px;background:var(--border-2);margin:0 auto 14px}
@media(min-width:640px){#veil{align-items:center;padding:20px}#sheet{border-radius:26px;border-bottom:1px solid var(--glass-border-2)}#sheet::before{display:none}}
@keyframes rise{from{opacity:0;transform:translateY(16px) scale(.985)}to{opacity:1;transform:none}}
.sheet-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}
.sheet-head h2{font-size:18px;line-height:1.5}
.sheet-head p{font-size:12px;color:var(--muted);line-height:1.85;margin-top:4px}
.sheet-x{width:36px;height:36px;border-radius:10px;display:grid;place-items:center;flex:none;color:var(--muted);background:var(--surface-2);border:1px solid var(--border)}
.sheet-x:hover{color:var(--heading);border-color:var(--border-2)}
.sheet-actions{display:flex;gap:8px;margin-top:18px}
.sheet-actions .btn{flex:1;min-width:0}
#toast{
  position:fixed;z-index:100;top:calc(env(safe-area-inset-top,0px) + 76px);left:50%;transform:translateX(-50%);
  width:max-content;max-width:min(440px,calc(100vw - 28px));padding:10px 16px;border-radius:14px;
  background:var(--heading);color:var(--bg);font-size:12.5px;font-weight:700;line-height:1.7;text-align:center;
  box-shadow:0 22px 50px -18px rgba(0,0,0,.6);white-space:pre-line;
}
#toast:empty{display:none}
#toast.err{background:var(--bad);color:#fff}
.login{min-height:calc(100vh - 180px);display:grid;place-items:center;padding:18px 0}
.login-card{width:100%;max-width:400px;padding:26px}
.login-brand{display:flex;flex-direction:column;align-items:center;gap:10px;text-align:center;margin-bottom:14px}
.login-brand .brand-mark{width:52px;height:52px;border-radius:16px}
.login-brand .brand-mark .icon{width:28px;height:28px}
.login-brand h1{font:800 24px/1.2 var(--font-mono);letter-spacing:-.04em;direction:ltr}
.login-brand p{font-size:12px;color:var(--muted)}
.login-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:14px;flex-wrap:wrap}
.sk{position:relative;overflow:hidden;background:var(--surface-2);border-radius:10px}
.sk::after{content:"";position:absolute;inset:0;transform:translateX(-100%);background:linear-gradient(90deg,transparent,var(--sk-shine),transparent);animation:shimmer 1.35s infinite}
@keyframes shimmer{to{transform:translateX(100%)}}
.sk-line{height:12px;margin-top:10px;border-radius:6px}
.sk-route{padding:16px;border-radius:var(--r-lg);background:var(--glass);border:1px solid var(--glass-border);display:grid;grid-template-columns:repeat(5,1fr);gap:10px;align-items:center}
.sk-node{height:58px;border-radius:12px}
.sk-seg{height:6px;border-radius:99px}

/* ============ 9. Responsive ============ */
@media(max-width:1040px){
  .dash{grid-template-columns:1fr}
  .side{grid-template-columns:repeat(2,minmax(0,1fr))}
  .hero{grid-template-columns:1fr}
  .hero-card{max-width:none}
  .hero h1{max-width:19ch}
}
@media(max-width:860px){
  .tabs{display:none}
  .top-in{height:58px;padding:0 14px;gap:10px}
  .clock{display:none}
  .brand-mark{width:34px;height:34px;border-radius:11px}
  .brand-txt b{font-size:16px}
  .brand-txt small{display:none}
  .icon-btn{width:42px;height:42px}
  main{padding:18px 14px 112px}
  .dock{
    display:block;position:fixed;z-index:45;left:12px;right:12px;bottom:calc(10px + env(safe-area-inset-bottom,0px));
    padding:6px;border-radius:24px;background:var(--dock);border:1px solid var(--glass-border-2);
    -webkit-backdrop-filter:blur(26px) saturate(170%); backdrop-filter:blur(26px) saturate(170%);
    box-shadow:var(--shadow-2);
  }
  .dock-in{display:flex;gap:4px}
  .dock .tab{flex:1;flex-direction:column;gap:2px;min-height:52px;padding:6px 2px;font-size:10px;border-radius:18px}
  .dock .tab .icon{width:20px;height:20px}
  .side{grid-template-columns:1fr}
  .kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
  .hero-card{grid-template-columns:auto minmax(0,1fr);padding:16px;gap:14px}
  .ring-wrap,.ring{width:108px;height:108px}
  .ring-center b{font-size:25px}
  .hero h1{letter-spacing:-.04em}
  .hero-cta .btn{flex:1;min-width:130px}
  .sec-actions{width:100%}
  .route{padding:13px 13px 11px}
  .rail{grid-template-columns:1fr;gap:0}
  .node{flex-direction:row;align-items:center;justify-content:flex-start;flex-wrap:wrap;gap:4px 8px;padding:8px 10px;min-height:44px}
  .node .n-top{flex:none;max-width:100%}
  .node .n-sub{flex:0 1 auto}
  .node .n-meta{margin-top:0;margin-inline-start:auto}
  .seg{flex-direction:row;justify-content:flex-start;align-items:center;gap:8px;min-height:36px;padding:0;min-width:0}
  .seg .track{width:4px;height:28px;flex:none;margin-inline-start:20px;border-radius:99px}
  .seg .seg-ms{font-size:10px}
  .seg.s-up .track{
    background-image:linear-gradient(180deg,transparent 0%,var(--accent) 50%,transparent 100%),repeating-linear-gradient(180deg,color-mix(in srgb,var(--accent) 40%, transparent) 0 5px,transparent 5px 10px);
    background-size:100% 52%,100% 10px;background-repeat:no-repeat,repeat;
    animation-name:packetV!important;
  }
  .seg.s-warn .track{
    background-image:linear-gradient(180deg,transparent 0%,var(--warn) 50%,transparent 100%),repeating-linear-gradient(180deg,color-mix(in srgb,var(--warn) 46%, transparent) 0 5px,transparent 5px 10px);
    background-size:100% 52%,100% 10px;background-repeat:no-repeat,repeat;
    animation-name:packetV!important;
  }
  .seg.s-down .track{width:6px;background-image:repeating-linear-gradient(135deg,var(--bad) 0 3px,transparent 3px 8px)}
  .route-foot{align-items:flex-start}
  .traffic{margin-inline-start:auto}
  .sk-route{grid-template-columns:1fr}
  .sk-node{height:40px}
  .sk-seg{height:4px;width:40%;height:28px;margin-inline-start:20px}
}
@keyframes packetV{from{background-position:0 -75%,0 0}to{background-position:0 175%,0 20px}}
@media(max-width:520px){
  .hero-card{grid-template-columns:1fr;justify-items:center;text-align:center}
  .hero-card .counts{width:100%}
  .hero-cta{width:100%}
  .kpi{padding:13px 13px;min-height:124px}
  .k-val{font-size:23px}
  .card{padding:16px;border-radius:18px}
  .step{flex-wrap:wrap}
  .step select{width:100%!important}
  .grid{grid-template-columns:1fr}
  .filter{min-height:40px}
  .btn{min-height:44px}
  .btn.sm{min-height:40px}
}
@media(max-width:380px){
  .kpis{grid-template-columns:1fr}
  .kpi{min-height:110px}
}
@media(prefers-reduced-motion:reduce){
  *,*::before,*::after{animation:none!important;transition:none!important;scroll-behavior:auto!important}
  .seg.s-up .track,.seg.s-warn .track{background-position:50% 0,0 0!important}
  .seg.s-up .track,.seg.s-warn .track{background-size:100% 100%,12px 100%!important}
}
.calm .route,.calm .card,.calm .kpi,.calm .hero>*{animation:none!important}
</style>
</head>
<body>
<header class="top"><div class="top-in" id="topIn"></div></header>
<main id="app" tabindex="-1" aria-live="off"></main>
<div class="dock" id="dock" aria-label="ناوبری اصلی"></div>
<div id="veil" hidden><div id="sheet" role="dialog" aria-modal="true" aria-labelledby="sheetTitle"></div></div>
<div id="toast" role="status" aria-live="polite"></div>
<script>
/* ============ 10. Copy (fa / en) ============ */
const STR = {
  map:["مسیرها","Routes"], servers:["سرورها","Servers"], relays:["واسطه‌ها","Relays"], settings:["تنظیمات","Settings"],
  brandSub:["کنسول تونل","TUNNEL CONSOLE"],
  on:["وصل","Up"], off:["قطع","Down"], up:["سالم","Healthy"], warn:["هشدار","Warning"], down:["قطع","Down"], offState:["غیرفعال","Inactive"],
  save:["ذخیره","Save"], cancel:["انصراف","Cancel"], edit:["ویرایش","Edit"], del:["حذف","Delete"], close:["بستن","Close"],
  copy:["کپی","Copy"], copied:["کپی شد","Copied"], yes:["بله","Yes"], no:["خیر","No"], start:["شروع تست","Start test"],
  testing:["در حال تست","Testing"], fastest:["سریع‌ترین","Fastest"], failtest:["وصل نشد","Failed"], wait:["در حال انجام…","Working…"],
  ok:["انجام شد","Done"], result:["نتیجه","Result"], add:["ایجاد تانل","Create tunnel"], noPorts:["بدون پورت","No ports"],
  none:["—","—"], retry:["تلاش دوباره","Retry"], showAll:["نمایش همه","Show all"],

  eyebrow:["وضعیت زندهٔ تونل","LIVE TUNNEL STATUS"],
  headline:["مسیرهای تونل، تکه‌تکه جلوی چشمت","Every tunnel route, hop by hop"],
  lead:["هر خط یک مسیر است: ایران، واسطه، مقصد. قطعه‌ای که نارنجی یا قرمز شد، همان‌جا مشکل را نشان می‌دهد.","Each line is one route: Iran, relay, exit. The moment a segment turns amber or red, you see exactly where it broke."],
  ctaSpeed:["شروع تست سرعت","Start speed test"], ctaRelays:["مدیریت واسطه‌ها","Manage relays"],
  livePing:["پینگ زنده","Live ping"], livePingSub:["میانگین واسطه‌های سالم","Healthy relay average"],
  received:["دریافت","Received"], sent:["ارسال","Sent"], host:["میزبان ایران","Iran host"], hostSub:["مصرف منابع لحظه‌ای","Live resource use"],
  routesTitle:["ریل مسیرها","Route rails"], routesSub:["ایران ← واسطه ← خروجی؛ تأخیر هر قطعه روی همان قطعه نوشته شده","Iran ← relay ← exit; each hop shows its own latency"],
  filterAll:["همه","All"], filterUp:["سالم","Healthy"], filterWarn:["هشدار","Warning"], filterDown:["قطع","Down"],
  legendUp:["سالم","Healthy"], legendWarn:["هشدار / افت بسته","Warning / loss"], legendDown:["قطع","Down"], legendOff:["غیرفعال","Inactive"],
  connection:["اتصال کل","Overall"], connAllOk:["همه‌چیز وصل است","Everything is connected"], connSome:["بعضی مسیرها مشکل دارند","Some routes need attention"], connNone:["هنوز مسیری نیست","No route yet"],
  connSub:["از {up} مسیر، {up} مسیر سالم است","{up} of {total} routes are healthy"],
  heroCountOk:["سالم","Healthy"], heroCountWarn:["هشدار","Warning"], heroCountBad:["قطع","Down"], heroCountOff:["غیرفعال","Inactive"],
  relaysTitle:["واسطه‌های فعال","Relay fleet"], relaysSub:["هر واسطه چند مسیر را حمل می‌کند","How many routes each relay carries"],
  relayRoutes:["{n} مسیر","{n} routes"], relayNoRoutes:["بدون مسیر","Idle"], railNote:["عدد روی هر خط، تأخیر همان قطعه است. خط‌چین قرمز یعنی شکست همان‌جا رخ داده؛ لازم نیست جای دیگری را بگردی.","The number on each line is that hop's latency. A red hatch means the break is right there; no need to look elsewhere."],
  noRoutesTitle:["هنوز مسیری ساخته نشده","No route yet"], noRoutesBody:["اول یک تانل بساز تا ریل ایران ← واسطه ← خروجی همین‌جا ظاهر شود.","Create a tunnel first and its Iran ← relay ← exit rail will appear here."],
  emptyFilterTitle:["مسیری با این وضعیت نیست","Nothing matches this filter"], emptyFilterBody:["فیلتر را عوض کن یا همهٔ مسیرها را ببین.","Change the filter or show every route."],
  ms:["ms","ms"], load:["بار","Load"], ports:["پورت‌ها","Ports"], via:["از طریق","Via"], total:["مجموع","Total"],
  roleHub:["x-ui","x-ui"], roleRelay:["واسطه","Relay"], roleExit:["خروجی","Exit"], iran:["ایران","Iran"],
  rNoRelay:["واسطه انتخاب نشده؛ این مسیر غیرفعال است.","No relay selected; this route is inactive."],
  rRelayOff:["واسطهٔ «{name}» در دسترس نیست؛ مسیر پشت همین قطعه گیر کرده.","Relay “{name}” is unreachable; the route is stuck at this hop."],
  rPingFail:["واسطه به ping جواب نداد؛ اتصال از ایران قطع است.","Relay did not answer ping; the link from Iran is down."],
  rWarn:["افت بسته در قطعهٔ دوم","Packet loss on the second hop"], rDown:["قطعهٔ دوم پاسخ نمی‌دهد.","The second hop is not responding."],

  serversTitle:["سرورها","Servers"], serversSub:["سرورهای خارج، پورت‌هایشان و واسطه‌ای که هر لوکیشن از آن رد می‌شود.","Foreign servers, their ports, and the relay each location goes through."],
  noPorts:["بدون پورت","No ports"], viaDirect:["واسطه انتخاب نشده (غیرفعال)","No relay selected (inactive)"],
  editPorts:["پورت‌ها","Ports"], rebuild:["ساخت دوباره تانل","Rebuild tunnel"], delServer:["حذف سرور","Delete server"],
  delServerQ:["این سرور حذف شود؟","Delete this server?"], delServerBody:["پورت‌ها و تانل «{name}» حذف می‌شوند و مسیرهایی که از آن به‌عنوان واسطه استفاده می‌کردند غیرفعال می‌شوند.","Ports and the “{name}” tunnel are removed, and routes that used it as a relay become inactive."],
  rebuildTitle:["ساخت دوباره تانل","Rebuild tunnel"], rebuildBody:["با اطلاعات SSH تانل روی هر دو طرف دوباره ساخته می‌شود. رمز SSH ذخیره نمی‌شود.","The tunnel is rebuilt on both sides using SSH. The SSH password is never stored."],
  rebuildDone:["تانل «{name}» دوباره ساخته شد","Tunnel “{name}” rebuilt"], sshUser:["یوزر SSH","SSH user"], sshPass:["رمز SSH (ذخیره نمی‌شود)","SSH password (not stored)"], sshPort:["پورت SSH","SSH port"],
  addTitle:["ایجاد تانل","Create tunnel"], addBody:["تانل روی هر دو طرف ساخته می‌شود و پورت‌ها بعد از انتخاب واسطه فعال می‌شوند. اگر رمز SSH را خالی بگذاری، دستور نصب دستی می‌گیری.","The tunnel is built on both sides and ports activate once a relay is picked. Leave the SSH password empty to get a manual command."],
  addBtn:["ایجاد تانل","Create tunnel"], name:["نام سرور (انگلیسی)","Server name (English)"], namePh:["مثلاً stockholm","e.g. stockholm"],
  ip:["IP سرور خارج","Foreign server IP"], ipPh:["185.14.29.70","185.14.29.70"], sshPh:["رمز SSH","SSH password"], portsLabel:["پورت‌ها، با کاما","Ports, comma separated"], portsPh:["443,8443","443,8443"],
  nameBad:["نام فقط حروف کوچک انگلیسی، عدد و خط تیره؛ حداکثر ۱۲ حرف.","Use 1–12 lowercase letters, digits or hyphens."],
  ipBad:["یک IPv4 معتبر وارد کن، مثل 185.14.29.70","Enter a valid IPv4 address, e.g. 185.14.29.70"],
  portsBad:["پورت‌ها را با کاما بنویس؛ هر کدام بین ۱ تا ۶۵۵۳۵.","Comma-separated ports, each between 1 and 65535."],
  building:["در حال ساخت تانل، تا یک دقیقه…","Building the tunnel, up to a minute…"], created:["تانل «{name}» ساخته شد","Tunnel “{name}” created"],
  manualTitle:["دستور نصب دستی","Manual setup command"], manualBody:["چون رمز SSH را خالی گذاشتی، این دستورها را روی سرور خارج اجرا کن و بعد از تعریف واسطه، پورت‌ها را فعال کن.","Because the SSH password was left empty, run these commands on the foreign server, then pick a relay to activate the ports."],
  needName:["اول نام و IP سرور را کامل کن.","Fill in the server name and IP first."], portsSaved:["پورت‌های «{name}» ذخیره شد","Ports for “{name}” saved"],
  savePorts:["ذخیرهٔ پورت‌ها","Save ports"], serverGone:["سرور «{name}» حذف شد","Server “{name}” deleted"],
  noServersTitle:["هنوز سروری نداری","No servers yet"], noServersBody:["با «ایجاد تانل» اولین سرور خارج و پورت‌هایش را اضافه کن.","Use “Create tunnel” to add your first foreign server and its ports."],

  relaysTitlePage:["واسطه‌ها","Relays"], relaysSubPage:["هر واسطه کانفیگ VLESS یک سرور خارج است. هر تانل از یکی از واسطه‌ها می‌رود.","Each relay is the VLESS config of a foreign server. Every tunnel goes through one of them."],
  sOne:["۱. واسطه‌ها","1. Relays"], sTwo:["۲. هر تانل از کدام واسطه برود","2. Which relay each tunnel uses"],
  addRelay:["تعریف واسطه","Set up a relay"], editRelay:["ویرایش واسطه","Edit relay"], which:["این کانفیگ مال کدام سرور است","Which server is this config for"],
  cfg:["لینک VLESS یا JSON","VLESS link or JSON"], cfgPh:["vless://…","vless://…"], existing:["کانفیگ‌های موجود x-ui","Configs already in x-ui"],
  keep:["کانفیگ فعلی بماند","Keep the current config"], newone:["— کانفیگ جدید —","— new config —"], members:["مسیرهای این واسطه","Routes on this relay"],
  noMembers:["هنوز مسیری از این واسطه رد نمی‌شود.","No route uses this relay yet."],
  delRelayQ:["این واسطه حذف شود؟","Delete this relay?"], delRelayBody:["تانل‌های «{name}» تا انتخاب واسطهٔ دیگر غیرفعال می‌شوند.","Tunnels using “{name}” stay inactive until you pick another relay."],
  needServer:["اول یک تانل ایجاد کن.","Create a tunnel first."], relaySaved:["واسطهٔ «{name}» ذخیره شد","Relay “{name}” saved"], relayBad:["لینک VLESS یا JSON معتبر وارد کن.","Enter a valid VLESS link or JSON."],
  relayName:["نام واسطه","Relay"], linkBad:["لینک باید با vless:// شروع شود یا JSON باشد.","The link must start with vless:// or be JSON."],
  routingTitle:["مسیردهی تانل‌ها","Tunnel routing"], routingSub:["واسطهٔ هر تانل را عوض کن؛ ریل‌ها بلافاصله به‌روز می‌شوند.","Change a tunnel's relay and the rails update instantly."],
  pickRelay:["انتخاب واسطه (غیرفعال)","Pick a relay (off)"], routeSaved:["مسیر «{name}» به «{via}» تغییر کرد","Route “{name}” now goes via “{via}”"],
  noRelays:["هنوز واسطه‌ای تعریف نشده","No relay yet"], noRelaysBody:["واسطه کانفیگ VLESS یک سرور خارج است. تا تعریف نشود، تانل‌ها غیرفعال‌اند.","A relay is a foreign server's VLESS config. Tunnels stay inactive until one exists."],
  speedTitle:["تست سرعت واسطه‌ها","Relay speed test"], speedSub:["سرعت هر کانفیگ از ایران تا اینترنت. هر کدام تا ۳۰ مگابایت مصرف می‌کند.","Speed of each config from Iran to the internet. Up to 30 MB per relay."],
  speedRunning:["در حال تست","Testing"], speedNow:["دارد تست می‌شود","testing"], speedDone:["تست سرعت تمام شد","Speed test finished"],
  speedEmpty:["هنوز تستی نگرفته‌ای","No test yet"], speedEmptyBody:["برای دیدن سرعت واقعی هر واسطه، تست را شروع کن.","Start the test to measure each relay."],

  settingsTitle:["تنظیمات","Settings"], settingsSub:["x-ui، ایران دوم، DNS، رمز پنل و ظاهر","x-ui, second Iran, DNS, panel password and appearance"],
  xuiTitle:["ورود به پنل x-ui","x-ui panel sign-in"], xuiMissing:["x-ui روی این سرور نصب نیست.","x-ui is not installed on this server."],
  installXui:["نصب x-ui","Install x-ui"], installing:["در حال نصب، چند دقیقه طول می‌کشد…","Installing, a few minutes…"], installFail:["نصب ناموفق بود. گزارش را ببین.","Install failed. See the log."],
  xuiLog:["گزارش نصب","Install log"],
  iran2Title:["ایران دوم","Second Iran"], iran2Body:["IP ایران دوم را بده؛ دستورها را روی سرورهای خارج اجرا کن و کد را روی ایران دوم وارد کن. این کد محرمانه است.","Enter the second Iran IP; run the commands on the foreign servers and paste the code on the second Iran. This code is secret."],
  otherIp:["IP ایران دوم","Second Iran IP"], exportCode:["ساخت کد","Make code"], iran2Bad:["IP ایران دوم را درست وارد کن.","Enter a valid second Iran IP."],
  codeReady:["کد اتصال ایران دوم ساخته شد","Second-Iran code is ready"], secretNote:["این کد را جایی عمومی نگذار؛ مثل رمز است.","Keep this code private; it works like a password."],
  dnsTitle:["اتصال دامنه به سرور (Cloudflare)","Point a domain to this server (Cloudflare)"], token:["توکن Cloudflare","Cloudflare token"], zone:["Zone","Zone"], record:["رکورد کامل","Full record"],
  dnsSaved:["رکورد DNS ذخیره شد","DNS record saved"], dnsBad:["توکن، Zone و رکورد را کامل وارد کن.","Fill in token, zone and record."],
  passTitle:["تغییر رمز پنل","Change panel password"], newPass:["رمز عبور جدید","New password"], passHint:["حداقل ۱۰ حرف. رمز جدید جایگزین رمز فعلی می‌شود.","At least 10 characters; it replaces the current password."],
  passShort:["رمز باید حداقل ۱۰ حرف باشد.","Password must be at least 10 characters."], passSaved:["رمز پنل عوض شد","Panel password changed"],
  cert:["دانلود گواهی","Download certificate"], certHint:["برای اینکه کروم رمز را ذخیره کند، گواهی را دانلود و در سیستم خود به‌عنوان معتبر نصب کن.","For Chrome to save the password, download this certificate and install it as trusted on your device."],
  restart:["راه‌اندازی مجدد تانل‌ها","Restart tunnels"], restarted:["تانل‌ها دوباره راه‌اندازی شدند","Tunnels restarted"],
  themeRow:["تم روشن / تیره","Light / dark theme"], themeRowSub:["پیش‌فرض تیره است؛ انتخاب تو ذخیره می‌شود.","Dark by default; your choice is remembered."],
  langRow:["زبان رابط","Interface language"], langRowSub:["فارسی (راست‌به‌چپ) یا انگلیسی","Persian (RTL) or English"],
  logout:["خروج از پنل","Sign out"], logoutSub:["بازگشت به صفحهٔ ورود نمونه","Back to the sample sign-in screen"],
  loginTitle:["ورود به کنسول","Sign in to the console"], loginSub:["این نمونهٔ نمایشی است؛ هر رمز غیرخالی پذیرفته می‌شود.","This is a demo; any non-empty password works."],
  loginUser:["نام کاربری","Username"], loginPass:["رمز عبور","Password"], loginPassPh:["رمز نمونه را وارد کن","Enter the demo password"], loginBtn:["ورود","Sign in"],
  loginEmpty:["رمز عبور را وارد کن.","Enter a password."], loggingIn:["در حال ورود…","Signing in…"], loginOk:["خوش آمدی","Welcome back"], demoNote:["تغییرات این نمونه فقط در همین صفحه می‌مانند و با رفرش پاک می‌شوند.","Demo changes live only on this page and reset on refresh."],
  loading:["در حال خواندن وضعیت تونل‌ها…","Reading tunnel status…"],
};

const T = { fa:{}, en:{} };
for (const k in STR) { T.fa[k] = STR[k][0]; T.en[k] = STR[k][1]; }
let lang = "fa", theme = "dark", tab = "map";
try { lang = localStorage.getItem("gretun.lang") || "fa"; theme = localStorage.getItem("gretun.theme") || "dark"; } catch (e) {}
const t = k => (T[lang] && T[lang][k]) || k;
const fmt = (s, vars) => String(s).replace(/\{(\w+)\}/g, (_, k) => (vars && vars[k] != null ? vars[k] : ""));

/* ============ 11. Sample data (all fake, no network) ============ */
const DATA = {};
let routeFilter = "all";
let booting = true;
const $ = id => document.getElementById(id);
const esc = v => String(v == null ? "" : v).replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
const L = o => !o ? "" : (lang === "fa" ? (o.fa || o.name) : (o.en || o.name));
const peerOf = name => DATA.peers.find(p => p.name === name);
const locOf = name => DATA.locations.find(l => l.name === name);
const geo = name => peerOf(name) || locOf(name) || { name, fa: name, en: name, flag: "🏳️" };
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ============ 12. Icons ============ */
const ICONS = {
  map:'<circle cx="6" cy="19" r="2"/><circle cx="18" cy="5" r="2"/><path d="M8 19h6a4 4 0 0 0 0-8h-4a4 4 0 0 1 0-8h6"/>',
  servers:'<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h4M11 16.5h4"/>',
  relays:'<circle cx="5" cy="19" r="2"/><circle cx="19" cy="9" r="2"/><circle cx="12" cy="14" r="2"/><path d="M6.5 17.5l4-3M13.5 12.5l4-3"/>',
  settings:'<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>',
  activity:'<path d="M3 12h4l2.5-7 5 14 2.5-7h4"/>',
  arrowDown:'<path d="M12 4v16M6 14l6 6 6-6"/>', arrowUp:'<path d="M12 20V4M6 10l6-6 6 6"/>',
  cpu:'<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4" rx="1"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
  plus:'<path d="M12 5v14M5 12h14"/>', x:'<path d="M6 6l12 12M18 6L6 18"/>',
  refresh:'<path d="M20 11a8 8 0 1 0-2.3 6.4M20 4v7h-7"/>',
  trash:'<path d="M4 7h16M9 7V4h6v3M7 7l1 13h8l1-13M10 11v5M14 11v5"/>',
  edit:'<path d="M4 20h4l11-11-4-4L4 16v4zM13.5 6.5l4 4"/>',
  copy:'<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
  check:'<path d="M5 12.5l4.5 4.5L19 7"/>', alert:'<path d="M12 3.5 2.8 19.5h18.4L12 3.5zM12 9.5v4.5M12 17h.01"/>',
  ban:'<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>', play:'<path d="M7 4.5v15l13-7.5-13-7.5z"/>',
  zap:'<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8z"/>', terminal:'<path d="M4 17l6-5-6-5M12 19h8"/>',
  download:'<path d="M12 3v12M7 10l5 5 5-5M4 21h16"/>', info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5h.01"/>',
  shield:'<path d="M12 3l8 3v6c0 5-3.4 8.2-8 9-4.6-.8-8-4-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/>',
  sun:'<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon:'<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z"/>',
  globe:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  lock:'<rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  wifiOff:'<path d="M2 2l20 20M8.5 13.5a5 5 0 0 1 5-1.2M5 10a10 10 0 0 1 4.2-2.2M19 10a10 10 0 0 0-6.5-2.9M12 20h.01"/>',
  clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  link:'<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.5 1.5"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.5-1.5"/>'
};
const icon = k => '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">' + (ICONS[k] || "") + '</svg>';

/* ============ 13. Small DOM helpers ============ */
let toastTimer = null;
function toast(msg, isErr) {
  clearTimeout(toastTimer);
  const e = $("toast");
  if (!e) return;
  e.textContent = msg || "";
  e.className = isErr ? "err" : "";
  if (msg) toastTimer = setTimeout(() => { e.textContent = ""; }, isErr ? 4200 : 2600);
}
function spark(vals, id, blue) {
  const w = 140, h = 32, pad = 3;
  const mx = Math.max.apply(null, vals), mn = Math.min.apply(null, vals), span = (mx - mn) || 1;
  const pts = vals.map((v, i) => [i / (vals.length - 1) * w, h - pad - ((v - mn) / span) * (h - pad * 2)]);
  const line = pts.map(p => p[0].toFixed(1) + "," + p[1].toFixed(1)).join(" ");
  const area = "0," + h + " " + line + " " + w + "," + h;
  return '<svg class="spark' + (blue ? " blue" : "") + '" viewBox="0 0 ' + w + " " + h + '" preserveAspectRatio="none" aria-hidden="true"><polygon points="' + area + '"></polygon><polyline ' + (id ? 'id="' + id + '" ' : "") + 'points="' + line + '"></polyline></svg>';
}
function sparkPoints(vals) {
  const w = 140, h = 32, pad = 3;
  const mx = Math.max.apply(null, vals), mn = Math.min.apply(null, vals), span = (mx - mn) || 1;
  return vals.map((v, i) => (i / (vals.length - 1) * w).toFixed(1) + "," + (h - pad - ((v - mn) / span) * (h - pad * 2)).toFixed(1)).join(" ");
}
function ring(pct, size) {
  size = size || 132;
  const st = 10, r = (size - st) / 2, c = 2 * Math.PI * r, cx = size / 2;
  const dash = (c * clamp(pct, 0, 100) / 100).toFixed(1);
  const id = "rg" + Math.random().toString(36).slice(2, 7);
  return '<svg class="ring" width="' + size + '" height="' + size + '" viewBox="0 0 ' + size + " " + size + '" role="img" aria-label="' + pct + '%">' +
    '<defs><linearGradient id="' + id + '" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="var(--accent)"/><stop offset="1" stop-color="var(--info)"/></linearGradient></defs>' +
    '<circle cx="' + cx + '" cy="' + cx + '" r="' + r + '" fill="none" stroke="var(--ring-track)" stroke-width="' + st + '"/>' +
    '<circle cx="' + cx + '" cy="' + cx + '" r="' + r + '" fill="none" stroke="url(#' + id + ')" stroke-width="' + st + '" stroke-linecap="round" stroke-dasharray="' + dash + " " + c.toFixed(1) + '" transform="rotate(-90 ' + cx + " " + cx + ')"' + (pct <= 0 ? ' opacity="0"' : "") + "/></svg>";
}
function meter(label, val, cls) {
  return '<div class="meter"><span>' + esc(label) + '</span><span class="bar ' + (cls || "") + '"><i style="width:' + clamp(val, 0, 100) + '%"></i></span><b>' + val + '%</b></div>';
}
function flag(o) { return '<span class="flag" aria-hidden="true">' + (o && o.flag ? o.flag : "🏳️") + "</span>"; }
function chips(ports) {
  return ports && ports.length ? ports.map(p => '<span class="chip port">' + esc(p) + "</span>").join("") : '<span class="chip">' + esc(t("noPorts")) + "</span>";
}
function badge(key) {
  const cls = { up: "ok", warn: "warn", down: "bad", off: "mu" }[key] || "mu";
  const label = { up: t("up"), warn: t("warn"), down: t("down"), off: t("offState") }[key];
  return '<span class="badge ' + cls + '"><i class="dot' + (key === "up" ? " pulse" : "") + '"></i>' + label + "</span>";
}

/* ============ 14. Derived tunnel state ============ */
function statusOf(l) {
  const p = l.via === "direct" ? null : peerOf(l.via);
  if (!p || !p.relay) return { key: "off", reason: t("rNoRelay") };
  if (!p.up) {
    const r = (p.name === l.name && p.ms == null) ? t("rPingFail") : fmt(t("rRelayOff"), { name: L(p) });
    return { key: "down", reason: r };
  }
  if (l.base === "warn") return { key: "warn", reason: l.reason ? (l.reason[lang] || l.reason.fa) : t("rWarn") };
  if (l.base === "down") return { key: "down", reason: l.reason ? (l.reason[lang] || l.reason.fa) : t("rDown") };
  return { key: "up", reason: "" };
}
function summary() {
  const total = DATA.locations.length;
  const c = { up: 0, warn: 0, down: 0, off: 0 };
  DATA.locations.forEach(l => { c[statusOf(l).key]++; });
  return { total, up: c.up, warn: c.warn, down: c.down, off: c.off, pct: total ? Math.round(c.up / total * 100) : 0 };
}
function servers() {
  const used = new Set();
  const list = DATA.peers.map(p => {
    const locs = DATA.locations.filter(l => l.address === p.ip);
    locs.forEach(l => used.add(l));
    return { name: p.name, ip: p.ip, peer: p, locs };
  });
  DATA.locations.filter(l => !used.has(l)).forEach(l => {
    let s = list.find(x => x.ip === l.address);
    if (!s) { s = { name: l.name, ip: l.address, peer: null, locs: [] }; list.push(s); }
    s.locs.push(l);
  });
  return list.map(s => {
    const ports = [];
    s.locs.forEach(l => l.ports.forEach(p => { if (ports.indexOf(p) < 0) ports.push(p); }));
    const firstVia = s.locs.find(l => l.via !== "direct" && l.via !== s.name) || s.locs[0] || {};
    return Object.assign({}, s, { ports, via: firstVia.via || "direct" });
  });
}

/* ============ 15. Map page (Rail Console) ============ */
function segHtml(state, ms, label) {
  const msTxt = (state === "down" || state === "off") ? t("off") : (ms == null ? "—" : ms + " " + t("ms"));
  return '<div class="seg s-' + state + '" role="listitem" aria-label="' + esc(label + ": " + msTxt) + '"><span class="track" aria-hidden="true"></span><span class="seg-ms">' + esc(msTxt) + "</span></div>";
}
function routeCard(l, i) {
  const p = l.via === "direct" ? null : peerOf(l.via);
  const st = statusOf(l);
  const stCls = { up: "s-up", warn: "s-warn", down: "s-down", off: "s-off" }[st.key];
  const seg1 = !p ? "off" : (!p.up ? "down" : "up");
  const seg2 = st.key === "off" ? "off" : (st.key === "down" ? "down" : (st.key === "warn" ? "warn" : "up"));
  const total = p && p.up ? p.ms : null;
  const maxTraffic = Math.max.apply(null, DATA.locations.map(x => x.traffic || 0).concat([1]));
  const relayLabel = p ? L(p) : t("pickRelay");
  const relayNode = p
    ? '<div class="node relay' + (!p.up ? " bad" : "") + '" role="listitem">' +
        '<div class="n-top">' + flag(p) + "<span>" + esc(L(p)) + '</span><span class="n-role">' + esc(t("roleRelay")) + "</span></div>" +
        '<span class="n-sub">' + esc(p.ip) + "</span>" +
        '<div class="n-meta"><span class="n-state">' + (p.ms != null ? p.ms + " " + t("ms") : t("off")) + '</span><span class="bar ' + (p.load > 101 ? "warn" : "blue") + '" style="width:46px" aria-hidden="true"><i style="width:' + clamp(p.load, 0, 100) + '%"></i></span></div>' +
      "</div>"
    : '<div class="node relay bad" role="listitem"><div class="n-top"><span>' + esc(t("pickRelay")) + '</span></div><span class="n-sub">—</span></div>';
  const reasonHtml = st.key === "up" ? "" :
    '<span class="reason ' + (st.key === "warn" ? "warn" : (st.key === "off" ? "mu" : "")) + '">' + icon(st.key === "off" ? "ban" : "alert") + "<span>" + esc(st.reason) + "</span></span>";
  return '<article class="route ' + stCls + '" style="--i:' + i + '" aria-label="' + esc(L(l) + " — " + relayLabel + " — " + ({ up: t("up"), warn: t("warn"), down: t("down"), off: t("offState") })[st.key]) + '">' +
    '<div class="route-head">' +
      '<div class="route-title"><span class="route-id">R-' + String(i + 1).padStart(2, "0") + "</span>" + flag(l) + "<h3>" + esc(L(l)) + "</h3>" + badge(st.key) + "</div>" +
      '<span class="route-total">' + esc(t("total")) + ": " + (total != null ? total + " " + t("ms") : "—") + "</span>" +
    "</div>" +
    '<div class="rail" role="list" aria-label="' + esc(t("routesTitle")) + '">' +
      '<div class="node hub" role="listitem"><div class="n-top">' + flag({ flag: "🇮🇷" }) + "<span>" + esc(t("iran")) + '</span><span class="n-role">' + esc(t("roleHub")) + '</span></div><span class="n-sub">' + esc(DATA.ip) + '</span><div class="n-meta"><span class="n-state">' + esc(t("roleHub")) + "</span></div></div>" +
      segHtml(seg1, p ? p.ms : null, t("iran") + " ← " + relayLabel) +
      relayNode +
      segHtml(seg2, l.seg ? l.seg[1] : null, relayLabel + " ← " + L(l)) +
      '<div class="node exit' + (st.key === "down" ? " bad" : "") + '" role="listitem">' +
        '<div class="n-top">' + flag(l) + "<span>" + esc(L(l)) + '</span><span class="n-role">' + esc(t("roleExit")) + "</span></div>" +
        '<span class="n-sub">' + esc(l.address) + "</span>" +
        '<div class="n-meta">' + chips(l.ports) + "</div>" +
      "</div>" +
    "</div>" +
    '<div class="route-foot">' +
      (reasonHtml || '<span class="reason mu">' + icon("check") + "<span>" + esc(t("roleRelay")) + " " + esc(relayLabel) + " · " + esc(t("up")) + "</span></span>") +
      '<span class="traffic"><span>' + (l.traffic > 0 ? l.traffic.toFixed(1) + " MB/s" : "0.0 MB/s") + '</span><span class="bar ' + (st.key === "up" ? "" : (st.key === "warn" ? "warn" : "bad")) + '" aria-hidden="true"><i style="width:' + (l.traffic > 0 ? clamp(l.traffic / maxTraffic * 100, 6, 100) : 0) + '%"></i></span></span>' +
    "</div>" +
  "</article>";
}
function filterBtn(key, label, n) {
  return '<button type="button" id="f-' + key + '" class="filter' + (routeFilter === key ? " on" : "") + '" aria-pressed="' + (routeFilter === key) + '" onclick="setRouteFilter(\'' + key + '\')">' + esc(label) + " <b>" + n + "</b></button>";
}
function boardHtml() {
  const s = summary();
  const head = '<div class="section-head" style="margin-bottom:10px">' +
    '<div><h2 id="routesTitle">' + esc(t("routesTitle")) + '</h2><small class="sub">' + esc(t("routesSub")) + "</small></div>" +
    '<div class="filters" role="group" aria-label="' + esc(t("routesTitle")) + '">' + filterBtn("all", t("filterAll"), s.total) + filterBtn("up", t("filterUp"), s.up) + filterBtn("warn", t("filterWarn"), s.warn) + filterBtn("down", t("filterDown"), s.down + s.off) + "</div>" +
  "</div>" +
  '<div class="legend" aria-hidden="true"><span><i class="l-up"></i>' + esc(t("legendUp")) + '</span><span><i class="l-warn"></i>' + esc(t("legendWarn")) + '</span><span><i class="l-down"></i>' + esc(t("legendDown")) + '</span></div>';
  let body;
  if (!DATA.locations.length) {
    body = '<div class="empty" style="margin-top:12px"><span class="e-ico">' + icon("map") + "</span><b>" + esc(t("noRoutesTitle")) + "</b><p>" + esc(t("noRoutesBody")) + '</p><button type="button" class="btn pri" onclick="addSheet()">' + icon("plus") + esc(t("add")) + "</button></div>";
  } else {
    const rows = DATA.locations.map((l, i) => ({ l, i, st: statusOf(l) })).filter(x => {
      if (routeFilter === "all") return true;
      if (routeFilter === "down") return x.st.key === "down" || x.st.key === "off";
      return x.st.key === routeFilter;
    });
    body = rows.length
      ? '<div class="rail-board" style="margin-top:10px">' + rows.map(x => routeCard(x.l, x.i)).join("") + "</div>"
      : '<div class="empty" style="margin-top:12px"><span class="e-ico">' + icon("ban") + "</span><b>" + esc(t("emptyFilterTitle")) + "</b><p>" + esc(t("emptyFilterBody")) + '</p><button type="button" class="btn" onclick="setRouteFilter(\'all\')">' + esc(t("showAll")) + "</button></div>";
  }
  return head + body;
}
function heroCardHtml() {
  const s = summary();
  const allOk = s.total > 0 && s.up === s.total;
  const none = s.total === 0;
  const connKey = none ? "mu" : (allOk ? "ok" : (s.down > 0 ? "bad" : "warn"));
  const connTxt = none ? t("connNone") : (allOk ? t("connAllOk") : t("connSome"));
  const subTxt = s.total ? fmt("{up} / {total}", { up: s.up, total: s.total }) + " " + t("up") : t("connNone");
  return '<aside class="card hero-card" aria-label="' + esc(t("connection")) + '">' +
    '<div class="ring-wrap">' + ring(s.pct) + '<div class="ring-center"><b>' + s.pct + '%</b><small>' + esc(t("connection")) + "</small></div></div>" +
    "<div>" +
      '<span class="badge ' + connKey + '"><i class="dot' + (allOk ? " pulse" : "") + '"></i>' + esc(connTxt) + "</span>" +
      "<h2>" + esc(t("connCardTitle")) + "</h2>" +
      "<small>" + esc(subTxt) + "</small>" +
      '<div class="counts">' +
        '<div class="count ok"><span>' + esc(t("heroCountOk")) + '</span><b>' + s.up + "</b></div>" +
        '<div class="count warn"><span>' + esc(t("heroCountWarn")) + '</span><b>' + s.warn + "</b></div>" +
        '<div class="count bad"><span>' + esc(t("heroCountBad")) + '</span><b>' + (s.down + s.off) + "</b></div>" +
        '<div class="count"><span>' + esc(t("heroCountOff")) + '</span><b>' + s.off + "</b></div>" +
      "</div>" +
    "</div>" +
  "</aside>";
}
function sideRelaysHtml() {
  if (!DATA.peers.filter(p => p.relay).length) {
    return '<div class="card"><div class="empty" style="border:0;padding:14px 6px;background:transparent"><span class="e-ico">' + icon("relays") + "</span><b>" + esc(t("noRelays")) + "</b><p>" + esc(t("noRelaysBody")) + "</p></div></div>";
  }
  const rows = DATA.peers.filter(p => p.relay).map(p => {
    const n = DATA.locations.filter(l => l.via === p.name).length;
    return '<div class="peer">' +
      '<div class="peer-top"><span class="peer-name">' + flag(p) + "<span>" + esc(L(p)) + '</span><span class="mono">' + esc(p.ip) + "</span></span>" + badge(p.up ? "up" : "down") + "</div>" +
      '<div class="peer-meta"><span>' + (n ? fmt(t("relayRoutes"), { n }) : t("relayNoRoutes")) + '</span><span class="mono">' + (p.ms != null ? p.ms + " " + t("ms") : "—") + " · " + esc(t("load")) + " " + p.load + "%</span></div>" +
      '<span class="bar ' + (!p.up ? "bad" : (p.load > 101 ? "warn" : "")) + '" aria-hidden="true"><i style="width:' + clamp(p.up ? p.load : 0, 0, 100) + '%"></i></span>' +
    "</div>";
  }).join("");
  return '<div class="card">' +
    '<div class="row" style="margin-top:2px"><h2>' + esc(t("relaysTitle")) + "</h2><span class=\"badge info\">" + DATA.peers.filter(p => p.relay).filter(p => p.up).length + " / " + DATA.peers.filter(p => p.relay).length + "</span></div>" +
    rows + '<p class="side-note">' + esc(t("railNote")) + "</p></div>";
}
function kpisHtml() {
  const hist = DATA.history;
  return '<section class="kpis" aria-label="' + esc(t("livePing")) + '">' +
    '<div class="kpi accent"><div class="k-label">' + icon("activity") + "<span>" + esc(t("livePing")) + '</span></div><div class="k-val"><span class="live-dot" aria-hidden="true"></span><span id="livePingVal">' + DATA.live.ms + '</span><small>ms</small></div><div id="livePingSpark">' + spark(DATA.live.series, "livePingLine") + '</div><div class="k-foot"><span>' + esc(t("livePingSub")) + '</span><span class="mono">' + esc(t("up")) + "</span></div></div>" +
    '<div class="kpi"><div class="k-label">' + icon("arrowDown") + "<span>" + esc(t("received")) + '</span></div><div class="k-val">' + DATA.rate.down.toFixed(1) + '<small>MB/s</small></div>' + spark(hist.down, "", true) + '<div class="k-foot"><span>' + esc(t("ports")) + '</span><span class="mono">↓ 443 · 8443</span></div></div>' +
    '<div class="kpi"><div class="k-label">' + icon("arrowUp") + "<span>" + esc(t("sent")) + '</span></div><div class="k-val">' + DATA.rate.up.toFixed(1) + '<small>MB/s</small></div>' + spark(hist.up, "", false) + '<div class="k-foot"><span>' + esc(t("relaysTitle")) + '</span><span class="mono">' + DATA.peers.filter(p => p.up).length + " / " + DATA.peers.length + "</span></div></div>" +
    '<div class="kpi"><div class="k-label">' + icon("cpu") + "<span>" + esc(t("host")) + '</span></div><div class="k-val">' + DATA.metrics.cpu + '<small>% CPU</small></div><div class="host-meters">' + meter("CPU", DATA.metrics.cpu, DATA.metrics.cpu > 75 ? "warn" : "") + meter("RAM", DATA.metrics.mem, DATA.metrics.mem > 75 ? "warn" : "blue") + meter("Disk", DATA.metrics.disk, DATA.metrics.disk > 80 ? "bad" : "blue") + '</div><div class="k-foot"><span>' + esc(t("hostSub")) + '</span><span class="mono">' + esc(DATA.ip) + "</span></div></div>" +
  "</section>";
}
function mapPage() {
  const s = summary();
  return '<section class="hero">' +
    '<div class="hero-copy"><span class="eyebrow"><i class="dot"></i>' + esc(t("eyebrow")) + "</span>" +
      "<h1>" + esc(t("headline")) + "</h1>" +
      '<p class="lead">' + esc(t("lead")) + "</p>" +
      '<div class="hero-cta"><button type="button" class="btn pri" onclick="ctaSpeed()">' + icon("zap") + esc(t("ctaSpeed")) + '</button><button type="button" class="btn ghost" onclick="go(\'relays\')">' + icon("relays") + esc(t("ctaRelays")) + "</button></div></div>" +
    heroCardHtml() +
  "</section>" +
  '<div class="dash"><section aria-labelledby="routesTitle">' + boardHtml() + "</section>" + '<aside class="side">' + sideRelaysHtml() + "</aside></div>" +
  kpisHtml();
}
function skeletonHtml() {
  return '<div aria-busy="true" aria-label="' + esc(t("loading")) + '">' +
    '<div class="hero"><div class="hero-copy"><div class="sk sk-line" style="width:34%;height:14px"></div><div class="sk sk-line" style="width:82%;height:38px;margin-top:16px"></div><div class="sk sk-line" style="width:64%;height:38px"></div><div class="sk sk-line" style="width:88%;height:12px;margin-top:18px"></div><div class="sk sk-line" style="width:42%;height:42px;margin-top:22px;border-radius:12px"></div></div>' +
    '<div class="card" style="display:grid;grid-template-columns:108px 1fr;gap:16px;align-items:center"><div class="sk" style="width:108px;height:108px;border-radius:50%"></div><div><div class="sk sk-line" style="width:55%;height:16px"></div><div class="sk sk-line" style="width:80%;height:12px"></div><div class="sk sk-line" style="width:100%;height:34px;margin-top:14px;border-radius:12px"></div></div></div></div>' +
    '<div class="sk sk-line" style="width:20%;height:18px;margin:4px 0 14px"></div>' +
    '<div class="rail-board">' + [0, 1, 2, 3].map(() => '<div class="sk-route"><div class="sk sk-node"></div><div class="sk sk-seg"></div><div class="sk sk-node"></div><div class="sk sk-seg"></div><div class="sk sk-node"></div></div>').join("") + "</div>" +
    '<div class="kpis">' + [0, 1, 2, 3].map(() => '<div class="kpi"><div class="sk sk-line" style="width:46%"></div><div class="sk sk-line" style="width:64%;height:26px;margin-top:12px"></div><div class="sk sk-line" style="width:90%;height:26px;margin-top:8px"></div></div>').join("") + "</div>" +
  "</div>";
}
function setRouteFilter(f) {
  routeFilter = f;
  draw();
  const b = $("f-" + f);
  if (b) b.focus();
}
function ctaSpeed() {
  go("relays");
  setTimeout(() => { startSpeed(); }, 120);
}
function tickLive() {
  const v = clamp(Math.round(58 + (Math.random() * 14 - 7)), 44, 86);
  DATA.live.series.push(v);
  DATA.live.series.shift();
  DATA.live.ms = v;
  const el = $("livePingVal");
  if (el) el.textContent = v;
  const line = $("livePingLine");
  if (line) line.setAttribute("points", sparkPoints(DATA.live.series));
}

/* ============ 16. Shell: header, nav, dock ============ */
function renderChrome() {
  const tabs = ["map", "servers", "relays", "settings"];
  const tabBtn = (k, mobile) => '<button type="button" class="tab' + (tab === k ? " on" : "") + '"' + (tab === k ? ' aria-current="page"' : "") + ' onclick="go(\'' + k + '\')">' + icon(k) + "<span>" + esc(t(k)) + "</span></button>";
  const themeBtn = '<button type="button" class="icon-btn" onclick="toggleTheme()" aria-label="' + esc(t("themeRow")) + '" title="' + esc(t("themeRow")) + '">' + icon(theme === "dark" ? "sun" : "moon") + "</button>";
  const langBtn = '<button type="button" class="icon-btn" onclick="toggleLang()" aria-label="' + esc(t("langRow")) + '" title="' + esc(t("langRow")) + '">' + icon("globe") + "</button>";
  $("topIn").innerHTML =
    '<a class="brand" href="#" onclick="go(\'map\');return false" aria-label="gretun"><span class="brand-mark">' + icon("relays") + '</span><span class="brand-txt"><b>gretun</b><small>' + esc(t("brandSub")) + "</small></span></a>" +
    (DATA.logged ? '<nav class="tabs" aria-label="' + esc(t("map")) + '">' + tabs.map(k => tabBtn(k, false)).join("") + "</nav>" : "") +
    '<span class="top-sp"></span><div class="top-actions"><span class="clock" id="clock" aria-hidden="true"></span>' + langBtn + themeBtn + "</div>";
  const dock = $("dock");
  if (DATA.logged) {
    dock.innerHTML = '<div class="dock-in">' + tabs.map(k => tabBtn(k, true)).join("") + "</div>";
    dock.hidden = false;
  } else {
    dock.innerHTML = "";
    dock.hidden = true;
  }
  tickClock();
}
function tickClock() {
  const el = $("clock");
  if (!el) return;
  try {
    const d = new Date();
    el.textContent = d.toLocaleTimeString(lang === "fa" ? "fa-IR" : "en-GB", { hour: "2-digit", minute: "2-digit", hour12: false });
  } catch (e) { el.textContent = ""; }
}
function toggleTheme() {
  theme = theme === "dark" ? "light" : "dark";
  try { localStorage.setItem("gretun.theme", theme); } catch (e) {}
  draw();
}
function toggleLang() {
  lang = lang === "fa" ? "en" : "fa";
  try { localStorage.setItem("gretun.lang", lang); } catch (e) {}
  draw();
}
function go(next) {
  tab = next;
  closeSheet();
  draw();
  window.scrollTo(0, 0);
  const main = $("app");
  if (main) main.focus({ preventScroll: true });
}
function draw() {
  const root = document.documentElement;
  root.lang = lang;
  root.dir = lang === "fa" ? "rtl" : "ltr";
  root.dataset.t = theme;
  renderChrome();
  const app = $("app");
  if (!DATA.logged) { app.innerHTML = loginView(); return; }
  if (booting) { app.innerHTML = skeletonHtml(); return; }
  app.innerHTML = pages[tab] ? pages[tab]() : pages.map();
  if (tab === "relays") renderSpeedCard();
}
/* ============ 17. Extra copy ============ */
const EXTRA = {
  copyFail:["کپی نشد؛ متن را دستی انتخاب کن.","Copy failed; select the text manually."],
  relayDeleted:["واسطهٔ «{name}» حذف شد","Relay “{name}” deleted"],
  certDemoTitle:["گواهی TLS (نمونه)","TLS certificate (sample)"],
  certDemoBody:["در نسخهٔ واقعی gretun فایل gretun.crt از همین سرور دانلود و به‌عنوان معتبر نصب می‌شود. این نمونه فقط متن گواهی را نشان می‌دهد.","In real gretun, gretun.crt is downloaded from this server and installed as trusted. This demo only shows sample certificate text."],
  appearanceTitle:["ظاهر، زبان و حساب","Appearance, language & account"],
  manualNote:["بعد از اجرا، از تب واسطه‌ها یک واسطه انتخاب کن تا پورت‌ها فعال شوند.","After running it, pick a relay in the Relays tab to activate the ports."],
  electronNote:["این یک نمونهٔ نمایشی است؛ داده‌ها واقعی نیستند.","This is a demo; the data is not real."],
  connCardTitle:["وضعیت کل تونل‌ها","Overall tunnel health"]
};
for (const k in EXTRA) { STR[k] = EXTRA[k]; T.fa[k] = EXTRA[k][0]; T.en[k] = EXTRA[k][1]; }

/* ============ 18. Sheet, focus, form helpers ============ */
let lastFocus = null, confirmFn = null;
function openSheet(html) {
  lastFocus = document.activeElement;
  const v = $("veil"), s = $("sheet");
  s.innerHTML = html;
  v.hidden = false;
  document.body.style.overflow = "hidden";
  s.querySelectorAll("input,textarea,select").forEach(el => {
    el.addEventListener("input", () => setErr(el.id, ""));
    el.addEventListener("change", () => setErr(el.id, ""));
  });
  setTimeout(() => {
    const f = s.querySelector("input:not([readonly]),textarea,select,button:not(.sheet-x)");
    (f || s.querySelector(".sheet-x") || s).focus();
  }, 40);
}
function closeSheet() {
  const v = $("veil");
  if (!v || v.hidden) return;
  v.hidden = true;
  $("sheet").innerHTML = "";
  document.body.style.overflow = "";
  confirmFn = null;
  const lf = lastFocus;
  lastFocus = null;
  if (lf && document.contains(lf)) { try { lf.focus({ preventScroll: true }); } catch (e) {} }
}
function sheetHead(title, sub) {
  return '<div class="sheet-head"><div><h2 id="sheetTitle">' + esc(title) + "</h2>" + (sub ? "<p>" + esc(sub) + "</p>" : "") + '</div><button type="button" class="sheet-x" onclick="closeSheet()" aria-label="' + esc(t("close")) + '">' + icon("x") + "</button></div>";
}
function confirmSheet(title, body, fn, btnLabel) {
  confirmFn = fn;
  openSheet(sheetHead(title) + '<p class="sub" style="line-height:1.95;font-size:12.5px;margin-top:8px">' + esc(body) + "</p>" +
    '<div class="sheet-actions"><button type="button" class="btn" onclick="closeSheet()">' + esc(t("cancel")) + '</button><button type="button" class="btn danger" id="confirmBtn" onclick="runConfirm(this)">' + icon("trash") + esc(btnLabel || t("del")) + "</button></div>");
}
function runConfirm(btn) {
  if (!confirmFn) return;
  const fn = confirmFn;
  confirmFn = null;
  fn(btn);
}
function setErr(id, msg) {
  const el = $(id), box = $(id + "-err");
  if (el) { el.classList.toggle("invalid", !!msg); el.setAttribute("aria-invalid", msg ? "true" : "false"); }
  if (box) box.textContent = msg || "";
  return !msg;
}
function fInput(id, label, o) {
  o = o || {};
  return '<div class="field"><label for="' + id + '">' + esc(label) + "</label>" +
    '<input id="' + id + '" type="' + (o.type || "text") + '"' + (o.ltr === false ? "" : ' class="ltr"') + ' value="' + esc(o.value || "") + '"' +
    (o.ph ? ' placeholder="' + esc(o.ph) + '"' : "") + ' autocomplete="' + (o.auto || "off") + '" autocapitalize="off" spellcheck="false"' +
    ' aria-describedby="' + id + '-err"' + (o.maxlength ? ' maxlength="' + o.maxlength + '"' : "") + (o.readonly ? " readonly" : "") + ">" +
    '<span class="err" id="' + id + '-err" role="alert"></span>' + (o.hint ? '<span class="hint">' + esc(o.hint) + "</span>" : "") + "</div>";
}
function fSelect(id, label, options, hint) {
  return '<div class="field"><label for="' + id + '">' + esc(label) + '</label><select id="' + id + '">' + options + '</select><span class="err" id="' + id + '-err" role="alert"></span>' + (hint ? '<span class="hint">' + esc(hint) + "</span>" : "") + "</div>";
}
const RE_NAME = /^[a-z0-9-]{1,12}$/;
const RE_IP = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const RE_PORT = /^\d{1,5}$/;
function validPort(v) { return RE_PORT.test(v) && +v >= 1 && +v <= 65535; }
function parsePorts(str) {
  const parts = String(str || "").trim().split(/[,\s،]+/).filter(Boolean);
  if (!parts.length) return { ok: true, ports: [] };
  const ports = [];
  for (const part of parts) {
    if (!validPort(part)) return { ok: false, ports: [] };
    const n = +part;
    if (ports.indexOf(n) < 0) ports.push(n);
  }
  return { ok: true, ports };
}
async function copyText(id) {
  const el = $(id);
  if (!el) return;
  const text = el.textContent || "";
  try { await navigator.clipboard.writeText(text); toast(t("copied")); return; } catch (e) {}
  try {
    const ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", ""); ta.style.cssText = "position:fixed;inset:0;opacity:0;pointer-events:none";
    document.body.appendChild(ta); ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    if (ok) { toast(t("copied")); return; }
  } catch (e2) {}
  toast(t("copyFail"), true);
}

/* ============ 19. Login ============ */
function loginView() {
  return '<div class="login"><form class="card login-card" onsubmit="doLogin(event)" novalidate>' +
    '<div class="login-brand"><span class="brand-mark">' + icon("relays") + '</span><h1>gretun</h1><p>' + esc(t("loginTitle")) + "</p></div>" +
    '<p class="sub" style="text-align:center;line-height:1.9;font-size:12px;margin-bottom:4px">' + esc(t("loginSub")) + "</p>" +
    fInput("lu", t("loginUser"), { value: "admin", readonly: true }) +
    fInput("lp", t("loginPass"), { type: "password", ltr: false, ph: t("loginPassPh"), auto: "current-password", hint: t("loginEmpty") }) +
    '<button type="submit" class="btn pri w" id="loginBtn" style="margin-top:16px">' + icon("lock") + esc(t("loginBtn")) + "</button>" +
    '<div class="login-foot"><button type="button" class="btn sm ghost" onclick="certSheet()">' + icon("download") + esc(t("cert")) + "</button><small>" + esc(t("demoNote")) + "</small></div>" +
  "</form></div>";
}
async function doLogin(e) {
  if (e) e.preventDefault();
  const pw = $("lp");
  if (!pw || !pw.value.trim()) { setErr("lp", t("loginEmpty")); if (pw) pw.focus(); return; }
  const btn = $("loginBtn");
  if (btn) { btn.disabled = true; btn.innerHTML = icon("refresh") + esc(t("loggingIn")); }
  await sleep(550);
  DATA.logged = true; booting = false; tab = "map";
  draw();
  toast(t("loginOk"));
}
function logout() {
  closeSheet();
  DATA.logged = false; tab = "map";
  draw();
  toast(t("logout"));
}
function certSheet() {
  openSheet(sheetHead(t("certDemoTitle"), t("certDemoBody")) +
    '<pre>-----BEGIN CERTIFICATE-----\nMIIB7TCB0aADAgECAhRgcmV0dW4tZGVtby1jZXJ0aWZpY2F0ZQ==\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA (sample)\nU2FtcGxlIGNlcnRpZmljYXRlIGZvciB0aGUgZ3JldHVuIGRlbW8=\n-----END CERTIFICATE-----</pre>' +
    '<div class="sheet-actions"><button type="button" class="btn pri" onclick="closeSheet()">' + esc(t("ok")) + "</button></div>");
}

/* ============ 20. Servers page ============ */
function viaNameHtml(l) {
  const p = l.via === "direct" ? null : peerOf(l.via);
  if (!p || !p.relay) return '<span class="badge mu">' + icon("ban") + " " + esc(t("viaDirect")) + "</span>";
  return '<span class="badge info">' + flag(p) + " " + esc(t("via") + " " + L(p)) + (p.up ? "" : " · " + esc(t("down"))) + "</span>";
}
function serverCard(s) {
  const g = geo(s.name);
  const locs = s.locs.length ? s.locs : [null];
  const steps = locs.map(l => {
    if (!l) {
      return '<div class="step"><div class="grow"><span class="chip">' + esc(t("noPorts")) + '</span></div><button type="button" class="btn sm" onclick="portSheet(\'' + esc(s.name) + '\')">' + icon("edit") + esc(t("editPorts")) + "</button></div>";
    }
    return '<div class="step"><div class="grow"><div class="row wrap gap8" style="justify-content:flex-start">' + chips(l.ports) + '</div><div style="margin-top:6px">' + viaNameHtml(l) + "</div></div>" +
      '<button type="button" class="btn sm" onclick="portSheet(\'' + esc(l.name) + '\')">' + icon("edit") + esc(t("editPorts")) + "</button></div>";
  }).join("");
  const peerBadge = s.peer ? badge(s.peer.up ? "up" : "down") : '<span class="badge info">' + esc(t("ports")) + "</span>";
  const peerInfo = s.peer
    ? '<span class="sub mono ltr">' + (s.peer.ms != null ? s.peer.ms + " " + t("ms") : "—") + " · " + esc(t("load")) + " " + s.peer.load + '%</span><div class="row gap8">' +
      '<button type="button" class="btn sm" onclick="deploySheet(\'' + esc(s.name) + '\')">' + icon("refresh") + esc(t("rebuild")) + "</button>" +
      '<button type="button" class="btn sm danger" onclick="delServer(\'' + esc(s.name) + '\')" aria-label="' + esc(t("delServer") + " " + L(g)) + '">' + icon("trash") + "</button></div>"
    : '<span class="sub">' + esc(t("viaDirect")) + '</span><button type="button" class="btn sm danger" onclick="delServer(\'' + esc(s.name) + '\')">' + icon("trash") + esc(t("del")) + "</button>";
  return '<article class="card tunnel-card">' +
    '<div class="row" style="align-items:flex-start"><div class="grow"><h3>' + flag(g) + " " + esc(L(g)) + '</h3><small class="mono ltr" style="display:inline-block;margin-top:3px">' + esc(s.ip) + "</small></div>" + peerBadge + "</div>" +
    '<div style="margin-top:10px">' + steps + "</div>" +
    '<div class="divider"></div><div class="row wrap">' + peerInfo + "</div>" +
  "</article>";
}
function serversPage() {
  const list = servers();
  const head = '<div class="section-head"><div><h2>' + esc(t("serversTitle")) + '</h2><small class="sub">' + esc(t("serversSub")) + '</small></div><button type="button" class="btn pri" onclick="addSheet()">' + icon("plus") + esc(t("add")) + "</button></div>";
  if (!list.length) {
    return head + '<div class="empty" style="margin-top:14px"><span class="e-ico">' + icon("servers") + "</span><b>" + esc(t("noServersTitle")) + "</b><p>" + esc(t("noServersBody")) + '</p><button type="button" class="btn pri" onclick="addSheet()">' + icon("plus") + esc(t("add")) + "</button></div>";
  }
  return head + '<div class="grid" style="margin-top:14px">' + list.map(serverCard).join("") + "</div>";
}
function portSheet(name) {
  const l = locOf(name);
  const g = geo(name);
  openSheet(sheetHead(t("editPorts") + " — " + L(g), t("portsBad")) +
    fInput("wp", t("portsLabel"), { value: l ? l.ports.join(",") : "", ph: t("portsPh") }) +
    '<div class="sheet-actions"><button type="button" class="btn" onclick="closeSheet()">' + esc(t("cancel")) + '</button><button type="button" class="btn pri" id="portsBtn" onclick="savePorts(this,\'' + esc(name) + '\')">' + icon("check") + esc(t("savePorts")) + "</button></div>");
}
async function savePorts(btn, name) {
  const r = parsePorts($("wp").value);
  if (!r.ok) { setErr("wp", t("portsBad")); $("wp").focus(); return; }
  btn.disabled = true;
  await sleep(360);
  const l = locOf(name);
  if (l) l.ports = r.ports;
  else {
    const s = servers().find(x => x.name === name);
    if (s) {
      const g = geo(s.name);
      DATA.locations.push({ name: s.name, fa: g.fa || s.name, en: g.en || s.name, flag: g.flag || "🏳️", address: s.ip, via: "direct", ports: r.ports, traffic: 0, seg: [null, null], base: "up" });
    }
  }
  closeSheet(); draw();
  toast(fmt(t("portsSaved"), { name: L(geo(name)) }));
}
async function delServer(name) {
  const s = servers().find(x => x.name === name);
  if (!s) return;
  const g = geo(s.name);
  confirmSheet(t("delServerQ"), fmt(t("delServerBody"), { name: L(g) }), async btn => {
    btn.disabled = true;
    await sleep(420);
    if (s.peer) {
      const idx = DATA.peers.indexOf(s.peer);
      if (idx >= 0) DATA.peers.splice(idx, 1);
      DATA.locations.forEach(l => { if (l.via === s.peer.name) l.via = "direct"; });
    }
    DATA.locations = DATA.locations.filter(l => l.address !== s.ip);
    DATA.speed.rows = []; DATA.speed.done = false;
    closeSheet(); draw();
    toast(fmt(t("serverGone"), { name: L(g) }));
  });
}
function deploySheet(name) {
  const s = servers().find(x => x.name === name);
  if (!s || !s.peer) return;
  openSheet(sheetHead(t("rebuildTitle") + " — " + L(geo(name)), t("rebuildBody")) +
    fInput("su", t("sshUser"), { value: "root" }) +
    fInput("sp_", t("sshPass"), { type: "password", ltr: false, ph: t("sshPass") }) +
    fInput("so", t("sshPort"), { value: "22" }) +
    '<div class="sheet-actions"><button type="button" class="btn" onclick="closeSheet()">' + esc(t("cancel")) + '</button><button type="button" class="btn pri" id="deployBtn" onclick="doDeploy(this,\'' + esc(name) + '\')">' + icon("refresh") + esc(t("rebuild")) + "</button></div>");
}
async function doDeploy(btn, name) {
  const su = $("su").value.trim(), so = $("so").value.trim();
  let ok = true;
  if (!su) { setErr("su", t("sshUser")); ok = false; }
  if (!validPort(so)) { setErr("so", t("portsBad")); ok = false; }
  if (!ok) return;
  const old = btn.innerHTML;
  btn.disabled = true; btn.textContent = t("building");
  await sleep(1050);
  const p = peerOf(name);
  if (p) {
    p.up = true;
    p.ms = Math.round(58 + Math.random() * 18);
    p.load = p.load > 0 ? p.load : 36;
    DATA.locations.forEach(l => {
      if (l.via === p.name && (!l.seg || l.seg[1] == null)) l.seg = [18, 38 + ((l.name.length * 7) % 22)];
    });
  }
  DATA.speed.rows = []; DATA.speed.done = false;
  closeSheet(); draw();
  toast(fmt(t("rebuildDone"), { name: L(geo(name)) }));
}
function manualCommand(node, ports) {
  const p = ports && ports.length ? ports.join(",") : "443";
  return "# 1) روی سرور خارج اجرا کن\n" +
    "ssh root@" + node.ip + " -p 22\n" +
    "ip tunnel add gre-" + node.name + " mode gre remote " + DATA.ip + " local " + node.ip + " ttl 255\n" +
    "ip link set gre-" + node.name + " up\n" +
    "# 2) برگرد به تب واسطه‌ها و یک واسطه برای «" + node.name + "» انتخاب کن\n" +
    "#    پورت‌های " + p + " بعد از انتخاب واسطه فعال می‌شوند";
}
function addSheet() {
  openSheet(sheetHead(t("addTitle"), t("addBody")) +
    fInput("rn", t("name"), { ph: t("namePh"), maxlength: 12, hint: t("nameBad") }) +
    fInput("ri", t("ip"), { ph: t("ipPh"), hint: t("ipBad") }) +
    '<div class="row gap8" style="align-items:flex-start;gap:10px"><div class="grow">' + fInput("su", t("sshUser"), { value: "root" }) + '</div><div style="width:110px;flex:none">' + fInput("so", t("sshPort"), { value: "22" }) + "</div></div>" +
    fInput("sp_", t("sshPass"), { type: "password", ltr: false, ph: t("sshPass") }) +
    fInput("wp", t("portsLabel"), { ph: t("portsPh"), hint: t("portsBad") }) +
    '<div class="sheet-actions"><button type="button" class="btn" onclick="closeSheet()">' + esc(t("cancel")) + '</button><button type="button" class="btn pri" id="createBtn" onclick="createTunnel(this)">' + icon("plus") + esc(t("addBtn")) + "</button></div>");
}
async function createTunnel(btn) {
  const name = $("rn").value.trim().toLowerCase(), ip = $("ri").value.trim(), su = $("su").value.trim(), sp = $("sp_").value, so = $("so").value.trim(), wp = $("wp").value;
  let ok = true, first = null;
  const fail = (id, msg) => { setErr(id, msg); ok = false; if (!first) first = id; };
  if (!RE_NAME.test(name)) fail("rn", t("nameBad"));
  else if (DATA.peers.some(p => p.name === name) || DATA.locations.some(l => l.name === name)) fail("rn", t("nameBad"));
  if (!RE_IP.test(ip)) fail("ri", t("ipBad"));
  if (!su) fail("su", t("sshUser"));
  if (!validPort(so)) fail("so", t("portsBad"));
  const pr = parsePorts(wp);
  if (!pr.ok) fail("wp", t("portsBad"));
  if (!ok) { if (first && $(first)) $(first).focus(); return; }
  btn.disabled = true; btn.textContent = t("building");
  await sleep(1000);
  const node = {
    name, fa: name, en: name, flag: "🏳️", ip, up: true, ms: Math.round(52 + Math.random() * 26), load: Math.round(26 + Math.random() * 18), rx: 0, tx: 0,
    out: name + "-main", relay: "vless://demo-" + name + "-" + Math.random().toString(36).slice(2, 10) + "@" + ip + ":443?security=reality&sni=" + name + ".mmd-tun.net&fp=chrome&type=tcp&flow=xtls-rprx-vision#" + name
  };
  DATA.peers.push(node);
  if (pr.ports.length) {
    DATA.locations.push({ name, fa: name, en: name, flag: "🏳️", address: ip, via: "direct", ports: pr.ports, traffic: 0, seg: [18, Math.round(38 + Math.random() * 20)], base: "up" });
  }
  DATA.speed.rows = []; DATA.speed.done = false;
  if (!sp) {
    closeSheet(); draw();
    openSheet(sheetHead(t("manualTitle"), t("manualBody")) + "<pre>" + esc(manualCommand(node, pr.ports)) + '</pre><p class="sub" style="margin-top:10px;line-height:1.8">' + esc(t("manualNote")) + '</p><div class="sheet-actions"><button type="button" class="btn pri" onclick="closeSheet()">' + esc(t("ok")) + "</button></div>");
    return;
  }
  closeSheet(); draw();
  toast(fmt(t("created"), { name }));
}

/* ============ 21. Relays page ============ */
function relayCard(p) {
  const members = DATA.locations.filter(l => l.via === p.name);
  return '<article class="card tunnel-card">' +
    '<div class="row" style="align-items:flex-start"><div class="grow"><h3>' + flag(p) + " " + esc(L(p)) + ' <span class="route-id">' + esc(p.out || "cfg") + '</span></h3><small class="mono ltr" style="display:inline-block;margin-top:3px">' + esc(p.ip) + "</small></div>" + badge(p.up ? "up" : "down") + "</div>" +
    '<div class="row wrap gap8" style="margin-top:10px;justify-content:flex-start">' +
      '<span class="badge ' + (p.up ? "info" : "mu") + '">' + icon("activity") + " " + (p.ms != null ? p.ms + " " + t("ms") : t("off")) + "</span>" +
      '<span class="badge ' + (p.load > 101 ? "warn" : "mu") + '">' + esc(t("load")) + " " + p.load + "%</span>" +
      '<span class="badge mu">' + esc(members.length ? fmt(t("relayRoutes"), { n: members.length }) : t("relayNoRoutes")) + "</span>" +
    "</div>" +
    '<span class="bar ' + (!p.up ? "bad" : (p.load > 101 ? "warn" : "")) + '" style="margin-top:10px" aria-hidden="true"><i style="width:' + clamp(p.up ? p.load : 0, 0, 100) + '%"></i></span>' +
    '<div class="divider"></div><div class="row wrap"><div class="grow"><small style="line-height:1.8;display:block">' + (members.length ? esc(t("members")) + ": " + esc(members.map(m => L(m)).join(lang === "fa" ? "، " : ", ")) : esc(t("noMembers"))) + "</small></div>" +
    '<div class="row gap8"><button type="button" class="btn sm" onclick="relaySheet(\'' + esc(p.name) + '\')">' + icon("edit") + esc(t("edit")) + '</button><button type="button" class="btn sm danger" onclick="delRelay(\'' + esc(p.name) + '\')">' + icon("trash") + esc(t("del")) + "</button></div></div>" +
  "</article>";
}
function routingCard() {
  const head = '<div class="row wrap" style="align-items:flex-start"><div class="grow"><h2>' + esc(t("sTwo")) + '</h2><small class="sub">' + esc(t("routingSub")) + "</small></div></div>";
  if (!DATA.locations.length) {
    return '<div class="card section-gap">' + head + '<div class="empty" style="margin-top:12px"><span class="e-ico">' + icon("map") + "</span><b>" + esc(t("needServer")) + "</b><p>" + esc(t("noRoutesBody")) + '</p><button type="button" class="btn pri" onclick="addSheet()">' + icon("plus") + esc(t("add")) + "</button></div></div>";
  }
  const rows = DATA.locations.map((l, i) => {
    const st = statusOf(l);
    const opts = '<option value="direct"' + (l.via === "direct" ? " selected" : "") + ">" + esc(t("pickRelay")) + "</option>" +
      DATA.peers.filter(p => p.relay).map(p => '<option value="' + esc(p.name) + '"' + (l.via === p.name ? " selected" : "") + ">" + esc(t("via") + " " + L(p) + (p.up ? "" : " · " + t("down"))) + "</option>").join("");
    return '<div class="step"><span class="num">' + (i + 1) + "</span>" +
      '<div class="grow"><b>' + flag(l) + " " + esc(L(l)) + '</b> <small class="mono ltr">' + esc(l.address) + "</small>" +
      '<div class="row wrap gap8" style="justify-content:flex-start;margin-top:6px">' + chips(l.ports) + badge(st.key) + "</div></div>" +
      '<select style="width:190px" aria-label="' + esc(t("via") + " " + L(l)) + '" onchange="setRoute(this,\'' + esc(l.name) + '\')">' + opts + "</select></div>";
  }).join("");
  return '<div class="card section-gap">' + head + '<div style="margin-top:10px">' + rows + "</div></div>";
}
function relaysPage() {
  const rel = DATA.peers.filter(p => p.relay);
  const head = '<div class="section-head"><div><span class="eyebrow">' + esc(t("relaysTitlePage")) + '</span><h2 style="margin-top:4px">' + esc(t("sOne")) + '</h2><small class="sub">' + esc(t("relaysSubPage")) + '</small></div><button type="button" class="btn pri" onclick="relaySheet()">' + icon("plus") + esc(t("addRelay")) + "</button></div>";
  const grid = rel.length
    ? '<div class="grid" style="margin-top:14px">' + rel.map(relayCard).join("") + "</div>"
    : '<div class="empty" style="margin-top:14px"><span class="e-ico">' + icon("relays") + "</span><b>" + esc(t("noRelays")) + "</b><p>" + esc(t("noRelaysBody")) + '</p><button type="button" class="btn pri" onclick="relaySheet()">' + icon("plus") + esc(t("addRelay")) + "</button></div>";
  return head + grid + routingCard() +
    '<div class="card section-gap" id="speedCard">' + speedCardHtml() + "</div>";
}
function setRoute(sel, name) {
  const l = locOf(name);
  if (!l) return;
  const via = sel.value;
  sel.disabled = true;
  setTimeout(() => {
    l.via = via;
    const p = peerOf(via);
    if (p && p.up && l.base === "up" && (!l.seg || l.seg[1] == null)) {
      const first = (DATA.locations.find(x => x.via === p.name && x.seg && x.seg[0] != null) || {}).seg;
      l.seg = [first ? first[0] : Math.max(14, (p.ms || 60) - 44), Math.round(42 + (l.name.length * 5) % 20)];
    }
    draw();
    toast(fmt(t("routeSaved"), { name: L(l), via: via === "direct" ? t("offState") : L(geo(via)) }));
  }, 280);
}
function relaySheet(name) {
  if (!DATA.peers.length) { toast(t("needServer"), true); addSheet(); return; }
  const isNew = !name;
  const p = peerOf(name) || DATA.peers[0];
  const tags = [];
  DATA.peers.forEach(x => { if (x.out && tags.indexOf(x.out) < 0) tags.push(x.out); });
  const peerOpts = DATA.peers.map(x => '<option value="' + esc(x.name) + '"' + (x.name === p.name ? " selected" : "") + ">" + esc(L(x)) + " — " + esc(x.ip) + "</option>").join("");
  let existing = "";
  if (tags.length) {
    const firstOpt = isNew ? t("newone") : (p.relay ? t("keep") : t("newone"));
    existing = fSelect("kf", t("existing"), '<option value="">' + esc(firstOpt) + "</option>" + tags.map(x => '<option value="' + esc(x) + '">' + esc(x) + "</option>").join(""), isNew ? "" : t("keep"));
  }
  openSheet(sheetHead(isNew ? t("addRelay") : t("editRelay")) +
    fSelect("rp", t("which"), peerOpts) + existing +
    '<div class="field"><label for="kl">' + esc(t("cfg")) + '</label><textarea id="kl" class="ltr" spellcheck="false" placeholder="' + esc(t("cfgPh")) + '" aria-describedby="kl-err">' + esc(isNew ? "" : (p.relay || "")) + '</textarea><span class="err" id="kl-err" role="alert"></span><span class="hint">' + esc(t("linkBad")) + "</span></div>" +
    '<div class="sheet-actions"><button type="button" class="btn" onclick="closeSheet()">' + esc(t("cancel")) + '</button><button type="button" class="btn pri" id="relayBtn" onclick="saveRelay(this)">' + icon("check") + esc(t("save")) + "</button></div>");
}
async function saveRelay(btn) {
  const p = peerOf($("rp").value);
  if (!p) return;
  const from = $("kf") ? $("kf").value : "";
  const link = $("kl").value.trim();
  if (!from) {
    const looksJson = link.charAt(0) === "{" && link.charAt(link.length - 1) === "}";
    if (!/^vless:\/\/[^\s]+$/i.test(link) && !looksJson) { setErr("kl", t("linkBad")); $("kl").focus(); return; }
  }
  btn.disabled = true;
  await sleep(460);
  p.relay = from
    ? "vless://" + p.out + "-" + from + "@" + p.ip + ":443?security=reality&sni=" + p.name + ".mmd-tun.net&fp=chrome&type=tcp&flow=xtls-rprx-vision#" + p.name
    : link;
  p.out = from || p.out || (p.name + "-main");
  p.up = true;
  p.ms = Math.round(54 + Math.random() * 22);
  if (!p.load) p.load = 36;
  DATA.locations.forEach(l => {
    if (l.via === p.name && (!l.seg || l.seg[1] == null)) l.seg = [Math.max(14, p.ms - 42), 46];
  });
  DATA.speed.rows = []; DATA.speed.done = false;
  closeSheet(); draw();
  toast(fmt(t("relaySaved"), { name: L(p) }));
}
async function delRelay(name) {
  const p = peerOf(name);
  if (!p) return;
  confirmSheet(t("delRelayQ"), fmt(t("delRelayBody"), { name: L(p) }), async btn => {
    btn.disabled = true;
    await sleep(420);
    const idx = DATA.peers.indexOf(p);
    if (idx >= 0) DATA.peers.splice(idx, 1);
    DATA.locations.forEach(l => { if (l.via === p.name) l.via = "direct"; });
    DATA.speed.rows = []; DATA.speed.done = false;
    closeSheet(); draw();
    toast(fmt(t("relayDeleted"), { name: L(p) }));
  });
}

/* ============ 22. Speed test ============ */
let speedRun = 0;
function speedCardHtml() {
  const head = '<div class="row wrap" style="align-items:flex-start"><div class="grow"><h2>' + esc(t("speedTitle")) + '</h2><small class="sub">' + esc(t("speedSub")) + "</small></div>" +
    '<button type="button" class="btn ' + (DATA.speed.running ? "" : "pri") + '" id="speedBtn" onclick="startSpeed()"' + (DATA.speed.running || !DATA.peers.length ? " disabled" : "") + ">" + icon(DATA.speed.running ? "activity" : "play") + esc(DATA.speed.running ? t("speedRunning") + "…" : t("start")) + "</button></div>";
  if (!DATA.peers.length) {
    return head + '<div class="empty" style="margin-top:12px"><span class="e-ico">' + icon("zap") + "</span><b>" + esc(t("noRelays")) + "</b><p>" + esc(t("noRelaysBody")) + '</p><button type="button" class="btn pri" onclick="addSheet()">' + icon("plus") + esc(t("addRelay")) + "</button></div>";
  }
  if (!DATA.speed.rows.length) {
    return head + '<div class="empty" style="margin-top:12px"><span class="e-ico">' + icon("zap") + "</span><b>" + esc(t("speedEmpty")) + "</b><p>" + esc(t("speedEmptyBody")) + "</p></div>";
  }
  const rows = DATA.speed.rows;
  let best = null;
  if (DATA.speed.done) rows.forEach(r => { if (r.down != null && (!best || r.down > best.down)) best = r; });
  const body = rows.map(r => {
    const g = geo(r.name);
    let val, fill = 0, barCls = "blue";
    if (r.state === "testing") { val = '<span class="badge warn"><i class="dot pulse"></i>' + esc(t("testing")) + "…</span>"; fill = 52; barCls = "warn"; }
    else if (r.state === "fail") { val = '<span class="badge bad">' + esc(t("failtest")) + "</span>"; fill = 0; barCls = "bad"; }
    else if (r.state === "done") { val = '<span class="mono ltr" style="font-size:10.5px;color:var(--muted);line-height:1.6;display:inline-block">↓ ' + r.down.toFixed(1) + " · ↑ " + r.up.toFixed(1) + " Mbps<br>" + r.ms + " ms</span>"; fill = clamp(r.down / 110 * 100, 5, 100); barCls = ""; }
    else { val = '<span class="badge mu">' + esc(t("none")) + "</span>"; }
    return '<div class="step"><div class="grow"><div class="row wrap gap8" style="justify-content:flex-start"><b>' + flag(g) + " " + esc(L(g)) + "</b>" + (best && best.name === r.name ? '<span class="badge ok">' + icon("zap") + " " + esc(t("fastest")) + "</span>" : "") + '</div><span class="bar ' + barCls + '" style="margin-top:7px" aria-hidden="true"><i style="width:' + fill + '%"></i></span></div><div style="flex:none;text-align:end;min-width:98px">' + val + "</div></div>";
  }).join("");
  const active = DATA.speed.running && DATA.speed.active ? '<p class="sub" style="margin-top:6px">' + esc(t("speedNow")) + ": " + esc(DATA.speed.active) + "…</p>" : "";
  return head + active + '<div style="margin-top:10px">' + body + "</div>";
}
function renderSpeedCard() {
  const el = $("speedCard");
  if (el) el.innerHTML = speedCardHtml();
}
async function startSpeed() {
  if (DATA.speed.running) return;
  if (!DATA.peers.length) { toast(t("needServer"), true); return; }
  if (tab !== "relays") { go("relays"); await sleep(60); }
  const run = ++speedRun;
  DATA.speed.running = true; DATA.speed.done = false; DATA.speed.active = "";
  DATA.speed.rows = DATA.peers.map(p => ({ name: p.name, down: null, up: null, ms: null, state: "idle" }));
  renderSpeedCard();
  for (let i = 0; i < DATA.speed.rows.length; i++) {
    if (run !== speedRun) return;
    const row = DATA.speed.rows[i], p = peerOf(row.name);
    if (!p) continue;
    DATA.speed.active = L(p);
    if (!p.up) {
      row.state = "fail"; renderSpeedCard();
      await sleep(260);
      continue;
    }
    row.state = "testing"; renderSpeedCard();
    await sleep(700);
    if (run !== speedRun) return;
    const base = 118 - (p.ms || 70) * 0.58 + (p.load > 101 ? -16 : 5) + (Math.random() * 8 - 4);
    row.down = Math.round(Math.max(18, base) * 10) / 10;
    row.up = Math.round((row.down * 0.4 + Math.random() * 3) * 10) / 10;
    row.ms = Math.round((p.ms || 60) + Math.random() * 6 - 2);
    row.state = "done"; DATA.speed.active = "";
    renderSpeedCard();
    await sleep(200);
  }
  if (run !== speedRun) return;
  DATA.speed.running = false; DATA.speed.done = true; DATA.speed.active = "";
  renderSpeedCard();
  toast(t("speedDone"));
}

/* ============ 23. Settings page ============ */
function xuiCard() {
  if (DATA.xui.installed) return "";
  return '<div class="card"><div class="row"><h2>' + esc(t("xuiTitle")) + '</h2><span class="badge bad">x-ui</span></div>' +
    '<p class="sub" style="margin-top:6px;line-height:1.8">' + esc(t("xuiMissing")) + "</p>" +
    '<button type="button" class="btn pri w" id="ib" style="margin-top:12px" onclick="installXui(this)">' + icon("download") + esc(t("installXui")) + "</button>" +
    '<p id="ist" class="sub" style="margin-top:8px"></p><pre id="log"></pre></div>';
}
async function installXui(btn) {
  btn.disabled = true;
  if ($("ist")) $("ist").textContent = t("installing");
  if ($("log")) $("log").textContent = "$ install x-ui …";
  await sleep(1400);
  DATA.xui.installed = true;
  draw(); toast(t("ok"));
}
function settingsPage() {
  const xui = (DATA.xui.installed && DATA.xui.creds)
    ? '<div class="card"><div class="row"><h2>' + esc(t("xuiTitle")) + '</h2><span class="badge ok"><i class="dot pulse"></i>x-ui</span></div>' +
      '<p class="sub" style="margin-top:4px">' + esc(t("secretNote")) + '</p><pre id="cr">' + esc(DATA.xui.creds) + '</pre>' +
      '<div class="row wrap" style="margin-top:10px"><span class="sub">' + esc(t("xuiTitle")) + '</span><button type="button" class="btn sm" onclick="copyText(\'cr\')">' + icon("copy") + esc(t("copy")) + "</button></div></div>"
    : "";
  return '<div class="section-head" style="margin-bottom:14px"><div><span class="eyebrow">gretun · ' + esc(DATA.version) + '</span><h2 style="margin-top:4px">' + esc(t("settingsTitle")) + '</h2><small class="sub">' + esc(t("settingsSub")) + "</small></div></div>" +
    '<div class="grid">' +
      xui +
      '<div class="card"><h2>' + esc(t("iran2Title")) + '</h2><p class="sub" style="margin-top:4px;line-height:1.9">' + esc(t("iran2Body")) + "</p>" +
        fInput("oi", t("otherIp"), { value: DATA.other, hint: t("iran2Bad") }) +
        '<div class="row wrap" style="margin-top:12px"><button type="button" class="btn" id="ir2Btn" onclick="exportIran2(this)">' + icon("terminal") + esc(t("exportCode")) + '</button><button type="button" class="btn sm" id="ir2Copy" onclick="copyText(\'oe\')" hidden>' + icon("copy") + esc(t("copy")) + "</button></div>" +
        '<pre id="oe"></pre></div>' +
      '<div class="card"><h2>' + esc(t("dnsTitle")) + "</h2>" +
        fInput("dt", t("token"), { type: "password", ltr: false, ph: "cf_…" }) +
        fInput("dz", t("zone"), { ph: "mmd-tun.net" }) +
        fInput("dn", t("record"), { ph: "de.mmd-tun.net" }) +
        '<button type="button" class="btn w" style="margin-top:14px" id="dnsBtn" onclick="saveDns(this)">' + icon("check") + esc(t("save")) + "</button></div>" +
      '<form class="card" onsubmit="changePass(event)" novalidate><h2>' + esc(t("passTitle")) + '</h2><p class="sub" style="margin-top:4px;line-height:1.9">' + esc(t("passHint")) + "</p>" +
        fInput("np", t("newPass"), { type: "password", ltr: false, auto: "new-password" }) +
        '<button type="submit" class="btn w" style="margin-top:14px" id="passBtn">' + icon("lock") + esc(t("save")) + "</button>" +
        '<button type="button" class="btn w ghost" style="margin-top:8px" onclick="certSheet()">' + icon("download") + esc(t("cert")) + "</button>" +
        '<p class="sub" style="margin-top:10px;line-height:1.8">' + esc(t("certHint")) + "</p></form>" +
      '<div class="card"><h2>' + esc(t("appearanceTitle")) + "</h2>" +
        '<div style="margin-top:10px">' +
          '<div class="setting-row"><div><b>' + esc(t("themeRow")) + "</b><small>" + esc(t("themeRowSub")) + '</small></div><button type="button" role="switch" aria-checked="' + (theme === "light") + '" aria-label="' + esc(t("themeRow")) + '" class="switch' + (theme === "light" ? " on" : "") + '" onclick="toggleTheme()"><i></i></button></div>' +
          '<div class="setting-row"><div><b>' + esc(t("langRow")) + "</b><small>" + esc(t("langRowSub")) + '</small></div><button type="button" class="btn sm" onclick="toggleLang()">' + icon("globe") + (lang === "fa" ? "English" : "فارسی") + "</button></div>" +
          '<div class="setting-row"><div><b>' + esc(t("restart")) + "</b><small>" + esc(t("rebuildBody")) + '</small></div><button type="button" class="btn sm" id="restartBtn" onclick="restartTunnels(this)">' + icon("refresh") + esc(t("restart")) + "</button></div>" +
          '<div class="setting-row"><div><b>' + esc(t("logout")) + "</b><small>" + esc(t("logoutSub")) + '</small></div><button type="button" class="btn sm danger" onclick="logout()">' + icon("lock") + esc(t("logout")) + "</button></div>" +
        "</div>" +
        '<p class="sub" style="margin-top:12px;line-height:1.8">' + esc(t("electronNote")) + "</p></div>" +
    "</div>" + (DATA.xui.installed ? "" : '<div style="margin-top:14px">' + xuiCard() + "</div>");
}
async function exportIran2(btn) {
  const ip = $("oi").value.trim();
  if (!RE_IP.test(ip)) { setErr("oi", t("iran2Bad")); $("oi").focus(); return; }
  setErr("oi", "");
  btn.disabled = true;
  await sleep(520);
  const code = btoa(JSON.stringify({ v: 1, mesh: "gretun", iran2: ip, hub: DATA.ip, peers: DATA.peers.map(p => p.name), ts: 1798400000 })).replace(/=+$/, "");
  $("oe").textContent = "gretun://join/" + code + "\n# iran2=" + ip + " · relays=" + DATA.peers.length;
  $("ir2Copy").hidden = false;
  DATA.other = ip;
  btn.disabled = false;
  toast(t("codeReady"));
}
async function saveDns(btn) {
  const dt = $("dt").value.trim(), dz = $("dz").value.trim(), dn = $("dn").value.trim();
  let ok = true, first = null;
  const fail = (id) => { setErr(id, t("dnsBad")); ok = false; if (!first) first = id; };
  if (!dt) fail("dt");
  if (!dz) fail("dz"); else if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(dz)) fail("dz");
  if (!dn) fail("dn"); else if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(dn)) fail("dn");
  if (!ok) { if (first && $(first)) $(first).focus(); return; }
  setErr("dt", ""); setErr("dz", ""); setErr("dn", "");
  btn.disabled = true;
  await sleep(480);
  btn.disabled = false;
  toast(t("dnsSaved"));
}
async function changePass(e) {
  if (e) e.preventDefault();
  const np = $("np");
  if (!np) return;
  if (np.value.length < 10) { setErr("np", t("passShort")); np.focus(); return; }
  setErr("np", "");
  const btn = $("passBtn");
  if (btn) btn.disabled = true;
  await sleep(460);
  np.value = "";
  if (btn) btn.disabled = false;
  toast(t("passSaved"));
}
async function restartTunnels(btn) {
  const old = btn.innerHTML;
  btn.disabled = true; btn.textContent = t("wait");
  await sleep(850);
  btn.disabled = false; btn.innerHTML = old;
  toast(t("restarted"));
}

/* ============ 24. Shell, events, boot ============ */
const pages = { map: mapPage, servers: serversPage, relays: relaysPage, settings: settingsPage };

$("veil").addEventListener("click", e => { if (e.target.id === "veil") closeSheet(); });
document.addEventListener("keydown", e => {
  const veil = $("veil");
  if (!veil || veil.hidden) return;
  if (e.key === "Escape") { e.preventDefault(); closeSheet(); return; }
  if (e.key === "Tab") {
    const f = Array.prototype.slice.call($("sheet").querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')).filter(el => el.offsetParent !== null);
    if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && (document.activeElement === first || !$("sheet").contains(document.activeElement))) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
});

function boot() {
  draw();
  setInterval(tickLive, 1800);
  setInterval(tickClock, 15000);
  setTimeout(() => { booting = false; draw(); }, 620);
}

/* ============ live data: everything below talks to the gretun server ============ */
const S_ = (k, fa, en) => { T.fa[k] = fa; T.en[k] = en; };
S_("electronNote", "", "");
S_("legendWarn", "تأخیر بالا", "High latency");
S_("railNote", "عدد روی خط، پینگ تانلِ واسطه است. خط قرمز یعنی آن تانل قطع است.", "The number on a line is the relay tunnel ping. A red line means that tunnel is down.");
S_("lead", "هر خط یک تانل است: ایران، واسطه، مقصد. تانلی که قرمز شد، مشکل همان‌جاست.", "Each line is a tunnel: Iran, relay, exit. A red line shows where the problem is.");
S_("routesSub", "ایران ← واسطه ← خروجی؛ عدد روی خط، پینگ تانل واسطه است.", "Iran → relay → exit; the number is the relay tunnel ping.");
S_("load", "سهم ترافیک", "Traffic share");
S_("total", "تأخیر تا واسطه", "Delay to relay");
S_("certHint", "برای ذخیرهٔ رمز در کروم، یا SSL دامنه بگیرید یا این گواهی را نصب کنید.", "To save the password in Chrome, get a domain SSL or install this certificate.");
S_("sslTitle", "SSL دامنه", "Domain SSL");
S_("sslBody", "گواهی معتبر برای پنل. با توکن کلادفلر (Edit zone DNS) رکورد هم ساخته می‌شود و پورت ۸۰ لازم نیست.", "Trusted certificate. With a Cloudflare token (Edit zone DNS) the record is created and port 80 is not needed.");
S_("sslDomain", "دامنهٔ پنل", "Panel domain");
S_("sslGet", "گرفتن SSL", "Get SSL");
S_("sslDone", "چند ثانیه صبر کنید و پنل را از این آدرس باز کنید:", "Wait a few seconds, then open the panel here:");
S_("slowPing", "تأخیر تانل بالاست", "High tunnel latency");
S_("overall", "سرعت کل سرور", "Overall speed");
S_("avgWin", "میانگین بازه", "Average");

Object.assign(DATA, { logged: false, version: "", ip: "", other: "", peers: [], locations: [], history: { down: [0, 0], up: [0, 0] },
  rate: { down: 0, up: 0 }, live: { ms: 0, series: [0, 0] }, xui: { installed: true, creds: "" }, metrics: { cpu: 0, mem: 0, disk: 0 },
  speed: { running: false, done: false, rows: [], active: "" } });

async function api(a, d) {
  const r = await fetch("api/" + a, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(d || {}) });
  const j = await r.json();
  if (r.status === 401 && a !== "login") { DATA.logged = false; closeSheet(); draw(); }
  if (!r.ok) throw Error(j.error || r.status);
  return j;
}
/* ask before disabling other inbounds that use the same ports */
async function call(a, d) {
  let j = await api(a, d);
  if (j.clash) {
    if (!confirm((lang === "fa" ? "این پورت‌ها در x-ui استفاده شده‌اند. غیرفعال شوند؟ " : "These ports are used in x-ui. Disable them? ") + j.clash)) throw Error(t("cancel"));
    j = await api(a, Object.assign({}, d, { replace: true }));
  }
  return j;
}
async function act(btn, fn) {
  if (btn) btn.disabled = true;
  try { await fn(); }
  catch (e) { toast(e.message, true); }
  finally { if (btn) btn.disabled = false; }
}

const FLAGS = { tr: "🇹🇷", de: "🇩🇪", nl: "🇳🇱", us: "🇺🇸", usa: "🇺🇸", fi: "🇫🇮", fr: "🇫🇷", gb: "🇬🇧", uk: "🇬🇧", it: "🇮🇹", es: "🇪🇸", at: "🇦🇹", se: "🇸🇪", pl: "🇵🇱", ru: "🇷🇺", ae: "🇦🇪", am: "🇦🇲", ca: "🇨🇦", jp: "🇯🇵", ch: "🇨🇭", germany: "🇩🇪", turkey: "🇹🇷", finland: "🇫🇮", france: "🇫🇷" };
const flagFor = n => FLAGS[n.split(/[-0-9]/)[0]] || "🌐";
let lastBytes = null, win = 120, traffic = null;
try { win = +localStorage.getItem("gretun.win") || 120; } catch (e) {}

function apply(s) {
  const total = s.peers.reduce((a, p) => a + p.rx + p.tx, 0);
  DATA.version = s.version; DATA.ip = s.ip; DATA.other = s.other; DATA.xui = s.xui; DATA.metrics = s.metrics;
  DATA.peers = s.peers.map(p => ({ name: p.name, fa: p.name, en: p.name, flag: flagFor(p.name), ip: p.ip, up: p.up,
    ms: p.ms == null ? null : Math.round(p.ms), load: total ? Math.round((p.rx + p.tx) * 100 / total) : 0, rx: p.rx, tx: p.tx,
    out: "gt-out-" + p.name, hasOut: p.out, relay: p.relay ? "set" : "" }));
  const dt = lastBytes ? s.time - lastBytes.time : 0;
  const bytes = {};
  DATA.locations = s.locations.map(l => {
    bytes[l.name] = l.bytes;
    const p = peerOf(l.via);
    const old = lastBytes && lastBytes.map[l.name];
    const slow = p && p.ms > 400;
    return { name: l.name, fa: l.name, en: l.name, flag: flagFor(l.name), address: l.address, via: l.via, ports: l.ports,
      traffic: dt > 0 && old != null ? Math.max(0, l.bytes - old) / dt / 1048576 : 0,
      seg: [p ? p.ms : null, null], base: slow ? "warn" : "up", reason: slow ? { fa: T.fa.slowPing, en: T.en.slowPing } : null };
  });
  lastBytes = { time: s.time, map: bytes };
  const pings = DATA.peers.filter(p => p.up && p.ms != null).map(p => p.ms);
  const avg = pings.length ? Math.round(pings.reduce((a, b) => a + b, 0) / pings.length) : 0;
  DATA.live.ms = avg; DATA.live.series = DATA.live.series.concat(avg).slice(-12);
}
async function loadTraffic() {
  traffic = await api("traffic", { window: win });
  const pts = traffic.points.slice(-12);
  DATA.rate = { down: traffic.down / 1048576, up: traffic.up / 1048576 };
  DATA.history = { down: pts.length > 1 ? pts.map(p => p[1] / 1048576) : [0, 0], up: pts.length > 1 ? pts.map(p => p[0] / 1048576) : [0, 0] };
}
async function load() {
  apply(await api("state"));
  await loadTraffic();
}
/* refresh in place; never redraw under an open sheet or a focused control */
async function refresh(calm) {
  try { await load(); } catch (e) { return; }
  const a = document.activeElement;
  const busy = !$("veil").hidden || (a && $("app").contains(a) && a !== $("app"));
  if (calm && busy) return;
  document.body.classList.toggle("calm", !!calm);
  draw();
}
tickLive = function () { if (DATA.logged && (tab === "map" || tab === "servers") && !document.hidden) refresh(true); };

loginView = function () {
  return '<div class="login"><form class="card login-card" method="post" action="#" onsubmit="doLogin(event)">' +
    '<div class="login-brand"><span class="brand-mark">' + icon("relays") + '</span><h1>gretun</h1><p>' + esc(t("loginTitle")) + "</p></div>" +
    '<div class="field"><label for="lu">' + esc(t("loginUser")) + '</label><input id="lu" name="username" class="ltr" autocomplete="username" value="admin" readonly></div>' +
    '<div class="field"><label for="lp">' + esc(t("loginPass")) + '</label><input id="lp" name="password" type="password" autocomplete="current-password" required><span class="err" id="lp-err" role="alert"></span></div>' +
    '<button type="submit" class="btn pri w" id="loginBtn" style="margin-top:16px">' + icon("lock") + esc(t("loginBtn")) + "</button>" +
    '<div class="login-foot"><button type="button" class="btn sm ghost" onclick="certSheet()">' + icon("download") + esc(t("cert")) + "</button></div></form></div>";
};
doLogin = async function (e) {
  if (e) e.preventDefault();
  const btn = $("loginBtn");
  await act(btn, async () => { await api("login", { password: $("lp").value }); DATA.logged = true; booting = false; tab = "map"; await refresh(); });
};
logout = async function () { try { await api("logout"); } catch (e) {} DATA.logged = false; tab = "map"; closeSheet(); draw(); };
certSheet = function () { location.href = "gretun.crt"; };

/* servers */
savePorts = async function (btn, name) {
  const r = parsePorts($("wp").value);
  if (!r.ok) { setErr("wp", t("portsBad")); return; }
  const l = locOf(name), s = servers().find(x => x.name === name);
  const d = l ? { name: l.name, address: l.address, via: l.via } : { name: s.name, address: s.ip, via: "direct" };
  await act(btn, async () => { await call("location", Object.assign(d, { ports: r.ports.join(",") })).catch(e => { if (!r.ports.length) return api("delete", { name: d.name }); throw e; }); closeSheet(); await refresh(); toast(fmt(t("portsSaved"), { name })); });
};
delServer = function (name) {
  const s = servers().find(x => x.name === name);
  if (!s) return;
  confirmSheet(t("delServerQ"), fmt(t("delServerBody"), { name }), async btn => {
    await act(btn, async () => { await api("delserver", { name: s.peer ? s.peer.name : "", ip: s.ip }); closeSheet(); await refresh(); toast(fmt(t("serverGone"), { name })); });
  });
};
const showResult = text => openSheet(sheetHead(t("manualTitle")) + "<pre id=\"res\">" + esc(text) + '</pre><div class="sheet-actions"><button type="button" class="btn" onclick="copyText(\'res\')">' + icon("copy") + esc(t("copy")) + '</button><button type="button" class="btn pri" onclick="closeSheet()">' + esc(t("ok")) + "</button></div>");
const sshData = () => ({ ssh_user: $("su").value.trim() || "root", ssh_pass: $("sp_").value, ssh_port: $("so").value.trim() || "22" });
doDeploy = async function (btn, name) {
  if (!$("sp_").value) { setErr("sp_", t("sshPass")); return; }
  const old = btn.innerHTML; btn.textContent = t("building");
  await act(btn, async () => { const j = await api("deploy", Object.assign({ name }, sshData())); closeSheet(); await refresh(); if (j.text) showResult(j.text); });
  btn.innerHTML = old;
};
createTunnel = async function (btn) {
  const name = $("rn").value.trim().toLowerCase(), ip = $("ri").value.trim(), ssh = sshData(), pr = parsePorts($("wp").value);
  let ok = true;
  if (!RE_NAME.test(name)) { setErr("rn", t("nameBad")); ok = false; }
  if (!RE_IP.test(ip)) { setErr("ri", t("ipBad")); ok = false; }
  if (!validPort(ssh.ssh_port)) { setErr("so", t("portsBad")); ok = false; }
  if (!pr.ok) { setErr("wp", t("portsBad")); ok = false; }
  if (!ok) return;
  const old = btn.innerHTML; btn.textContent = t("building");
  await act(btn, async () => {
    const have = DATA.peers.find(p => p.name === name && p.ip === ip);
    let j = {};
    if (!have) j = await api("relay", Object.assign({ name, ip }, ssh));
    else if (ssh.ssh_pass) j = await api("deploy", Object.assign({ name }, ssh));
    if (pr.ports.length) {
      const l = locOf(name);
      await call("location", { name, address: ip, ports: pr.ports.join(","), via: l ? l.via : "direct" });
    }
    if (!ssh.ssh_pass && !have) j = await api("commands");
    closeSheet(); await refresh(); toast(fmt(t("created"), { name })); if (j.text) showResult(j.text);
  });
  btn.innerHTML = old;
};

/* relays */
setRoute = async function (sel, name) {
  const via = sel.value;
  sel.blur();
  await act(sel, async () => { await call("route", { name, via }); await refresh(); toast(fmt(t("routeSaved"), { name, via: via === "direct" ? t("offState") : via })); });
};
relaySheet = async function (name) {
  if (!DATA.peers.length) { toast(t("needServer"), true); addSheet(); return; }
  let tags = [];
  try { tags = (await api("outbounds")).tags; } catch (e) {}
  const p = peerOf(name) || DATA.peers[0];
  openSheet(sheetHead(name ? t("editRelay") : t("addRelay")) +
    fSelect("rp", t("which"), DATA.peers.map(x => '<option value="' + esc(x.name) + '"' + (x.name === p.name ? " selected" : "") + ">" + esc(x.name) + " — " + esc(x.ip) + "</option>").join("")) +
    (tags.length || p.hasOut ? fSelect("kf", t("existing"), '<option value="">' + esc(p.hasOut ? t("keep") : t("newone")) + "</option>" + tags.map(x => "<option>" + esc(x) + "</option>").join("")) : "") +
    '<div class="field"><label for="kl">' + esc(t("cfg")) + '</label><textarea id="kl" class="ltr" spellcheck="false" placeholder="vless://…"></textarea><span class="err" id="kl-err" role="alert"></span></div>' +
    '<div class="sheet-actions"><button type="button" class="btn" onclick="closeSheet()">' + esc(t("cancel")) + '</button><button type="button" class="btn pri" onclick="saveRelay(this)">' + icon("check") + esc(t("save")) + "</button></div>");
};
saveRelay = async function (btn) {
  const name = $("rp").value;
  await act(btn, async () => { await call("via", { name, link: $("kl").value.trim(), from: $("kf") ? $("kf").value : "" }); closeSheet(); await refresh(); toast(fmt(t("relaySaved"), { name })); });
};
delRelay = function (name) {
  confirmSheet(t("delRelayQ"), fmt(t("delRelayBody"), { name }), async btn => {
    await act(btn, async () => { await call("relay_del", { name }); closeSheet(); await refresh(); toast(fmt(t("relayDeleted"), { name })); });
  });
};

/* speed test */
let speedPolling = false;
async function pollSpeed() {
  let x;
  try { x = await api("speed"); } catch (e) { speedPolling = false; return; }
  DATA.speed = { running: x.running, done: !x.running && x.rows.length > 0, active: x.now,
    rows: x.rows.map(r => ({ name: r.name, down: r.down, up: r.up, ms: r.ms, state: r.ms == null ? "fail" : "done" }))
      .concat(x.running && x.now ? [{ name: x.now, state: "testing" }] : []) };
  renderSpeedCard();
  if (x.error) toast(x.error, true);
  if (x.running) setTimeout(pollSpeed, 2000); else speedPolling = false;
}
startSpeed = async function () {
  if (tab !== "relays") go("relays");
  try { await api("speed_start"); } catch (e) { toast(e.message, true); return; }
  if (!speedPolling) { speedPolling = true; pollSpeed(); }
};

/* settings */
installXui = async function (btn) {
  await act(btn, async () => { await api("xui_install"); });
  const step = async () => {
    let x; try { x = await api("xui_log"); } catch (e) { return; }
    if ($("log")) $("log").textContent = x.log;
    if ($("ist")) $("ist").textContent = x.running ? t("installing") : x.failed ? "✗" : "";
    if (x.running) setTimeout(step, 3000); else if (x.installed) refresh();
  };
  step();
};
exportIran2 = async function (btn) {
  const ip = $("oi").value.trim();
  if (!RE_IP.test(ip)) { setErr("oi", t("iran2Bad")); return; }
  await act(btn, async () => { const j = await api("iran2", { ip }); $("oe").textContent = j.text; $("ir2Copy").hidden = false; DATA.other = ip; toast(t("codeReady")); });
};
saveDns = async function (btn) {
  await act(btn, async () => { await api("dns", { token: $("dt").value.trim(), zone: $("dz").value.trim(), name: $("dn").value.trim() }); toast(t("dnsSaved")); });
};
changePass = async function (e) {
  if (e) e.preventDefault();
  if ($("np").value.length < 10) { setErr("np", t("passShort")); return; }
  await act($("passBtn"), async () => { await api("password", { password: $("np").value }); $("np").value = ""; toast(t("passSaved")); });
};
restartTunnels = async function (btn) { await act(btn, async () => { await api("restart"); toast(t("restarted")); }); };
async function getSsl(btn) {
  const domain = $("sd").value.trim();
  if (!domain) { setErr("sd", t("sslDomain")); return; }
  await act(btn, async () => {
    const j = await api("ssl", { domain, token: $("st").value.trim() });
    openSheet(sheetHead(t("sslTitle"), t("sslDone")) + "<pre>" + esc(j.text) + '</pre><div class="sheet-actions"><a class="btn pri" href="' + esc(j.text) + '">OK</a></div>');
  });
}

/* the interface chart, counted like the x-ui overview */
const bytes = n => { const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 2 : 0) + " " + u[i]; };
function chartCard() {
  if (!traffic) return "";
  const p = traffic.points, W = 600, H = 160, max = Math.max(1024, ...p.flat()) * 1.1, n = p.length;
  const xy = (v, i) => [n < 2 ? W : i * W / (n - 1), H - 4 - v / max * (H - 12)];
  const line = (k, c) => n < 2 ? "" : '<polyline points="' + p.map((r, i) => xy(r[k], i).join(",")).join(" ") + '" fill="none" stroke="var(' + c + ')" stroke-width="1.6" vector-effect="non-scaling-stroke"/>';
  return '<div class="card section-gap"><div class="row wrap"><h2>' + esc(t("overall")) + '</h2><select style="width:auto" aria-label="' + esc(t("overall")) + '" onchange="setWin(this)">' +
    [[120, "2m"], [600, "10m"], [3600, "1h"]].map(o => '<option value="' + o[0] + '"' + (o[0] === win ? " selected" : "") + ">" + o[1] + "</option>").join("") + "</select></div>" +
    '<svg viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="none" style="width:100%;height:160px;direction:ltr;margin-top:10px">' + line(1, "--info") + line(0, "--accent") + "</svg>" +
    '<div class="row wrap"><small class="sub">' + esc(t("sent")) + ' <b class="mono ltr">' + bytes(traffic.sent) + '</b></small><small class="sub">' + esc(t("received")) + ' <b class="mono ltr">' + bytes(traffic.received) +
    '</b></small><small class="sub">' + esc(t("avgWin")) + ' <b class="mono ltr">↑ ' + bytes(traffic.avg_up) + "/s ↓ " + bytes(traffic.avg_down) + "/s</b></small></div></div>";
}
async function setWin(sel) { win = +sel.value; try { localStorage.setItem("gretun.win", win); } catch (e) {} sel.blur(); await refresh(true); }

const mapOrig = pages.map, settingsOrig = pages.settings;
pages.map = () => (DATA.xui.installed ? "" : xuiCard()) + mapOrig() + chartCard();
pages.settings = () => settingsOrig() + '<div class="card section-gap"><h2>' + esc(t("sslTitle")) + '</h2><p class="sub" style="margin-top:4px;line-height:1.9">' + esc(t("sslBody")) + "</p>" +
  fInput("sd", t("sslDomain"), { ph: "panel.example.com" }) + fInput("st", t("token"), { type: "password" }) +
  '<button type="button" class="btn pri w" style="margin-top:14px" onclick="getSsl(this)">' + icon("lock") + esc(t("sslGet")) + "</button></div>";

(async function start() {
  draw();
  try { await load(); DATA.logged = true; } catch (e) { DATA.logged = false; }
  booting = false;
  draw();
  setInterval(tickLive, 5000);
  setInterval(tickClock, 15000);
  if (DATA.logged) { const x = await api("speed").catch(() => null); if (x && x.running) { speedPolling = true; pollSpeed(); } }
})();
</script>
</body>
</html>"""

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
                "xui": xui_state(cfg), "locations": with_bytes(cfg["locations"]), "other": cfg["irans"][2 - cfg["index"]],
                "version": VERSION, "metrics": metrics(), "time": time.time(),
                "peers": [{"name": p["name"], "ip": p["ip"], "out": p["name"] in outs,
                           "relay": bool(p.get("relay") or p.get("link")) or any(
                               l["via"] == p["name"] for l in cfg["locations"]), **relay_stats(cfg, p)}
                          for p in cfg["peers"]]}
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


def with_bytes(locations):
    """Each location with the traffic x-ui counted on its inbounds."""
    used = {}
    if os.path.exists(XUI_DB):
        try:
            db = sqlite3.connect(f"file:{XUI_DB}?mode=ro", uri=True)
            used = dict(db.execute("SELECT port, up + down FROM inbounds WHERE enable"))
            db.close()
        except sqlite3.Error:
            pass
    return [dict(l, bytes=sum(used.get(p) or 0 for p in l["ports"])) for l in locations]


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
