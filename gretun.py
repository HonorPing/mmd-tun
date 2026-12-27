#!/usr/bin/env python3
"""gretun - GRE + x-ui tunnel manager (Iran <-> foreign relays)."""
import base64, json, os, re, shutil, sqlite3, subprocess, sys, tempfile, time
import urllib.parse, urllib.request

VERSION = "0.2.0"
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
            return json.load(f)
    except FileNotFoundError:
        return {}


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
def parse_vless(link, address):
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
        o = parse_vless(p["link"], vip(p["id"]))
        o["tag"] = "gt-out-" + p["name"]
        outs.append(o)
    ins, rules, seen = [], [], set()
    for loc in cfg["locations"]:
        for port in loc["ports"]:
            if port in seen:
                raise ValueError(f"Port {port} is used by two locations")
            seen.add(port)
            tag = f"gt-in-{port}"
            settings = {"rewriteAddress": loc["address"], "rewritePort": port,
                        "allowedNetwork": "tcp,udp", "address": loc["address"],
                        "port": port, "network": "tcp,udp", "portMap": {},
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
        api = [r for r in keep if r.get("outboundTag") == "api"]
        routing["rules"] = api + rules + [r for r in keep if r not in api]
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


def apply(cfg):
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
        clash = write_db(cfg)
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


# ---------- menu actions ----------
def join_commands(cfg):
    for p in cfg["peers"]:
        code = encode({"id": p["id"], "irans": cfg["irans"]})
        get = f"curl -Ls {UPDATE_URL} -o gretun.py && " if UPDATE_URL else ""
        print(f"\n--- Run on {p['name']} ({p['ip']}) ---\n{get}python3 gretun.py join {code}")


def join(code):
    d = decode(code)
    install({"role": "foreign", "id": d["id"], "irans": d["irans"]})
    for i, ip in enumerate(d["irans"], 1):
        if ip:
            ok = ping(link_ips(d["id"], i)[0])
            print(f"Iran {i} ({ip}): {'OK' if ok else 'no reply yet'}")


def setup_iran(cfg):
    if cfg.get("role") == "foreign":
        return print("This server is set up as a foreign relay.")
    if not cfg:
        cfg = {"role": "iran", "index": 1, "peers": [], "locations": [],
               "irans": [ask_ip("This Iran server public IP"),
                         ask_ip("Second Iran IP", True)]}
    print("\nForeign relays (GRE). One is enough; empty name to continue.")
    while True:
        name = ask("Relay name, e.g. tr", optional=True).lower()
        if not name:
            break
        if not re.fullmatch(r"[a-z0-9-]{1,12}", name) or any(p["name"] == name for p in cfg["peers"]):
            print("Invalid or duplicate name.")
            continue
        ip = ask_ip("Relay public IP")
        j = max([p["id"] for p in cfg["peers"]], default=0) + 1
        cfg["peers"].append({"id": j, "name": name, "ip": ip, "link": ""})
    if not cfg["peers"]:
        return
    install(cfg)
    join_commands(cfg)
    input("\nRun the commands above, then press Enter...")
    for p in cfg["peers"]:
        print(f"{p['name']}: tunnel {'OK' if ping(vip(p['id'])) else 'NOT responding'}")
        while not p["link"]:
            link = ask(f"VLESS link for {p['name']}")
            try:
                parse_vless(link, vip(p["id"]))
                p["link"] = link
                save(cfg)
            except ValueError as e:
                print(e)
    save(cfg)
    add_locations(cfg)


def add_locations(cfg):
    if cfg.get("role") != "iran" or not all(p["link"] for p in cfg["peers"]):
        return print("Run Iran setup first.")
    names = [p["name"] for p in cfg["peers"]]
    print("\nLocations. Empty name to finish.")
    while True:
        name = ask("Location name, e.g. germany", optional=True).lower()
        if not name:
            break
        addr = ask("Location public address")
        try:
            ports = [int(x) for x in ask("Ports, comma separated").split(",")]
        except ValueError:
            print("Invalid ports.")
            continue
        via = ask(f"Via relay ({'/'.join(names)})", names[0])
        used = {p for l in cfg["locations"] if l["name"] != name for p in l["ports"]}
        if not addr or via not in names or used & set(ports) or len(set(ports)) != len(ports) \
                or not all(0 < p < 65536 for p in ports):
            print("Invalid input or port already used.")
            continue
        cfg["locations"] = [l for l in cfg["locations"] if l["name"] != name]
        cfg["locations"].append({"name": name, "address": addr, "ports": ports, "via": via})
    save(cfg)
    apply(cfg)


def remove_location(cfg):
    name = ask("Location name to remove (Enter = menu)")
    left = [l for l in cfg.get("locations", []) if l["name"] != name]
    if len(left) == len(cfg.get("locations", [])):
        return print("Not found.")
    cfg["locations"] = left
    save(cfg)
    apply(cfg)


def second_iran(cfg):
    if cfg.get("role") != "iran":
        return print("Run this on an Iran server.")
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
        print(f"  {p['name']:8} {p['ip']:16} {'UP' if ping(vip(p['id'])) else 'DOWN'}")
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


def update():
    global UPDATE_URL
    url = UPDATE_URL or ask("Raw URL of gretun.py")
    if not url.startswith("https://"):
        return print("An https URL is required.")
    with urllib.request.urlopen(url, timeout=30) as r:
        new = r.read().decode()
    compile(new, "gretun", "exec")
    if "gretun - GRE" not in new:
        return print("That file is not gretun.")
    if not UPDATE_URL:
        new = new.replace('UPDATE_URL = ""', f"UPDATE_URL = {url!r}", 1)
    elif 'UPDATE_URL = ""' in new:
        new = new.replace('UPDATE_URL = ""', f"UPDATE_URL = {UPDATE_URL!r}", 1)
    if os.path.exists(BIN):
        shutil.copy(BIN, BIN + ".bak")
    with open(BIN + ".new", "w") as f:
        f.write(new)
    os.chmod(BIN + ".new", 0o755)
    os.replace(BIN + ".new", BIN)
    print("Updated. Run 'gretun' again.")
    sys.exit(0)


def uninstall(cfg):
    if ask("Remove tunnels and gretun settings? (y/n)", "n") != "y":
        return
    if cfg.get("role") == "iran" and os.path.exists(XUI_DB):
        apply(dict(cfg, peers=[], locations=[]))
    for t in tunnels(cfg) if cfg else []:
        sh("ip", "link", "del", t[0])
    if cfg.get("role") == "foreign":
        sh("ip", "addr", "del", vip(cfg["id"]) + "/32", "dev", "lo")
    sh("systemctl", "disable", "gretun.service")
    for p in (CONF, "/etc/systemd/system/gretun.service", BIN):
        if os.path.exists(p):
            os.remove(p)
    sys.exit(0)


MENU = """
===== gretun {v} =====
 1) Setup Iran server / add relay
 2) Add or edit locations
 3) Remove location
 4) Second Iran server (join commands + export)
 5) Import (on second Iran)
 6) Point domain to THIS Iran (Cloudflare)
 7) Status
 8) Restart tunnels
 9) Show join commands
10) Update script
11) Uninstall
 0) Exit"""


def main():
    if os.geteuid() != 0:
        sys.exit("Run as root.")
    args = sys.argv[1:]
    if args[:1] == ["up"]:
        return up()
    if args[:1] == ["join"] and len(args) == 2:
        return join(args[1])
    actions = {"1": setup_iran, "2": add_locations, "3": remove_location,
               "4": second_iran, "5": lambda c: import_iran(), "6": switch_dns,
               "7": status, "8": up, "9": join_commands,
               "10": lambda c: update(), "11": uninstall}
    while True:
        print(MENU.format(v=VERSION))
        try:
            choice = ask("Choose")
            if choice == "0":
                return
            cfg = load()
            if choice in ("3", "8", "9") and not cfg:
                print("Not configured.")
            elif choice in actions:
                actions[choice](cfg)
        except Back:
            continue
        except (KeyboardInterrupt, EOFError):
            return print()
        except Exception as e:
            print("ERROR:", e)


if __name__ == "__main__":
    main()
