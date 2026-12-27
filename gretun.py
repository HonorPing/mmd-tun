#!/usr/bin/env python3
"""gretun - GRE + x-ui tunnel manager (Iran <-> foreign relays)."""
import base64, contextlib, hashlib, hmac, http.server, io, ipaddress, json, os, re
import secrets, shutil, sqlite3, ssl, subprocess, sys, tempfile, threading, time
import urllib.parse, urllib.request

VERSION = "0.4.0"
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


def apply(cfg, replace=False, interactive=True):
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


def choose(title, items):
    """Numbered picker. Enter goes back."""
    print("\n" + title)
    for n, item in enumerate(items, 1):
        print(f" {n}) {item}")
    while True:
        v = ask("Number (Enter = back)")
        if v.isdigit() and 0 < int(v) <= len(items):
            return int(v) - 1
        print("Invalid number.")


def ready(cfg):
    return cfg.get("peers") and all(p["link"] for p in cfg["peers"])


def add_locations(cfg):
    if not ready(cfg):
        return print("Finish the setup first (Relays -> Add relay).")
    names = [p["name"] for p in cfg["peers"]]
    changed = False
    print("\nAdd a location. Empty name when you are done.")
    while True:
        name = ask("Name, e.g. germany", optional=True).lower()
        if not name:
            break
        old = next((l for l in cfg["locations"] if l["name"] == name), {})
        addr = ask("Server address", old.get("address", ""), True)
        try:
            ports = [int(x) for x in ask(
                "Ports, comma separated", ",".join(map(str, old.get("ports", []))), True).split(",")]
        except ValueError:
            print("Invalid ports.")
            continue
        via = names[0]
        if len(names) > 1:
            via = names[choose("Through which relay?", names)]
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
        return print("No locations yet.")
    n = choose("Remove which location?", [describe(l) for l in cfg["locations"]])
    if ask(f"Remove {cfg['locations'][n]['name']}? (y/n)", "n") == "y":
        del cfg["locations"][n]
        save(cfg)
        apply(cfg)


def change_link(cfg):
    p = cfg["peers"][choose("Change the VLESS link of:", [x["name"] for x in cfg["peers"]])]
    link = ask("New VLESS link")
    parse_vless(link, vip(p["id"]))
    p["link"] = link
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
    with urllib.request.urlopen(UPDATE_URL, timeout=30) as r:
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
<meta name="viewport" content="width=device-width,initial-scale=1"><title>gretun</title><style>
:root{--bg:#f4f5f7;--card:#fff;--fg:#17202a;--mut:#6b7280;--line:#e5e7eb;--acc:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#0f141a;--card:#19212b;--fg:#e8edf2;--mut:#94a3b8;--line:#2b3644;--acc:#3b82f6}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 Tahoma,system-ui,sans-serif}
main{max-width:560px;margin:auto;padding:14px}.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px;margin-bottom:12px}
h1{font-size:18px;margin:0}h2{font-size:15px;margin:0 0 8px}.top,.row{display:flex;gap:8px;align-items:center;justify-content:space-between}
.row{padding:8px 0;border-top:1px solid var(--line)}small{color:var(--mut);display:block}
input,select,textarea{width:100%;padding:10px;margin:4px 0;border:1px solid var(--line);border-radius:9px;background:var(--bg);color:var(--fg);font:inherit;direction:ltr}
button{padding:8px 14px;border:0;border-radius:9px;background:var(--acc);color:#fff;font:inherit;cursor:pointer}
button.g{background:transparent;color:var(--fg);border:1px solid var(--line)}button.d{background:#dc2626}
.up{color:#16a34a}.down{color:#dc2626}pre{direction:ltr;white-space:pre-wrap;word-break:break-all;background:var(--bg);padding:10px;border-radius:9px;font-size:12px}
#msg{position:sticky;top:0;z-index:2}</style></head><body><main id="app"></main><script>
const T={fa:{pass:"رمز عبور",login:"ورود",logout:"خروج",relays:"واسطه‌ها",locs:"لوکیشن‌ها",up:"وصل",down:"قطع",
add:"افزودن / ویرایش",name:"نام",addr:"آدرس سرور",ports:"پورت‌ها (با کاما)",via:"از طریق",save:"ذخیره",del:"حذف",edit:"ویرایش",
link:"لینک VLESS",setlink:"تغییر لینک",addrelay:"افزودن واسطه",ip:"IP عمومی",cmds:"دستور نصب واسطه‌ها",show:"نمایش",
iran2:"ایران دوم و انتقال",otherip:"IP ایران دیگر",export:"ساخت کد (محرمانه)",token:"توکن کلادفلر",zone:"دامنه اصلی",record:"رکورد کامل",
switch:"انتقال دامنه به همین سرور",restart:"راه‌اندازی مجدد تانل‌ها",sure:"مطمئنی؟",ok:"انجام شد",wait:"چند ثانیه صبر کن…",
server:"ایران شماره",none:"هنوز چیزی اضافه نشده",clash:"این پورت‌ها اینباند دیگری دارند. غیرفعال شوند؟"},
en:{pass:"Password",login:"Sign in",logout:"Sign out",relays:"Relays",locs:"Locations",up:"UP",down:"DOWN",
add:"Add / edit",name:"Name",addr:"Server address",ports:"Ports (comma separated)",via:"Via",save:"Save",del:"Delete",edit:"Edit",
link:"VLESS link",setlink:"Change link",addrelay:"Add relay",ip:"Public IP",cmds:"Relay install commands",show:"Show",
iran2:"Second Iran and switching",otherip:"Other Iran IP",export:"Make code (secret)",token:"Cloudflare token",zone:"Zone",record:"Full record",
switch:"Point domain to this server",restart:"Restart tunnels",sure:"Are you sure?",ok:"Done",wait:"Please wait…",
server:"Iran #",none:"Nothing added yet",clash:"Other inbounds use these ports. Disable them?"}};
let lang="fa";try{lang=localStorage.lang||"fa"}catch(e){}
let S=null;const $=id=>document.getElementById(id),t=k=>T[lang][k];
const esc=v=>String(v).replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
async function api(a,d={}){const r=await fetch("api/"+a,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(d)});
const j=await r.json();if(r.status==401&&a!="login"){S=null;draw()}if(!r.ok)throw Error(j.error||r.status);return j}
function note(x){$("msg").innerHTML=x?'<div class="card">'+esc(x)+'</div>':""}
async function act(a,d,out){note(t("wait"));try{let j=await api(a,d);
if(j.clash){if(!confirm(t("clash")+"\n"+j.clash))return note("");j=await api(a,{...d,replace:true})}
if(!out)await load();note(t("ok"));if(out)$(out).textContent=j.text}catch(e){note(e.message)}}
async function load(){try{S=await api("state")}catch(e){S=null}draw()}
function setLang(){lang=lang=="fa"?"en":"fa";try{localStorage.lang=lang}catch(e){}draw()}
const inp=(id,k,type="text")=>`<input id="${id}" type="${type}" placeholder="${t(k)}">`;
const val=id=>$(id).value.trim();
function draw(){document.documentElement.lang=lang;document.documentElement.dir=lang=="fa"?"rtl":"ltr";
let h=`<div class="card top"><h1>gretun</h1><span><button class="g" onclick="setLang()">${lang=="fa"?"EN":"فا"}</button>
${S?`<button class="g" onclick="act('logout',{})">${t("logout")}</button>`:""}</span></div><div id="msg"></div>`;
if(!S){h+=`<div class="card">${inp("pw","pass","password")}<button onclick="login()">${t("login")}</button></div>`;$("app").innerHTML=h;return}
h+=`<div class="card"><h2>${t("relays")}</h2><small>${t("server")} ${S.index}</small>`+S.peers.map(p=>`<div class="row"><div>${esc(p.name)}<small dir="ltr">${esc(p.ip)}</small></div>
<b class="${p.up?"up":"down"}">${p.up?t("up"):t("down")}</b></div>`).join("")+`</div>`;
h+=`<div class="card"><h2>${t("locs")}</h2>`+(S.locations.map((l,i)=>`<div class="row"><div>${esc(l.name)} ← ${esc(l.via)}<small dir="ltr">${esc(l.address)} : ${l.ports.join(",")}</small></div>
<span><button class="g" onclick="edit(${i})">${t("edit")}</button> <button class="d" onclick="del(${i})">${t("del")}</button></span></div>`).join("")||`<small>${t("none")}</small>`)+`</div>`;
const opts=S.peers.map(p=>`<option>${esc(p.name)}</option>`).join("");
h+=`<div class="card"><h2>${t("add")}</h2>${inp("ln","name")}${inp("la","addr")}${inp("lp","ports")}<small>${t("via")}</small><select id="lv">${opts}</select>
<button onclick="act('location',{name:val('ln'),address:val('la'),ports:val('lp'),via:val('lv')})">${t("save")}</button></div>`;
h+=`<div class="card"><h2>${t("setlink")}</h2><select id="kn">${opts}</select>${inp("kl","link")}
<button onclick="act('link',{name:val('kn'),link:val('kl')})">${t("save")}</button></div>`;
h+=`<div class="card"><h2>${t("addrelay")}</h2>${inp("rn","name")}${inp("ri","ip")}${inp("rl","link")}
<button onclick="act('relay',{name:val('rn'),ip:val('ri'),link:val('rl')})">${t("save")}</button>
<h2>${t("cmds")}</h2><button class="g" onclick="act('commands',{},'oc')">${t("show")}</button><pre id="oc"></pre></div>`;
h+=`<div class="card"><h2>${t("iran2")}</h2>${inp("oi","otherip")}<button onclick="act('iran2',{ip:val('oi')},'oe')">${t("export")}</button><pre id="oe"></pre>
${inp("dt","token","password")}${inp("dz","zone")}${inp("dn","record")}<button onclick="confirm(t('sure'))&&act('dns',{token:val('dt'),zone:val('dz'),name:val('dn')})">${t("switch")}</button></div>
<button class="g" onclick="act('restart',{})">${t("restart")}</button>`;
$("app").innerHTML=h;if($("oi"))$("oi").value=S.other}
async function login(){try{await api("login",{password:$("pw").value});await load()}catch(e){note(e.message)}}
function edit(i){const l=S.locations[i];$("ln").value=l.name;$("la").value=l.address;$("lp").value=l.ports.join(",");$("lv").value=l.via;$("ln").scrollIntoView()}
function del(i){if(confirm(t("sure")))act("delete",{name:S.locations[i].name})}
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
    if not ready(cfg):
        save(cfg)
        return {}
    clash = apply(cfg, replace=bool(d.get("replace")), interactive=False)
    if clash:
        return {"clash": ", ".join(f"{port} ({remark})" for _, port, remark in clash)}
    save(cfg)
    return {}


def web_action(name, d):
    cfg = load()
    if cfg.get("role") != "iran":
        raise ValueError("Set up this server from the terminal first")
    text = lambda k: str(d.get(k, "")).strip()
    relays = [p["name"] for p in cfg["peers"]]
    if name == "state":
        return {"index": cfg["index"], "other": cfg["irans"][2 - cfg["index"]],
                "peers": [{"name": p["name"], "ip": p["ip"], "up": quick(vip(p["id"]))}
                          for p in cfg["peers"]], "locations": cfg["locations"]}
    if name == "location":
        lname, addr, via = text("name").lower(), text("address"), text("via")
        ports = [int(x) for x in text("ports").split(",")]
        used = {p for l in cfg["locations"] if l["name"] != lname for p in l["ports"]}
        if not re.fullmatch(NAME_RE, lname) or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", addr):
            raise ValueError("Invalid name or address")
        if via not in relays or used & set(ports) or len(set(ports)) != len(ports) \
                or not all(0 < p < 65536 for p in ports):
            raise ValueError("Invalid relay or port (already used?)")
        cfg["locations"] = [l for l in cfg["locations"] if l["name"] != lname]
        cfg["locations"].append({"name": lname, "address": addr, "ports": ports, "via": via})
        return commit_xui(cfg, d)
    if name == "delete":
        cfg["locations"] = [l for l in cfg["locations"] if l["name"] != text("name")]
        return commit_xui(cfg, d)
    if name == "link":
        p = next(p for p in cfg["peers"] if p["name"] == text("name"))
        parse_vless(text("link"), vip(p["id"]))
        p["link"] = text("link")
        return commit_xui(cfg, d)
    if name == "relay":
        rname = text("name").lower()
        if not re.fullmatch(NAME_RE, rname) or rname in relays:
            raise ValueError("Invalid or duplicate name")
        j = max([p["id"] for p in cfg["peers"]], default=0) + 1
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


def web_start(cfg):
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


def header(cfg):
    print("\n" + paint(f"===== gretun {VERSION} =====", 36))
    if not cfg:
        return print("This server is not set up yet.")
    if cfg["role"] == "foreign":
        print("Role: foreign relay")
        for i, ip in enumerate(cfg["irans"], 1):
            if ip:
                print(f"  Iran {i}  {ip:16} {dot(quick(link_ips(cfg['id'], i)[0]))}")
        return
    print(f"Role: Iran #{cfg['index']}   x-ui: {sh('systemctl', 'is-active', 'x-ui').stdout.strip()}")
    for p in cfg["peers"]:
        print(f"  relay {p['name']:10} {p['ip']:16} {dot(quick(vip(p['id'])))}")
    for l in cfg["locations"]:
        print("  " + describe(l))


def submenu(title, entries):
    """entries: list of (label, function). Enter goes back."""
    n = choose(title, [label for label, _ in entries])
    entries[n][1](load())


def entries_for(cfg):
    tools = [("Update script", lambda c: update()), ("Uninstall", uninstall)]
    if not cfg:
        return [("Set up this server as Iran", setup_iran),
                ("Copy setup from the first Iran server", lambda c: import_iran())] + tools
    tools = [("Restart tunnels", up)] + tools
    if cfg["role"] == "foreign":
        return tools
    locations = [("Add or edit", add_locations), ("Remove", remove_location)]
    relays = [("Add relay / finish setup", setup_iran), ("Change VLESS link", change_link),
              ("Show install commands", join_commands)]
    backup = [("Add second Iran / show its code", second_iran),
              ("Point domain to THIS server", switch_dns)]
    app = [("Start / get link and new password", web_start), ("Stop", web_stop)]
    return [("Mini App (web panel)", lambda c: submenu("Mini App", app)),
            ("Locations", lambda c: submenu("Locations", locations)),
            ("Relays", lambda c: submenu("Relays", relays)),
            ("Second Iran & switching", lambda c: submenu("Second Iran", backup)),
            ("Tools", lambda c: submenu("Tools", tools))]


def main():
    if os.geteuid() != 0:
        sys.exit("Run as root.")
    args = sys.argv[1:]
    if args[:1] == ["up"]:
        return up()
    if args[:1] == ["web"]:
        return make_server(load()["web"]).serve_forever()
    if args[:1] == ["join"] and len(args) == 2:
        return join(args[1])
    while True:
        try:
            cfg = load()
            header(cfg)
            entries = entries_for(cfg)
            print()
            for n, (label, _) in enumerate(entries, 1):
                print(f" {n}) {label}")
            print(" 0) Exit      (Enter = refresh)")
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
