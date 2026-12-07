#!/usr/bin/env python3
"""
routeroid — route any Android app's HTTPS traffic to your intercepting proxy over USB.

Proxy-unaware apps (Flutter, some native stacks) ignore the system proxy, so routeroid forces the traffic of the
apps YOU pick (by UID) to your laptop at the network level. Everything goes through USB + loopback, so the phone's
Wi-Fi/SSID or mobile data does not matter.

    app (phone) --DNAT tcp/443, selected app UIDs only--> 127.0.0.1:<port> (phone)
        --adb reverse (USB)--> proxy listener 127.0.0.1:<port> (laptop, invisible proxying)
        --> laptop network / VPN --> target host

Run it with no arguments for the interactive mode:  plug in the phone -> pick the app(s) -> done.
Also scriptable: setup | status | watch | test | teardown.

Requirements: Python 3.8+ (stdlib only), adb on PATH, a ROOTED device (su), a running proxy listener.
For authorized security testing only.
"""
import argparse
import datetime
import html
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import zipfile

__version__ = "0.4.0"

TOOL = "routeroid"
TAG = TOOL                                   # marker written into the phone's hosts file
DEVDIR = f"/data/local/tmp/{TOOL}"           # working dir on the phone
VPN_PREFIX = ("tun", "tap", "wg", "ppp", "gpd", "vpn", "utun", "ipsec", "tailscale", "zt")
DEFAULT_SCOPE_REGEX = r"(stg|staging|dev|test|qa|uat|sandbox|local|internal)"
SNI_FALLBACK = "example.com"
STATE_PATH = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), TOOL, "state.json")


# ------------------------------------------------------------------ terminal style
RESET, BOLD, DIM = "\x1b[0m", "\x1b[1m", "\x1b[2m"


def _c(n):
    return f"\x1b[38;5;{n}m"


GREEN, CYAN, MAGENTA, YELLOW, RED, GREY = _c(46), _c(51), _c(201), _c(226), _c(196), _c(244)
UNICODE = (getattr(sys.stdout, "encoding", None) or "").lower().startswith("utf")
_STATE = {"color": False, "banner": True}

_GLYPHS = {  # "ANSI Shadow" figlet font, 6 rows each
    "R": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"],
    "O": [" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "U": ["██╗   ██╗", "██║   ██║", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
    "E": ["███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"],
    "I": ["██╗", "██║", "██║", "██║", "██║", "╚═╝"],
    "D": ["██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "],
}
BANNER_ROWS = ["".join(_GLYPHS[ch][r] for ch in "ROUTEROID") for r in range(6)]
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
ASCII_SPIN = "|/-\\"


def color_enabled(isatty, env, off=False):
    """Colors only on a real terminal; honour NO_COLOR, --no-color and TERM=dumb; ROUTEROID_COLOR=always forces them."""
    if off or env.get("NO_COLOR"):
        return False
    if env.get("ROUTEROID_COLOR", "").lower() == "always":
        return True
    if env.get("TERM") == "dumb":
        return False
    return bool(isatty)


def paint(text, *styles):
    return f"{''.join(styles)}{text}{RESET}" if _STATE["color"] and styles else str(text)


def strip_ansi(text):
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)


def mark(ok):
    if not _STATE["color"]:
        return "OK " if ok else "-- "
    return paint("✔ " if UNICODE else "OK ", GREEN, BOLD) if ok else paint("✘ " if UNICODE else "-- ", RED, BOLD)


def row(label, body):
    print(f"{paint(f'{label:<18}', CYAN)}{paint(':', GREY)} {body}" if _STATE["color"] else f"{label:<18}: {body}")


_HL = [(r"\bOK\b", GREEN + BOLD), (r"\bREADY\b", GREEN + BOLD), (r"\b(?:FAILED|FAIL)\b", RED + BOLD),
       (r"reaching the proxy", GREEN), (r"no traffic yet", YELLOW),
       (r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", CYAN), (r"\bwaiting\b", YELLOW)]
_LEVELS = {"INFO": ("[*]", CYAN), "OK": ("[+]", GREEN), "WARN": ("[!]", YELLOW), "ERROR": ("[x]", RED), "DEBUG": ("[~]", MAGENTA)}


def hl(msg):
    for rx, style in _HL:
        msg = re.sub(rx, lambda m, st=style: f"{st}{m.group(0)}{RESET}", msg)
    return msg


def log(msg, lvl="INFO"):
    ts = f"{datetime.datetime.now():%H:%M:%S}"
    if not _STATE["color"]:
        print(f"[{ts}] {lvl:5} {msg}", flush=True)
        return
    if lvl == "INFO" and re.search(r"\b(OK|READY|done)\b", msg) and not re.search(r"FAIL", msg):
        lvl = "OK"
    sym, col = _LEVELS.get(lvl, ("[*]", CYAN))
    print(f"{paint(ts, GREY)} {paint(sym, col, BOLD)} {hl(msg)}", flush=True)


def banner():
    cols = shutil.get_terminal_size((80, 24)).columns
    if _STATE["color"] and _STATE["banner"]:
        if cols >= 72:
            for r, g in zip(BANNER_ROWS, (46, 47, 48, 49, 50, 51)):
                print(paint(r, _c(g), BOLD))
        else:
            print(paint(f" ▌ {TOOL.upper()} ▐ ", GREEN, BOLD))
        print(paint(f"  android traffic → your proxy · over usb · v{__version__}", GREY))
        print(paint("  [ authorized testing only ]", _c(208), BOLD))
        print()
    else:
        print(f"{TOOL} {__version__}")


def spin_wait(seconds, text):
    """Spinner while waiting (only on a color terminal); plain sleep otherwise."""
    if not (_STATE["color"] and sys.stdout.isatty()):
        time.sleep(seconds)
        return
    end, i = time.time() + seconds, 0
    while time.time() < end:
        sys.stdout.write(f"\r{paint(SPINNER[i % len(SPINNER)] if UNICODE else ASCII_SPIN[i % 4], GREEN, BOLD)} {paint(text, GREY)}")
        sys.stdout.flush()
        time.sleep(0.1)
        i += 1
    sys.stdout.write("\r\x1b[2K")
    sys.stdout.flush()


def run(cmd, timeout=20, data=None):
    # Never let a child inherit our stdin: `adb shell` reads it and would swallow keystrokes typed meanwhile.
    stdin_kw = {"input": data} if data is not None else {"stdin": subprocess.DEVNULL}
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, **stdin_kw)
        dec = (lambda b: (b or b"").decode("utf-8", "replace").strip())
        return p.returncode, dec(p.stdout), dec(p.stderr)
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} not found"


class Dev:
    """Thin wrapper around `adb -s <serial>`."""

    def __init__(self, serial):
        self.serial = serial

    def adb(self, *a, timeout=20):
        return run(["adb", "-s", self.serial, *a], timeout)

    def sh(self, cmd, timeout=20):
        return self.adb("shell", cmd, timeout=timeout)

    def su(self, cmd, timeout=20):
        # adb joins args with spaces; shlex.quote keeps the whole command intact on the device side
        return self.adb("shell", "su", "-c", shlex.quote(cmd), timeout=timeout)


# ------------------------------------------------------------------ pure helpers (unit-tested)
def parse_ports(value):
    """'443,8443' -> [443, 8443]; raises ValueError on bad input."""
    ports = [int(p) for p in str(value).split(",") if p.strip()]
    if not ports or any(not 0 < p < 65536 for p in ports):
        raise ValueError(f"invalid port list: {value!r}")
    return ports


def scope_violations(hosts, scope_regex, allow_any):
    """Hosts that do not look like a test environment (empty list when allow_any is set)."""
    if allow_any:
        return []
    rx = re.compile(scope_regex, re.I)
    return [h for h in hosts if not rx.search(h)]


def build_hosts_lines(current, hosts, tag=TAG):
    """Keep the phone's original hosts content, drop our previous lines, map target hosts to 127.0.0.1."""
    base = [l for l in current.splitlines() if tag not in l and not any(h in l for h in hosts)]
    return base + [f"127.0.0.1 {h}  # {tag}" for h in hosts]


def rules_satisfied(rules, uid, port, ports):
    """True when every wanted (uid, dport) DNAT rule to 127.0.0.1:<port> is present in `iptables -S` output."""
    return all(
        any(f"--uid-owner {uid}" in r and f"--dport {p}" in r and f"127.0.0.1:{port}" in r for r in rules)
        for p in ports
    )


def rules_to_delete(rules, port):
    """`iptables -S` lines (as -A rules) that redirect to our port, returned as the matching -D commands."""
    return [r.replace("-A ", "-D ", 1) for r in rules if f"127.0.0.1:{port}" in r and "DNAT" in r]


def parse_adb_devices(text):
    """Parse `adb devices -l` output into [{'serial','state','model'}]."""
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and not line.startswith("*"):
            model = next((p.split(":", 1)[1] for p in parts[2:] if p.startswith("model:")), "?")
            out.append({"serial": parts[0], "state": parts[1], "model": model})
    return out


def parse_selection(text, items, foreground=None):
    """Interpret what the user typed at the app picker.
    Returns (kind, value): ('pick', [pkgs]) | ('filter', str) | ('all', None) | ('quit', None) | ('empty', None).
    Numbers and ranges are 1-based ('1,3-4'); 'f' picks the foreground app; other text filters the list."""
    t = text.strip()
    if not t:
        return "empty", None
    low = t.lower()
    if low in ("q", "quit", "exit"):
        return "quit", None
    if low in ("a", "all", "*"):
        return "all", None
    if low == "f" and foreground:
        return "pick", [foreground]
    toks = [x for x in re.split(r"[,\s]+", t) if x]
    if all(re.fullmatch(r"\d+(-\d+)?", x) for x in toks):
        idx = []
        for x in toks:
            a, _, b = x.partition("-")
            lo, hi = int(a), int(b or a)
            if lo < 1 or hi > len(items) or lo > hi:
                raise ValueError(f"out of range: {x} (1-{len(items)})")
            idx.extend(range(lo, hi + 1))
        seen, pick = set(), []
        for i in idx:
            if items[i - 1] not in seen:
                seen.add(items[i - 1])
                pick.append(items[i - 1])
        return "pick", pick
    return "filter", t


def filter_items(items, text):
    return [i for i in items if text.lower() in i.lower()]


def parse_hosts(text):
    """'https://api.example.com/x, b.example.com' -> ['api.example.com', 'b.example.com'] (deduplicated, in order)."""
    out = []
    for tok in re.split(r"[,\s]+", text.strip()):
        if not tok:
            continue
        tok = re.sub(r"^[a-z][a-z0-9+.-]*://", "", tok, flags=re.I).split("/")[0].split(":")[0].strip().lower()
        if tok and tok not in out:
            out.append(tok)
    return out


_HOST_RX = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"


def parse_unresolved_hosts(text, strict=False):
    """Hostnames the app failed to resolve, from logcat text (Dart, Java/OkHttp and libc styles). Deduplicated, in order."""
    pats = [rf"Failed host lookup:\s*['\"]({_HOST_RX})['\"]",
            rf"Unable to resolve host\s*['\"]?({_HOST_RX})",
            rf"UnknownHostException:[^\n]*?({_HOST_RX})",
            rf"No address associated with hostname[^\n]*?['\"]({_HOST_RX})['\"]"]
    if strict:                                   # free-form text (screen dumps): only the unambiguous phrasings
        pats = pats[:2]
    found = []
    for line in text.splitlines():
        for rx in pats:
            for m in re.finditer(rx, line, re.I):
                h = m.group(1).lower()
                if h not in found:
                    found.append(h)
    return found


def extract_hosts(blob):
    """Hostnames that appear in URLs inside binary data (bytes). Deduplicated, in order of first appearance."""
    out = []
    for m in re.finditer(rb"https?://(" + _HOST_RX.encode() + rb")(?![a-z0-9.-]*[A-Z_])", blob, re.I):
        h = m.group(1).decode("ascii", "ignore").lower().rstrip(".")
        if "." in h and h not in out and not h.endswith((".png", ".jpg", ".svg", ".js", ".css", ".json", ".html")):
            out.append(h)
    return out


def phone_cannot_resolve(rc, output):
    """True when `ping` on the phone reports that the name could not be resolved."""
    return rc != 0 and bool(re.search(r"unknown host|bad address|name or service not known|not resolve|no address", output, re.I))


def load_state(path=None):
    try:
        with open(path or STATE_PATH) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(state, path=None):
    p = path or STATE_PATH
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            json.dump(state, f, indent=2)
        return True
    except OSError:
        return False


# ------------------------------------------------------------------ device / app discovery
def devices_detailed():
    return parse_adb_devices(run(["adb", "devices", "-l"])[1])


def list_devices():
    return [d["serial"] for d in devices_detailed() if d["state"] == "device"]


def pick_serial(want):
    devs = list_devices()
    if want:
        return want if want in devs else None
    return devs[0] if len(devs) == 1 else (None if not devs else "MULTI")


def device_info(dev):
    model = dev.sh("getprop ro.product.model")[1] or "?"
    ver = dev.sh("getprop ro.build.version.release")[1] or "?"
    root = dev.su("id -u")[1].strip() == "0"
    return model, ver, root


def third_party_packages(dev):
    rc, out, _ = dev.sh("pm list packages -3")
    return sorted(l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("package:"))


def foreground_package(dev):
    rc, out, _ = dev.sh("dumpsys activity activities | grep -m1 -E 'mResumedActivity|topResumedActivity'")
    m = re.search(r"\s([A-Za-z0-9_.]+)/", out)
    return m.group(1) if m else None


def app_uid(dev, pkg):
    rc, out, _ = dev.su(f"stat -c %u /data/data/{pkg}")
    return int(out) if rc == 0 and out.isdigit() else None


def phone_net(dev):
    rc, out, _ = dev.sh("ip route get 1.1.1.1 2>&1")
    m = re.search(r"\bdev (\S+)", out)
    iface = m.group(1) if m else "none"
    rc, out, _ = dev.sh("cmd wifi status 2>/dev/null")
    m = re.search(r'connected to "(.+?)"', out)
    return iface, (m.group(1) if m else "-")


def laptop_route(host):
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        return None, None, False
    rc, out, _ = run(["ip", "route", "get", ip])
    m = re.search(r"\bdev (\S+)", out)
    dev = m.group(1) if m else None
    try:
        socket.create_connection((ip, 443), timeout=3).close()
        ok = True
    except OSError:
        ok = False
    return ip, dev, ok


def _proxy_leaf(port, sni):
    """DER bytes of the certificate the proxy presents for `sni`, or None."""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=2)
    except OSError:
        return None, False
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(s, server_hostname=sni) as t:
            return t.getpeercert(True), True
    except Exception:
        return None, True


def proxy_check(port, sni, cert_match):
    """(listening, invisible_ok). invisible_ok = a TLS handshake for `sni` returns a certificate whose DER
    contains `cert_match` (Burp's default CA name is 'PortSwigger')."""
    der, listening = _proxy_leaf(port, sni)
    return listening, bool(der and cert_match.encode() in der)


def proxy_ca_in_system_store(dev, port, sni):
    """(hash, installed) for the proxy's issuing CA in the phone's system store; None if it cannot be determined."""
    der, _ = _proxy_leaf(port, sni)
    if not der or not shutil.which("openssl"):
        return None
    rc, out, _ = run(["openssl", "x509", "-inform", "DER", "-noout", "-issuer_hash_old"], data=der)
    h = out.strip()
    if rc != 0 or not re.fullmatch(r"[0-9a-f]{8}", h):
        return None
    return h, dev.su(f"ls /system/etc/security/cacerts/{h}.0")[0] == 0


def ipt_rules(dev):
    rc, out, _ = dev.su("iptables -t nat -S OUTPUT")
    return [l for l in out.splitlines() if l.startswith("-A OUTPUT")] if rc == 0 else []


def hosts_active(dev):
    return TAG in dev.sh("cat /system/etc/hosts")[1]


def hosts_ok(dev, hosts):
    if not hosts:
        return True
    rc, out, _ = dev.sh("cat /system/etc/hosts")
    return TAG in out and all(h in out for h in hosts)


def reverse_ok(dev, port):
    rc, out, _ = dev.adb("reverse", "--list")
    return f"tcp:{port}" in out


def phone_resolves(dev, host):
    rc, out, err = dev.sh(f"ping -c 1 -W 2 {shlex.quote(host)} 2>&1", timeout=15)
    return not phone_cannot_resolve(rc, out + err)


def apk_hosts(dev, pkg, limit=64 * 1024 * 1024):
    """Hostnames found in URLs inside the app's APK(s): dex, Flutter's libapp.so, assets. Best effort."""
    rc, out, _ = dev.sh(f"pm path {pkg}")
    paths = [l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("package:")]
    hosts = []
    with tempfile.TemporaryDirectory() as td:
        for i, rp in enumerate(paths):
            local = os.path.join(td, f"{i}.apk")
            if dev.adb("pull", rp, local, timeout=120)[0] != 0:
                continue
            try:
                with zipfile.ZipFile(local) as z:
                    for info in z.infolist():
                        n = info.filename
                        if info.file_size <= limit and (n.endswith((".dex", "libapp.so", ".json", ".xml", ".properties", ".env"))
                                                        or n.startswith(("assets/", "res/raw/"))):
                            for h in extract_hosts(z.read(info)):
                                if h not in hosts:
                                    hosts.append(h)
            except (zipfile.BadZipFile, OSError):
                continue
    return hosts


def screen_text(dev):
    """Text currently on the phone's screen (uiautomator dump), HTML-unescaped. Empty string if unavailable."""
    dev.sh(f"mkdir -p {DEVDIR}")
    dev.su(f"uiautomator dump {DEVDIR}/ui.xml >/dev/null 2>&1", timeout=30)
    return html.unescape(dev.su(f"cat {DEVDIR}/ui.xml 2>/dev/null")[1])


def logcat_unresolved(dev, uids=()):
    """Unresolvable hostnames currently in the phone's logcat (restricted to the given UIDs when supported)."""
    text = dev.adb("logcat", "-d", "-v", "brief", timeout=30)[1]
    for u in uids:
        text += "\n" + dev.adb("logcat", "-d", "--uid", str(u), timeout=30)[1]
    return parse_unresolved_hosts(text)


def scoped_label(host, scope_regex):
    """Stricter than scope_violations: the test-environment word must be a whole label part (stg-api, api.dev),
    so 'developers.google.com' does not count as 'dev'."""
    name = host.rsplit(".", 1)[0]                      # ignore the TLD: docs.flutter.dev is not a dev environment
    return bool(re.search(rf"(?:^|[.-])(?:{scope_regex})(?:[.-]|$)", name, re.I))


def discover_hosts(dev, args, uids, known=()):
    """Work out which internal hostnames the selected app(s) need mapped. Sources, in order:
    1. hostnames inside the APK that look like a test environment and that the PHONE cannot resolve
       (apps that build the URL at runtime will not show up here);
    2. hostnames the app failed to resolve in logcat;
    3. an error currently visible on the phone's screen ("Failed host lookup: 'host'").
    Returns hosts not already in `known`."""
    ok = lambda h: h not in known and not scope_violations([h], args.scope_regex, args.allow_any_host)
    cands = []
    for pkg in uids:
        for h in apk_hosts(dev, pkg):
            if h not in cands and (args.allow_any_host or scoped_label(h, args.scope_regex)):
                cands.append(h)
    found = [h for h in cands[:40] if h not in known and not phone_resolves(dev, h)]
    for h in logcat_unresolved(dev, uids.values()) + parse_unresolved_hosts(screen_text(dev), strict=True):
        if h not in found and ok(h):
            found.append(h)
    return found


# ------------------------------------------------------------------ actions
def del_rules(dev, port):
    cmds = rules_to_delete(ipt_rules(dev), port)
    for c in cmds:
        dev.su("iptables -t nat " + c)
    return len(cmds)


def resolve_uids(dev, packages):
    uids, missing = {}, []
    for p in packages:
        u = app_uid(dev, p)
        (uids.__setitem__(p, u) if u else missing.append(p))
    return uids, missing


def setup(dev, args, uids):
    """Install adb reverse, (optional) hosts mapping and per-UID DNAT rules. uids = {package: uid}."""
    ok = True
    rc, _, e = dev.adb("reverse", f"tcp:{args.proxy_port}", f"tcp:{args.proxy_port}")
    log(f"adb reverse tcp:{args.proxy_port} -> {'OK' if rc == 0 else 'FAILED ' + e}")
    ok &= rc == 0

    if args.host:
        # the phone cannot resolve internal names: map them to 127.0.0.1 (then DNAT'ed to the proxy)
        rc, cur, _ = dev.sh("cat /system/etc/hosts")
        lines = build_hosts_lines(cur, args.host)
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".hosts") as f:
            f.write("\n".join(lines) + "\n")
            local = f.name
        dev.sh(f"mkdir -p {DEVDIR}")
        rc1, _, e1 = dev.adb("push", local, f"{DEVDIR}/hosts.new")
        os.unlink(local)
        rc2, _, e2 = dev.su(
            f"cat {DEVDIR}/hosts.new > {DEVDIR}/hosts && chmod 644 {DEVDIR}/hosts && "
            f"chcon u:object_r:system_file:s0 {DEVDIR}/hosts; "
            f"grep -q {TAG} /system/etc/hosts || mount --bind {DEVDIR}/hosts /system/etc/hosts"
        )
        h_ok = hosts_ok(dev, args.host)
        log(f"hosts {args.host} -> 127.0.0.1: {'OK' if h_ok else 'FAILED ' + (e1 or e2)}")
        ok &= h_ok
    elif hosts_active(dev):
        dev.su(f"grep -q {TAG} /system/etc/hosts && umount /system/etc/hosts")
        log("hosts mapping removed (no internal hosts selected)")

    del_rules(dev, args.proxy_port)
    for pkg, uid in uids.items():
        for p in args.ports:
            dev.su(f"iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner {uid} --dport {p} "
                   f"-j DNAT --to-destination 127.0.0.1:{args.proxy_port}")
    rules = ipt_rules(dev)
    r_ok = all(rules_satisfied(rules, u, args.proxy_port, args.ports) for u in uids.values())
    log(f"iptables DNAT {', '.join(f'{p}(uid {u})' for p, u in uids.items())} dport={args.ports} "
        f"-> 127.0.0.1:{args.proxy_port}: {'OK' if r_ok else 'FAILED'}")
    return ok and r_ok


def teardown(dev, args):
    n = del_rules(dev, args.proxy_port)
    dev.su(f"grep -q {TAG} /system/etc/hosts && umount /system/etc/hosts; rm -rf {DEVDIR}")
    dev.adb("reverse", "--remove", f"tcp:{args.proxy_port}")
    if args.force_stop:
        for p in args.packages:
            dev.sh(f"am force-stop {p}")
    log(f"teardown done (iptables rules removed: {n}, hosts unmounted, adb reverse removed)")


def snapshot(dev, args, uids):
    iface, ssid = phone_net(dev)
    sni = args.host[0] if args.host else SNI_FALLBACK
    ip, vdev, reach = laptop_route(args.host[0]) if args.host else (None, None, True)
    listening, invisible = proxy_check(args.proxy_port, sni, args.proxy_cert_match)
    rules = ipt_rules(dev)
    return dict(
        uids=",".join(f"{u}" for u in uids.values()), phone_iface=iface, ssid=ssid, laptop_ip=ip, laptop_dev=vdev,
        target_reachable=reach, vpn_like=bool(vdev and vdev.startswith(VPN_PREFIX)),
        proxy_listening=listening, proxy_invisible=invisible,
        reverse=reverse_ok(dev, args.proxy_port), hosts=hosts_ok(dev, args.host),
        rules=bool(uids) and all(rules_satisfied(rules, u, args.proxy_port, args.ports) for u in uids.values()),
    )


def need_device(args):
    s = pick_serial(args.serial)
    if s is None:
        sys.exit("[!] No device in 'device' state on adb (check USB / authorization / --serial). Try plain `routeroid`.")
    if s == "MULTI":
        sys.exit("[!] More than one device attached; choose one with --serial (or run plain `routeroid`).")
    dev = Dev(s)
    if dev.su("id -u")[1].strip() != "0":
        sys.exit("[!] The device has no root access (su), which is required for iptables/hosts.")
    return dev


def scope_guard(args):
    bad = scope_violations(args.host, args.scope_regex, args.allow_any_host)
    if bad:
        sys.exit(f"[!] Host(s) {bad} do not look like a test environment (--scope-regex {args.scope_regex!r}). "
                 "Pass --allow-any-host only if you are explicitly authorized to test them.")


def print_status(dev, args, uids):
    s = snapshot(dev, args, uids)
    if _STATE["color"]:
        print(paint("── status " + "─" * 52, GREEN, DIM))
    row("Device", f"{dev.serial}   apps={list(uids) or list(args.packages)}   uids={s['uids'] or '-'}")
    row("Phone network", f"iface={s['phone_iface']}  ssid={s['ssid']}   (irrelevant for the USB path)")
    if args.host:
        row("Laptop -> target", f"{args.host[0]} = {s['laptop_ip']} via {s['laptop_dev']}  "
            f"{mark(s['target_reachable'])}reachable  {mark(s['vpn_like'])}VPN-like interface")
    row(f"Proxy :{args.proxy_port}", f"{mark(s['proxy_listening'])}listening  "
        f"{mark(s['proxy_invisible'])}invisible proxying ('{args.proxy_cert_match}' cert for the SNI)")
    row("adb reverse", f"{mark(s['reverse'])}tcp:{args.proxy_port}")
    row("hosts on phone", f"{mark(s['hosts'])}{args.host or '(none needed)'}")
    row("iptables DNAT", f"{mark(s['rules'])}dport={args.ports}")
    out = dev.su("iptables -t nat -L OUTPUT -v -n | grep DNAT")[1]
    if out:
        row("  counters", re.sub(r"\s+", " ", out).replace(" DNAT tcp -- * * 0.0.0.0/0 0.0.0.0/0", ""))
    ca = proxy_ca_in_system_store(dev, args.proxy_port, args.host[0] if args.host else SNI_FALLBACK) if s["proxy_listening"] else None
    if ca is not None:
        row("proxy CA in phone", f"{mark(ca[1])}system store ({ca[0]}.0)")
        if not ca[1]:
            log("The proxy CA is NOT in the system trust store: HTTPS apps will reject the proxy certificate "
                "(see magisk-module/).", "WARN")
    if args.host and not s["target_reachable"]:
        log("The laptop cannot reach the target host — check your VPN/network.", "WARN")
    if s["proxy_listening"] and not s["proxy_invisible"]:
        log("A listener is up but it is not answering as an invisible proxy — enable 'Support invisible proxying' in Burp.", "WARN")
    if not s["proxy_listening"]:
        log(f"Nothing is listening on 127.0.0.1:{args.proxy_port}; start the proxy listener.", "WARN")
    return s


# ------------------------------------------------------------------ non-interactive commands
def cmd_status(args):
    dev = need_device(args)
    uids, missing = resolve_uids(dev, args.packages)
    for m in missing:
        log(f"package not installed: {m}", "WARN")
    print_status(dev, args, uids)
    return 0


def cmd_setup(args):
    scope_guard(args)
    dev = need_device(args)
    uids, missing = resolve_uids(dev, args.packages)
    if missing:
        sys.exit(f"[!] Not installed on {dev.serial}: {', '.join(missing)}")
    s = snapshot(dev, args, uids)
    if not s["proxy_listening"]:
        log(f"Nothing is listening on 127.0.0.1:{args.proxy_port}; the path is installed but apps will fail until the proxy is up.", "WARN")
    elif not s["proxy_invisible"]:
        log("Enable 'Support invisible proxying' on the Burp listener.", "WARN")
    if args.host and not s["target_reachable"]:
        log("The laptop cannot reach the target host — connect your VPN/network.", "WARN")
    ok = setup(dev, args, uids)
    log("READY. Restart the app(s) so they pick up the new network path." if ok else "Setup partially failed, see messages above.",
        "INFO" if ok else "ERROR")
    return 0 if ok else 1


def cmd_teardown(args):
    teardown(need_device(args), args)
    return 0


def cmd_test(args):
    dev = need_device(args)
    before = dev.su("iptables -t nat -L OUTPUT -v -n | grep DNAT")[1]
    dev.adb("logcat", "-c")
    for p in args.packages:
        dev.sh(f"am force-stop {p}; monkey -p {p} -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
    log(f"app(s) restarted, waiting {args.wait}s ...")
    time.sleep(args.wait)
    after = dev.su("iptables -t nat -L OUTPUT -v -n | grep DNAT")[1]
    pk = lambda t: sum(int(l.split()[0]) for l in t.splitlines() if l.split() and l.split()[0].isdigit())
    log(f"DNAT packets: {pk(before)} -> {pk(after)}  ({'app traffic is reaching the proxy' if pk(after) > pk(before) else 'no traffic yet'})")
    rx = re.compile(args.log_filter, re.I)
    for l in [l for l in dev.adb("logcat", "-d", "-v", "time")[1].splitlines() if rx.search(l)][-8:]:
        print("   ", l[:200])
    return 0


def cmd_watch(args):
    scope_guard(args)
    log(f"watch active (interval {args.interval}s). Ctrl+C to stop. fail-open={args.fail_open}")
    last, last_serial, disabled = {}, None, False
    try:
        while True:
            serial = pick_serial(args.serial)
            if serial in (None, "MULTI"):
                if last_serial is not None:
                    log("device disconnected / not unique — waiting ...", "WARN")
                last_serial, last = None, {}
                time.sleep(args.interval)
                continue
            dev = Dev(serial)
            if serial != last_serial:
                log(f"device detected: {serial}")
                last_serial, last = serial, {}
            if dev.su("id -u")[1].strip() != "0":
                log("device has no root", "ERROR")
                time.sleep(args.interval)
                continue
            uids, _ = resolve_uids(dev, args.packages)
            s = snapshot(dev, args, uids)
            for k in ("phone_iface", "ssid", "laptop_dev", "target_reachable", "proxy_listening", "proxy_invisible", "uids"):
                if k in last and last[k] != s[k]:
                    log(f"change {k}: {last[k]} -> {s[k]}")
            healthy = uids and s["reverse"] and s["hosts"] and s["rules"]
            if args.fail_open and not s["proxy_listening"] and s["rules"] and not disabled:
                del_rules(dev, args.proxy_port)
                disabled = True
                log("Proxy is down -> DNAT rules removed (fail-open) so the app keeps working", "WARN")
            elif uids and (not healthy or disabled) and (s["proxy_listening"] or not args.fail_open):
                why = [n for n in ("reverse", "hosts", "rules") if not s[n]] or ["proxy is back"]
                log(f"configuration incomplete ({', '.join(why)}) -> re-applying")
                if setup(dev, args, uids):
                    disabled = False
                    s = snapshot(dev, args, uids)
            last = s
            time.sleep(args.interval)
    except KeyboardInterrupt:
        log("watch stopped (phone configuration left in place; run 'teardown' to clean up).")
    return 0


# ------------------------------------------------------------------ interactive mode
class LineReader:
    """Line reader on a file descriptor with a timeout. One reader serves both prompts and the command loop,
    so buffered lines are never lost between `input()` and `select()` (they disagree about buffering)."""

    def __init__(self, fd=0):
        self.fd, self.buf, self.eof = fd, b"", False

    def readline(self, timeout=None):
        """Next line without the newline; None on timeout; raises EOFError when the stream ended."""
        end = None if timeout is None else time.time() + timeout
        while b"\n" not in self.buf and not self.eof:
            rem = None if end is None else max(0.0, end - time.time())
            r, _, _ = select.select([self.fd], [], [], rem)
            if not r:
                return None
            chunk = os.read(self.fd, 4096)
            if not chunk:
                self.eof = True
            else:
                self.buf += chunk
        if b"\n" in self.buf:
            line, _, self.buf = self.buf.partition(b"\n")
            return line.decode("utf-8", "replace")
        if self.buf:
            line, self.buf = self.buf, b""
            return line.decode("utf-8", "replace")
        raise EOFError


STDIN = LineReader(0)


def ask(prompt, default=""):
    sys.stdout.write(paint(prompt, CYAN))
    sys.stdout.flush()
    try:
        v = STDIN.readline()
    except EOFError:
        print()
        return default
    return v if v.strip() else default


def yes(prompt, default=True):
    d = "Y/n" if default else "y/N"
    v = ask(f"{prompt} [{d}] ", "").strip().lower()
    return default if not v else v.startswith("y")


def wait_for_device(args, announced=None):
    """Block until a device is attached and authorized; returns its serial. Prints a hint once per state."""
    announced = announced if announced is not None else set()
    while True:
        devs = devices_detailed()
        ready = [d for d in devs if d["state"] == "device" and (not args.serial or d["serial"] == args.serial)]
        if len(ready) == 1:
            return ready[0]["serial"]
        if len(ready) > 1:
            print("Several devices are attached:")
            for i, d in enumerate(ready, 1):
                print(f"  {i}) {d['serial']}  {d['model']}")
            sel = ask("Pick a device number: ")
            if sel.strip().isdigit() and 1 <= int(sel) <= len(ready):
                return ready[int(sel) - 1]["serial"]
            continue
        key = tuple(sorted((d["serial"], d["state"]) for d in devs)) or ("none",)
        if key not in announced:
            announced.add(key)
            if key == ("none",):
                log("Waiting for a device... plug it in via USB and enable USB debugging (Ctrl+C to quit).")
            for d in devs:
                if d["state"] == "unauthorized":
                    log(f"{d['serial']}: unauthorized — unlock the phone and accept the 'Allow USB debugging' prompt.", "WARN")
                elif d["state"] == "offline":
                    log(f"{d['serial']}: offline — re-plug the cable or run `adb kill-server`.", "WARN")
        spin_wait(1.0, "waiting for a device… plug it in over USB")


def pick_apps(dev, preselect=None):
    """Interactive app picker. Returns a list of package names (empty = user quit)."""
    items = third_party_packages(dev)
    if not items:
        log("No third-party apps found on the device.", "WARN")
        return []
    fg = foreground_package(dev)
    view = items
    while True:
        print(paint(f"\nThird-party apps ({len(view)}/{len(items)}):", GREEN, BOLD))
        for i, p in enumerate(view, 1):
            tag = paint("   <- foreground", MAGENTA, BOLD) if p == fg else ""
            print(f"  {paint(f'{i:>3})', GREEN)} {p}{tag}")
        hint = "numbers (1,3-4) | text to filter | f=foreground app | a=all | q=quit"
        try:
            kind, val = parse_selection(ask(f"Select app(s) [{hint}]: ", "q"), view, fg if fg in items else None)
        except ValueError as e:
            print(f"  ! {e}")
            continue
        if kind == "quit":
            return []
        if kind == "all":
            view = items
        elif kind == "filter":
            nv = filter_items(items, val)
            if nv:
                view = nv
            else:
                print("  ! no app matches that text")
        elif kind == "pick":
            return val


def interactive_selection(dev, args, saved):
    """Return (packages, hosts) chosen by the user, offering the remembered selection first."""
    if saved and saved.get("packages"):
        print(f"\nLast time on this device: {', '.join(saved['packages'])}" + (f"  hosts: {', '.join(saved['hosts'])}" if saved.get("hosts") else ""))
        if yes("Reuse it?", True):
            pkgs, hosts = saved["packages"], list(saved.get("hosts", []))
            if hosts:
                return pkgs, hosts
        else:
            pkgs = pick_apps(dev)
            hosts = list(args.host)
    else:
        pkgs = pick_apps(dev)
        hosts = list(args.host)
    if not pkgs:
        return [], []
    if not hosts:
        uids, _ = resolve_uids(dev, pkgs)
        log("Looking for internal hostnames the phone cannot resolve (APK + logcat) ...")
        hosts = discover_hosts(dev, args, uids)
        if not hosts and uids:
            log("Nothing yet: launching the app(s) for a few seconds to see which hosts fail to resolve ...")
            dev.adb("logcat", "-c")
            for p in uids:
                dev.sh(f"am force-stop {p}; monkey -p {p} -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
            spin_wait(10, "waiting for the app to make requests…")
            hosts = discover_hosts(dev, args, uids)
        if hosts:
            print(paint("Detected hosts to map to the proxy:", GREEN, BOLD) + " " + ", ".join(hosts))
            if not yes("Use them?", True):
                hosts = parse_hosts(ask("Internal hosts (comma separated, empty = none): ", ""))
        else:
            log("No unresolvable hosts found: assuming the app only talks to public hosts. "
                "(If it fails with 'Failed host lookup', press t in the session to re-check, or pass --host.)")
    return pkgs, hosts


def run_session(dev, args, uids, sel=None):
    """Apply the redirect and keep it healthy until the user quits/switches or the device is unplugged.
    Returns 'quit' | 'switch' | 'unplugged'."""
    ok = setup(dev, args, uids)
    print()
    print_status(dev, args, uids)
    print("\nCommands (type + Enter):  s = switch app(s)   t = test (restart app)   i = status   q = quit   ? = help\n")
    last = {}
    while True:
        if dev.serial not in list_devices():
            log("Device unplugged — waiting for it to come back (your selection is remembered).", "WARN")
            return "unplugged"
        new_uids, _ = resolve_uids(dev, list(uids))
        s = snapshot(dev, args, new_uids or uids)
        for k in ("phone_iface", "ssid", "proxy_listening", "proxy_invisible", "target_reachable"):
            if k in last and last[k] != s[k]:
                log(f"change {k}: {last[k]} -> {s[k]}")
        healthy = new_uids and s["reverse"] and s["hosts"] and s["rules"]
        if not healthy and (s["proxy_listening"] or not args.fail_open):
            why = [n for n in ("reverse", "hosts", "rules") if not s[n]] or ["uids changed"]
            log(f"configuration incomplete ({', '.join(why)}) -> re-applying")
            if new_uids:
                uids = new_uids
                setup(dev, args, uids)
        last = s
        end = time.time() + args.interval
        while time.time() < end:
            try:
                line = STDIN.readline(timeout=0.5)
            except EOFError:
                if os.environ.get("ROUTEROID_DEBUG"):
                    log("stdin EOF -> quit", "DEBUG")
                return "quit"                      # EOF (piped input)
            if line is None:
                continue
            c = line.strip().lower()
            if os.environ.get("ROUTEROID_DEBUG"):
                log(f"command received: {c!r}", "DEBUG")
            if c in ("q", "quit", "exit"):
                return "quit"
            if c in ("s", "switch"):
                return "switch"
            if c in ("i", "status"):
                print_status(dev, args, uids)
            elif c in ("t", "test"):
                args.packages = list(uids)
                cmd_test(args)
                new = [h for h in logcat_unresolved(dev, uids.values()) + parse_unresolved_hosts(screen_text(dev), strict=True)
                       if h not in args.host and not scope_violations([h], args.scope_regex, args.allow_any_host)]
                new = list(dict.fromkeys(new))
                if new:
                    print(paint("The app failed to resolve:", YELLOW, BOLD) + " " + ", ".join(new))
                    if yes("Map them to the proxy and re-apply?", True):
                        args.host = args.host + new
                        setup(dev, args, uids)
                        if sel is not None:
                            sel["hosts"] = list(args.host)
                        log("Restart the app (press t again) to use the new mapping.")
            elif c in ("?", "h", "help"):
                print("  s = pick other app(s)   t = restart the app(s) and show whether traffic reaches the proxy\n"
                      "  i = full status   q = quit (asks whether to remove the redirect)")
            elif c:
                print("  ? unknown command (type ? for help)")


def cmd_auto(args):
    banner()
    print(paint(f"{TOOL} {__version__} — plug in a rooted Android phone (USB debugging on); I will detect it.", CYAN)
          + f"\nProxy listener expected on 127.0.0.1:{args.proxy_port} (use --proxy-port to change).\n")
    state = load_state()
    announced = set()
    selection = {}                                  # remembered per serial for this run
    authorized = False
    try:
        while True:
            serial = wait_for_device(args, announced)
            dev = Dev(serial)
            model, ver, root = device_info(dev)
            log(f"Device connected: {serial}  {model}  Android {ver}  root={'yes' if root else 'NO'}")
            if not root:
                log("This device has no root (su); routeroid needs it for iptables/hosts. Waiting for another device...", "ERROR")
                while serial in list_devices():
                    time.sleep(2)
                continue
            sel = selection.get(serial)
            if sel is None:
                pkgs, hosts = interactive_selection(dev, args, state.get(serial))
                if not pkgs:
                    return 0
                bad = scope_violations(hosts, args.scope_regex, args.allow_any_host)
                if bad:
                    print(f"! {bad} do not look like a test environment (--scope-regex).")
                    if not yes("Proceed anyway? Only if you are explicitly authorized to test them.", False):
                        continue
                if not authorized:
                    print(f"\nThis will intercept ALL tcp/{','.join(map(str, args.ports))} traffic of: {', '.join(pkgs)}")
                    if not yes("I am authorized to test these apps. Continue?", True):
                        continue
                    authorized = True
                sel = selection[serial] = {"packages": pkgs, "hosts": hosts}
                state[serial] = sel
                save_state(state)
            args.host = sel["hosts"]
            uids, missing = resolve_uids(dev, sel["packages"])
            for m_ in missing:
                log(f"package not installed anymore: {m_}", "WARN")
            if not uids:
                selection.pop(serial, None)
                continue
            result = run_session(dev, args, uids, sel)
            if state.get(serial) is sel:
                save_state(state)
            if result == "switch":
                selection.pop(serial, None)
                state.pop(serial, None)
                continue
            if result == "quit":
                if serial in list_devices() and yes("Remove the redirect from the phone now?", True):
                    args.packages = list(uids)
                    teardown(dev, args)
                return 0
            # unplugged: loop, the same selection is re-applied automatically on re-plug
            while serial in list_devices():
                time.sleep(1)
    except KeyboardInterrupt:
        print()
        log("Interrupted. The phone configuration was left in place; run `routeroid teardown` to clean up.")
        return 130


# ------------------------------------------------------------------ CLI
def cmd_demo():
    """Preview of the terminal style. No device needed."""
    banner()
    log("Device connected: ABC123  Pixel 3  Android 12  root=yes")
    print(paint("\nThird-party apps (3/46):", GREEN, BOLD))
    for i, p in enumerate(["com.example.bank", "com.example.notes", "org.example.shop"], 1):
        print(f"  {paint(f'{i:>3})', GREEN)} {p}{paint('   <- foreground', MAGENTA, BOLD) if i == 2 else ''}")
    print(paint("Select app(s) [numbers (1,3-4) | text to filter | f=foreground app | a=all | q=quit]: ", CYAN) + "2\n")
    log("adb reverse tcp:8080 -> OK")
    log("iptables DNAT com.example.notes(uid 10234) dport=[443] -> 127.0.0.1:8080: OK")
    log("READY. Restart the app(s) so they pick up the new network path.")
    print()
    if _STATE["color"]:
        print(paint("── status " + "─" * 52, GREEN, DIM))
    row("Device", "ABC123   apps=['com.example.notes']   uids=10234")
    row("Phone network", "iface=wlan0  ssid=Cafe-WiFi   (irrelevant for the USB path)")
    row("Proxy :8080", f"{mark(True)}listening  {mark(True)}invisible proxying ('PortSwigger' cert for the SNI)")
    row("adb reverse", f"{mark(True)}tcp:8080")
    row("hosts on phone", f"{mark(True)}(none needed)")
    row("iptables DNAT", f"{mark(True)}dport=[443]")
    row("proxy CA in phone", f"{mark(False)}system store (9a5ba575.0)")
    row("  counters", "59 3572 owner UID match 10234 tcp dpt:443 to:127.0.0.1:8080")
    log("The proxy CA is NOT in the system trust store: HTTPS apps will reject the proxy certificate (see magisk-module/).", "WARN")
    log("DNAT packets: 0 -> 12  (app traffic is reaching the proxy)")
    log("Device unplugged — waiting for it to come back (your selection is remembered).", "WARN")
    log("Setup partially failed, see messages above.", "ERROR")
    log("command received: 't'", "DEBUG")
    print(paint("\nCommands (type + Enter):  s = switch app(s)   t = test   i = status   q = quit   ? = help\n", GREY))
    return 0


def build_parser():
    ap = argparse.ArgumentParser(
        prog=TOOL,
        description="Route Android apps' HTTPS traffic to an intercepting proxy over USB (rooted device). "
                    "Run with no command for the interactive mode.")
    ap.add_argument("cmd", nargs="?", choices=["auto", "setup", "status", "watch", "test", "teardown"],
                    help="omit (or 'auto') for the interactive mode: detect device -> pick apps -> redirect")
    ap.add_argument("--serial", help="adb serial (auto when exactly one device is attached)")
    ap.add_argument("--package", action="append", dest="packages", help="target app package (repeatable; required for setup/watch/test)")
    ap.add_argument("--host", action="append", help="internal host the PHONE cannot resolve (repeatable; optional)")
    ap.add_argument("--proxy-port", "--burp-port", dest="proxy_port", type=int, default=8080, help="proxy listener port on the laptop (default 8080)")
    ap.add_argument("--ports", default="443", help="destination ports to redirect, comma separated (default 443)")
    ap.add_argument("--proxy-cert-match", default="PortSwigger", help="text expected in the proxy's certificate (default: PortSwigger, Burp's CA)")
    ap.add_argument("--interval", type=float, default=3.0, help="poll interval in seconds")
    ap.add_argument("--wait", type=int, default=15, help="seconds to wait in the test command")
    ap.add_argument("--log-filter", default=r"flutter|ssl|handshake|certificate|socketexception", help="regex for logcat lines shown by the test command")
    ap.add_argument("--fail-open", action="store_true", help="watch: remove the DNAT rules while the proxy is down")
    ap.add_argument("--force-stop", action="store_true", help="teardown: also force-stop the app(s)")
    ap.add_argument("--scope-regex", default=DEFAULT_SCOPE_REGEX, help="internal hosts must match this regex unless --allow-any-host is given")
    ap.add_argument("--allow-any-host", "--allow-non-stg", dest="allow_any_host", action="store_true",
                    help="skip the scope guard (only when you are explicitly authorized to test the host)")
    ap.add_argument("--config", help="JSON file with default option values (keys are the option names)")
    ap.add_argument("--no-color", action="store_true", help="plain output (also honoured: NO_COLOR, non-TTY output)")
    ap.add_argument("--no-banner", action="store_true", help="do not print the ASCII banner")
    ap.add_argument("--demo", action="store_true", help="preview the terminal style (no device needed) and exit")
    ap.add_argument("--version", action="version", version=f"{TOOL} {__version__}")
    return ap


def main(argv=None):
    if hasattr(signal, "SIGPIPE"):               # `routeroid ... | head` must not print a traceback
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.config:
        with open(args.config) as f:
            cfg = json.load(f)
        mapped = {k.replace("-", "_"): v for k, v in cfg.items()}
        if "package" in mapped:
            mapped["packages"] = mapped.pop("package") if isinstance(mapped["package"], list) else [mapped.pop("package")]
        ap.set_defaults(**mapped)
        args = ap.parse_args(argv)
    try:
        args.ports = parse_ports(args.ports)
    except ValueError as e:
        ap.error(str(e))
    _STATE["color"] = color_enabled(sys.stdout.isatty(), os.environ, args.no_color)
    _STATE["banner"] = not args.no_banner
    if args.demo:
        sys.exit(cmd_demo())
    args.cmd = args.cmd or "auto"
    args.packages = args.packages or []
    args.host = [h for h in (args.host or [])]
    if args.cmd in ("setup", "watch", "test") and not args.packages:
        ap.error("--package is required (repeatable) for this command; or run plain `routeroid` for the interactive picker")
    if run(["adb", "version"])[0] != 0:
        sys.exit("[!] adb was not found on PATH.")
    fn = {"auto": cmd_auto, "setup": cmd_setup, "status": cmd_status, "watch": cmd_watch, "test": cmd_test, "teardown": cmd_teardown}[args.cmd]
    rc = fn(args)
    sys.exit(rc if isinstance(rc, int) else 0)


if __name__ == "__main__":
    main()
