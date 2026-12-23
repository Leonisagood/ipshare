#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IPShare - Linux host (terminal server).

This is the host side of IPShare for a Linux PC or server. It runs in a
terminal window (no window with buttons) and does the same as the Windows
host tab:

  * makes a private WireGuard tunnel on UDP port 51820,
  * forwards the friend's internet traffic (NAT, so websites see this PC's IP),
  * serves the shared folder at http://10.77.0.1:8765/,
  * prints the invite for the friend's Windows IPShare app.

The friend uses IPShare.pyw on Windows as usual: tab "My friend's PC (join)",
paste the invite, press Connect.

Needs: Linux, root (sudo), WireGuard tools (wg and wg-quick), iproute2 (ip)
and iptables or nftables. Python 3.8+ standard library only.

Keys, settings and the saved invite live in /etc/ipshare (root only).
Tunnel file: /etc/wireguard/ipshare-host.conf (root only).

The helper functions (keys, invite text, UPnP, shared folder page) are copied
from IPShare.pyw on purpose, so this file works alone. Keep the two files in
step when you change the invite format or the shared folder page.
"""

import argparse
import base64
import http.server
import ipaddress
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

APP_NAME = "IPShare"
VERSION = "1.0"

# Same values as IPShare.pyw, so the Windows friend app works with this host.
HOST_ADDR = "10.77.0.1"
FRIEND_ADDR = "10.77.0.2"
TUNNEL_NET = "10.77.0.0/24"
WG_PORT = 51820
SHARE_PORT = 8765
SHARE_URL = "http://%s:%d/" % (HOST_ADDR, SHARE_PORT)
DNS_SERVERS = "1.1.1.1, 8.8.8.8"
UPNP_DESCRIPTION = "IPShare WireGuard"

INVITE_BEGIN = "-----BEGIN IPSHARE INVITE-----"
INVITE_END = "-----END IPSHARE INVITE-----"

IFACE = "ipshare-host"                 # WireGuard interface name on Linux
DATA_DIR = Path("/etc/ipshare")        # keys, settings and invite.txt (root only)
WG_DIR = Path("/etc/wireguard")        # ipshare-host.conf goes here

WG_INSTALL_HINT = (
    "WireGuard tools are not installed. Install them first:\n"
    "  Debian/Ubuntu:  sudo apt install wireguard\n"
    "  Fedora:         sudo dnf install wireguard-tools\n"
    "  Arch:           sudo pacman -S wireguard-tools\n"
    "Then start IPShare again with sudo."
)


class AppError(Exception):
    """An error whose message is safe and useful to show to the user."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def short(text, limit: int = 300) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def run_cmd(cmd, timeout: float = 60.0, input_text=None):
    """Run a program. Returns (rc, stdout, stderr)."""
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return 1, "", "timeout after %d seconds" % int(timeout)
    except OSError as exc:
        return 1, "", str(exc)
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


def tool_problems():
    """List of missing programs. Empty when the Linux host can run."""
    problems = []
    for tool, package in (("wg", "wireguard"), ("wg-quick", "wireguard"), ("ip", "iproute2")):
        if not have(tool):
            problems.append("'%s' was not found (package: %s)." % (tool, package))
    if not have("iptables") and not have("nft"):
        problems.append("Neither 'iptables' nor 'nft' was found (install iptables or nftables).")
    return problems


def fetch_text(url: str, timeout: float = 6.0, limit: int = 65536) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "IPShare/" + VERSION})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(limit).decode("utf-8", "replace")


def get_public_ip(timeout: float = 6.0) -> str:
    """Ask a few 'what is my IP' sites for the public IPv4 address in use."""
    problems = []
    for url in ("https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip"):
        try:
            text = fetch_text(url, timeout=timeout).strip().splitlines()[0].strip()
            addr = ipaddress.ip_address(text)
            if isinstance(addr, ipaddress.IPv4Address):
                return str(addr)
            problems.append("not an IPv4 address")
        except Exception as exc:  # noqa: BLE001 - report the last problem
            problems.append(short(exc, 80))
    raise AppError(
        "Could not find your public internet address. Check that this PC is online. (%s)"
        % (problems[-1] if problems else "no answer")
    )


def get_lan_ip() -> str:
    """Local IPv4 address of the adapter that reaches the internet (best effort)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return "unknown"
    finally:
        sock.close()


def human_bytes(value) -> str:
    try:
        number = float(value or 0)
    except (TypeError, ValueError):
        number = 0.0
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if number < 1024 or unit == "TB":
            if unit == "B":
                return "%d %s" % (number, unit)
            return "%.1f %s" % (number, unit)
        number /= 1024.0
    return "%d B" % number


# ---------------------------------------------------------------------------
# Keys and configuration text (same format as IPShare.pyw)
# ---------------------------------------------------------------------------

_P = 2 ** 255 - 19
_A24 = 121665
_BASEPOINT = bytes([9]) + bytes(31)


def _x25519(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """Curve25519 scalar multiplication (used to make WireGuard key pairs)."""
    k = bytearray(scalar_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k_int = int.from_bytes(k, "little")
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    p = _P
    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k_int >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % p
        aa = a * a % p
        b = (x_2 - z_2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = d * a % p
        cb = c * b % p
        x_3 = pow(da + cb, 2, p)
        z_3 = x_1 * pow(da - cb, 2, p) % p
        x_2 = aa * bb % p
        z_2 = e * (aa + _A24 * e) % p
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    return (x_2 * pow(z_2, p - 2, p) % p).to_bytes(32, "little")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def gen_keypair():
    """Return (private_key, public_key) as base64 strings, like 'wg genkey'."""
    private = secrets.token_bytes(32)
    public = _x25519(private, _BASEPOINT)
    return _b64(private), _b64(public)


def build_host_config(settings: dict) -> str:
    return "\n".join([
        "[Interface]",
        "PrivateKey = %s" % settings["host_priv"],
        "ListenPort = %d" % WG_PORT,
        "Address = %s/24" % HOST_ADDR,
        "",
        "[Peer]",
        "PublicKey = %s" % settings["friend_pub"],
        "PresharedKey = %s" % settings["psk"],
        "AllowedIPs = %s/32" % FRIEND_ADDR,
        "",
    ])


def build_friend_config(settings: dict, endpoint: str) -> str:
    return "\n".join([
        "[Interface]",
        "PrivateKey = %s" % settings["friend_priv"],
        "Address = %s/32" % FRIEND_ADDR,
        "DNS = %s" % DNS_SERVERS,
        "",
        "[Peer]",
        "PublicKey = %s" % settings["host_pub"],
        "PresharedKey = %s" % settings["psk"],
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "Endpoint = %s" % endpoint,
        "PersistentKeepalive = 25",
        "",
    ])


def build_invite(settings: dict, endpoint: str) -> str:
    return INVITE_BEGIN + "\n" + build_friend_config(settings, endpoint) + INVITE_END + "\n"


# ----- 4-digit join code ---------------------------------------------------
# Same meeting point and message format as IPShare.pyw. The code is only a
# meeting point: both PCs swap public keys on the free public ntfy.sh board.

CODE_SERVICE = "https://ntfy.sh"
CODE_TOPIC_PREFIX = "ipshare-code-"
CODE_LIFETIME = 600        # A code works for 10 minutes.
USER_AGENT = "IPShare/" + VERSION


def make_join_code() -> str:
    """Return a random 4-digit code (1000..9999) for a friend to type in."""
    return str(1000 + secrets.randbelow(9000))


def normalize_code(text) -> str:
    cleaned = re.sub(r"\s+", "", str(text or ""))
    if len(cleaned) == 4 and cleaned.isdigit():
        return cleaned
    return ""


def code_topic(code: str) -> str:
    return CODE_TOPIC_PREFIX + str(code)


def code_publish(code: str, payload: dict) -> None:
    url = CODE_SERVICE + "/" + urllib.parse.quote(code_topic(code))
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"User-Agent": USER_AGENT, "Content-Type": "text/plain; charset=utf-8"},
    )
    with urllib.request.urlopen(request, timeout=8.0) as response:
        response.read(4096)


def code_messages(code: str):
    """Return the IPShare messages on a code's meeting topic, oldest first."""
    url = CODE_SERVICE + "/" + urllib.parse.quote(code_topic(code)) + "/json?poll=1"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=8.0) as response:
        raw = response.read(131072).decode("utf-8", "replace")
    messages = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict) or item.get("event") != "message":
            continue
        body = item.get("message")
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except ValueError:
                continue
        if isinstance(body, dict) and body.get("app") == "ipshare":
            messages.append(body)
    return messages


def is_wg_key(value) -> bool:
    """True for a WireGuard key: 32 bytes written as 44 base64 characters."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", value):
        return False
    try:
        return len(base64.b64decode(value)) == 32
    except Exception:
        return False


def new_host_code(settings: dict, public_ip: str):
    """Make a new 4-digit code and announce the host on the meeting board."""
    code = make_join_code()
    session = secrets.token_hex(6)
    code_publish(code, {
        "app": "ipshare",
        "code": code,
        "kind": "host",
        "session": session,
        "host_pub": settings.get("host_pub", ""),
        "endpoint": "%s:%d" % (public_ip, WG_PORT),
        "psk": settings.get("psk", ""),
    })
    return code, session


def allow_friend_by_code(settings: dict, code: str, session: str, friend_pub: str) -> None:
    """Use the public key from a code join request as the friend's tunnel key."""
    settings["friend_pub"] = friend_pub
    settings["friend_priv"] = ""
    save_settings(settings)
    path = write_host_conf(settings)
    wg_reload(path)
    code_publish(code, {
        "app": "ipshare",
        "code": code,
        "kind": "allow",
        "session": session,
        "friend_pub": friend_pub,
        "host_pub": settings.get("host_pub", ""),
    })


def deny_friend_by_code(code: str, session: str, friend_pub: str) -> None:
    try:
        code_publish(
            code,
            {"app": "ipshare", "code": code, "kind": "deny", "session": session, "friend_pub": friend_pub},
        )
    except Exception:
        pass


def ensure_keys(settings: dict) -> bool:
    """Make missing host/friend keys and the shared secret. Returns True when changed."""
    changed = False
    if not settings.get("host_priv") or not settings.get("host_pub"):
        priv, pub = gen_keypair()
        settings["host_priv"], settings["host_pub"] = priv, pub
        changed = True
    if not settings.get("friend_priv") or not settings.get("friend_pub"):
        priv, pub = gen_keypair()
        settings["friend_priv"], settings["friend_pub"] = priv, pub
        changed = True
    if not settings.get("psk"):
        settings["psk"] = _b64(secrets.token_bytes(32))
        changed = True
    return changed


# ---------------------------------------------------------------------------
# Files: settings, invite and the WireGuard config (root only)
# ---------------------------------------------------------------------------

def data_dir() -> Path:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass
    return DATA_DIR


def load_settings() -> dict:
    path = data_dir() / "settings.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def save_settings(data: dict) -> None:
    path = data_dir() / "settings.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def save_invite(invite: str) -> Path:
    path = data_dir() / "invite.txt"
    path.write_text(invite, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def conf_path() -> Path:
    return WG_DIR / (IFACE + ".conf")


def write_host_conf(settings: dict) -> Path:
    WG_DIR.mkdir(parents=True, exist_ok=True)
    path = conf_path()
    path.write_text(build_host_config(settings), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def rotate_invite(settings: dict, public_ip: str) -> str:
    """Make a new friend key and shared secret. The old invite stops working."""
    priv, pub = gen_keypair()
    settings["friend_priv"], settings["friend_pub"] = priv, pub
    settings["psk"] = _b64(secrets.token_bytes(32))
    save_settings(settings)
    path = write_host_conf(settings)
    wg_reload(path)
    invite = build_invite(settings, "%s:%d" % (public_ip, WG_PORT))
    save_invite(invite)
    return invite


# ---------------------------------------------------------------------------
# WireGuard (wg-quick) and network settings
# ---------------------------------------------------------------------------

def wg_up(path: Path) -> None:
    """Start the tunnel with wg-quick and wait until 10.77.0.1 is on the interface."""
    if run_cmd(["ip", "link", "show", "dev", IFACE], timeout=10)[0] == 0:
        run_cmd(["wg-quick", "down", str(path)], timeout=30)
    rc, out, err = run_cmd(["wg-quick", "up", str(path)], timeout=60)
    if rc != 0:
        raise AppError("Could not start the tunnel (wg-quick up failed): %s" % short(err or out, 300))
    deadline = time.time() + 10.0
    while time.time() < deadline:
        rc, out, _err = run_cmd(["ip", "-4", "addr", "show", "dev", IFACE], timeout=10)
        if rc == 0 and (HOST_ADDR + "/") in out:
            return
        time.sleep(0.3)
    run_cmd(["wg-quick", "down", str(path)], timeout=30)
    raise AppError("The tunnel started, but address %s did not appear on %s." % (HOST_ADDR, IFACE))


def wg_down(path: Path) -> None:
    if run_cmd(["ip", "link", "show", "dev", IFACE], timeout=10)[0] == 0:
        run_cmd(["wg-quick", "down", str(path)], timeout=30)


def wg_reload(path: Path) -> None:
    """Apply a changed peer (new invite) without a full restart; restart when that fails."""
    rc, stripped, _err = run_cmd(["wg-quick", "strip", str(path)], timeout=20)
    if rc == 0 and stripped.strip():
        tmp = data_dir() / ".syncconf.tmp"
        try:
            tmp.write_text(stripped + "\n", encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            rc2, _out2, _err2 = run_cmd(["wg", "syncconf", IFACE, str(tmp)], timeout=30)
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass
        if rc2 == 0:
            return
    wg_down(path)
    wg_up(path)


def detect_wan_iface() -> str:
    """Name of the network card that connects this PC to the internet."""
    rc, out, err = run_cmd(["ip", "-4", "route", "show", "default"], timeout=10)
    if rc != 0:
        raise AppError("Could not read the default route (ip route): %s" % short(err or out, 200))
    for line in out.splitlines():
        parts = line.split()
        if "dev" in parts:
            index = parts.index("dev")
            if index + 1 < len(parts):
                return parts[index + 1]
    raise AppError("Could not find the network card that connects this PC to the internet.")


def read_ip_forward() -> str:
    try:
        return Path("/proc/sys/net/ipv4/ip_forward").read_text(encoding="ascii").strip()
    except OSError:
        return ""


def enable_ip_forward() -> None:
    """Turn on net.ipv4.ip_forward (needed to pass the friend's traffic on)."""
    if read_ip_forward() == "1":
        return
    rc, _out, _err = run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=1"], timeout=10)
    if rc == 0 and read_ip_forward() in ("1", ""):
        return
    try:
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n", encoding="ascii")
    except OSError as exc:
        raise AppError(
            "Could not turn on IPv4 forwarding. Try: sudo sysctl -w net.ipv4.ip_forward=1 (%s)" % short(exc, 120)
        )
    if read_ip_forward() != "1":
        raise AppError("Could not turn on IPv4 forwarding (net.ipv4.ip_forward must be 1).")


class Nat:
    """Internet sharing for the tunnel: firewall accept rules plus masquerade (NAT)."""

    def __init__(self):
        self.method = None
        self.wan = None
        self.rules = []  # iptables rules: [table, action, rest...]

    def up(self, wan: str) -> None:
        self.wan = wan
        enable_ip_forward()
        if have("iptables"):
            self.method = "iptables"
            rules = [
                ["filter", "-I", "INPUT", "-i", IFACE, "-p", "udp", "--dport", str(WG_PORT), "-j", "ACCEPT"],
                ["filter", "-I", "INPUT", "-i", IFACE, "-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT"],
                ["filter", "-I", "INPUT", "-i", IFACE, "-p", "tcp", "--dport", str(SHARE_PORT), "-j", "ACCEPT"],
                ["filter", "-I", "FORWARD", "-i", IFACE, "-o", wan, "-j", "ACCEPT"],
                ["filter", "-I", "FORWARD", "-i", wan, "-o", IFACE,
                 "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                ["nat", "-A", "POSTROUTING", "-s", TUNNEL_NET, "-o", wan, "-j", "MASQUERADE"],
            ]
            for rule in rules:
                rc, out, err = run_cmd(["iptables", "-t"] + rule, timeout=15)
                if rc != 0:
                    raise AppError("iptables failed (%s): %s" % (" ".join(rule), short(err or out, 200)))
                self.rules.append(rule)
            return
        if have("nft"):
            self.method = "nft"
            iface_q = '"%s"' % IFACE
            wan_q = '"%s"' % wan
            commands = [
                ["add", "table", "ip", "ipshare"],
                ["add", "chain", "ip", "ipshare", "input",
                 "{ type filter hook input priority -10; policy accept; }"],
                ["add", "chain", "ip", "ipshare", "forward",
                 "{ type filter hook forward priority -10; policy accept; }"],
                ["add", "chain", "ip", "ipshare", "postrouting",
                 "{ type nat hook postrouting priority srcnat; policy accept; }"],
                ["add", "rule", "ip", "ipshare", "input", "iifname", iface_q,
                 "udp", "dport", str(WG_PORT), "accept"],
                ["add", "rule", "ip", "ipshare", "input", "iifname", iface_q,
                 "icmp", "type", "echo-request", "accept"],
                ["add", "rule", "ip", "ipshare", "input", "iifname", iface_q,
                 "tcp", "dport", str(SHARE_PORT), "accept"],
                ["add", "rule", "ip", "ipshare", "forward", "iifname", iface_q,
                 "oifname", wan_q, "accept"],
                ["add", "rule", "ip", "ipshare", "forward", "iifname", wan_q,
                 "oifname", iface_q, "ct", "state", "established,related", "accept"],
                ["add", "rule", "ip", "ipshare", "postrouting", "ip", "saddr", TUNNEL_NET,
                 "oifname", wan_q, "masquerade"],
            ]
            for command in commands:
                rc, out, err = run_cmd(["nft"] + command, timeout=15)
                if rc != 0:
                    raise AppError("nft failed (%s): %s" % (" ".join(command), short(err or out, 200)))
            return
        raise AppError("Neither iptables nor nft (firewall tools) is installed. Install one of them and try again.")

    def down(self) -> None:
        if self.method == "iptables":
            for rule in reversed(self.rules):
                run_cmd(["iptables", "-t", rule[0], "-D"] + rule[2:], timeout=15)
            self.rules = []
        elif self.method == "nft":
            run_cmd(["nft", "delete", "table", "ip", "ipshare"], timeout=15)
        self.method = None


# ---------------------------------------------------------------------------
# UPnP: ask the router to open the WireGuard port (best effort)
# ---------------------------------------------------------------------------

def _upnp_discover(timeout: float = 2.5):
    message = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    ).encode("ascii")
    locations = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(0.4)
    try:
        for _ in range(2):
            try:
                sock.sendto(message, ("239.255.255.250", 1900))
            except OSError:
                break
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, _addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", "replace")
            match = re.search(r"(?im)^location:\s*(\S+)", text)
            if match and match.group(1) not in locations:
                locations.append(match.group(1))
    finally:
        sock.close()
    return locations


def _xml_local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _upnp_services(description_xml: str, base_url: str):
    services = []
    root = ET.fromstring(description_xml)
    for node in root.iter():
        if _xml_local(node.tag) != "service":
            continue
        service_type = control_url = None
        for child in node:
            name = _xml_local(child.tag)
            if name == "servicetype":
                service_type = (child.text or "").strip()
            elif name == "controlurl":
                control_url = (child.text or "").strip()
        if service_type and control_url:
            services.append((service_type, urllib.parse.urljoin(base_url, control_url)))
    return services


def _soap_call(service_type: str, control_url: str, action: str, args, timeout: float = 4.0) -> str:
    inner = "".join("<%s>%s</%s>" % (key, xml_escape(str(value)), key) for key, value in args)
    envelope = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        '<s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>'
        % (action, service_type, inner, action)
    )
    req = urllib.request.Request(
        control_url,
        data=envelope.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": '"%s#%s"' % (service_type, action),
            "User-Agent": "IPShare/" + VERSION,
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(65536).decode("utf-8", "replace")


def _soap_error_text(exc) -> str:
    body = ""
    try:
        if hasattr(exc, "read"):
            body = exc.read().decode("utf-8", "replace")
    except Exception:
        body = ""
    match = re.search(r"<errorDescription>([^<]+)</errorDescription>", body)
    if match:
        return match.group(1).strip()
    return short(exc, 120) or exc.__class__.__name__


def upnp_add_port_mapping(port: int, internal_ip: str, timeout: float = 2.5):
    """Ask the router (UPnP) to forward UDP <port> to internal_ip.

    Returns (ok, message, external_ip_or_None).
    """
    try:
        locations = _upnp_discover(timeout)
    except Exception as exc:
        return False, "Router search (UPnP) failed: %s" % short(exc), None
    if not locations:
        return False, "No router with automatic port setup (UPnP) was found.", None
    last_error = "no compatible WAN connection service"
    for location in locations:
        try:
            description = fetch_text(location, timeout=4.0, limit=524288)
            services = _upnp_services(description, location)
        except Exception as exc:
            last_error = short(exc, 100)
            continue
        for service_type, control_url in services:
            if "WANIPConnection" not in service_type and "WANPPPConnection" not in service_type:
                continue
            try:
                _soap_call(service_type, control_url, "AddPortMapping", [
                    ("NewRemoteHost", ""),
                    ("NewExternalPort", str(port)),
                    ("NewProtocol", "UDP"),
                    ("NewInternalPort", str(port)),
                    ("NewInternalClient", internal_ip),
                    ("NewEnabled", "1"),
                    ("NewPortMappingDescription", UPNP_DESCRIPTION),
                    ("NewLeaseDuration", "0"),
                ])
            except Exception as exc:
                last_error = _soap_error_text(exc)
                continue
            external_ip = None
            try:
                answer = _soap_call(service_type, control_url, "GetExternalIPAddress", [])
                match = re.search(r"<NewExternalIPAddress>([^<]+)</NewExternalIPAddress>", answer)
                if match:
                    external_ip = match.group(1).strip()
            except Exception:
                pass
            return True, "Your router opened UDP port %d automatically (sent to %s)." % (port, internal_ip), external_ip
    return False, "Router port setup failed: %s" % short(last_error), None


# ---------------------------------------------------------------------------
# Shared folder web server (same page and paths as IPShare.pyw)
# ---------------------------------------------------------------------------

SHARE_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>IPShare - Shared folder</title>
<style>
  :root{color-scheme:dark}
  *{box-sizing:border-box}
  body{margin:0;background:#0f172a;color:#e2e8f0;font-family:system-ui,"Segoe UI",Arial,sans-serif}
  main{max-width:860px;margin:0 auto;padding:28px 18px 60px}
  h1{font-size:22px;margin:0 0 4px}
  p.sub{margin:0 0 22px;color:#94a3b8;font-size:14px}
  .card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:16px;margin-bottom:18px}
  #drop{border:2px dashed #475569;border-radius:10px;padding:26px;text-align:center;color:#cbd5e1;cursor:pointer}
  #drop.over{border-color:#38bdf8;background:#0c4a6e33}
  button{background:#0ea5e9;color:#04202e;border:0;border-radius:8px;padding:9px 16px;font-weight:600;cursor:pointer;font-size:14px}
  table{width:100%;border-collapse:collapse;font-size:14px}
  td{padding:9px 6px;border-bottom:1px solid #334155}
  td.size{color:#94a3b8;white-space:nowrap;width:100px;text-align:right}
  a{color:#7dd3fc;text-decoration:none;word-break:break-all}
  a:hover{text-decoration:underline}
  .bar{height:6px;background:#334155;border-radius:3px;margin-top:6px;overflow:hidden}
  .bar>i{display:block;height:100%;width:0;background:#38bdf8;transition:width .15s}
  #up{font-size:13px;color:#cbd5e1}
  #up>div{margin-top:10px}
  .empty{color:#94a3b8}
</style></head>
<body><main>
<h1>Shared folder</h1>
<p class="sub">These files sit on your friend's PC. Download them here, or upload files to the same folder.</p>
<div class="card">
  <div id="drop">Drop files here, or <button id="pick" type="button">Choose files</button></div>
  <input id="file" type="file" multiple hidden>
  <div id="up"></div>
</div>
<div class="card"><table><tbody id="list"><tr><td class="empty">Loading...</td></tr></tbody></table></div>
</main>
<script>
var listEl = document.getElementById('list');
var lastJson = '';
function human(n){
  if(n < 1024) return n + ' B';
  var u = ['KB','MB','GB','TB'], i = -1;
  do { n /= 1024; i++; } while(n >= 1024 && i < u.length - 1);
  return n.toFixed(n < 10 ? 1 : 0) + ' ' + u[i];
}
function refresh(){
  fetch('/api/list', {cache:'no-store'}).then(function(r){ return r.json(); }).then(function(files){
    var json = JSON.stringify(files);
    if(json === lastJson) return;
    lastJson = json;
    listEl.innerHTML = '';
    if(!files.length){
      listEl.innerHTML = '<tr><td class="empty">No files yet. Upload one above.</td></tr>';
      return;
    }
    files.forEach(function(f){
      var tr = document.createElement('tr');
      var td1 = document.createElement('td');
      var a = document.createElement('a');
      a.href = '/file?name=' + encodeURIComponent(f.name);
      a.textContent = f.name;
      a.setAttribute('download', f.name);
      td1.appendChild(a);
      var td2 = document.createElement('td');
      td2.className = 'size';
      td2.textContent = human(f.size);
      tr.appendChild(td1); tr.appendChild(td2); listEl.appendChild(tr);
    });
  }).catch(function(){
    if(lastJson !== 'ERR'){
      lastJson = 'ERR';
      listEl.innerHTML = '<tr><td class="empty">Could not load the list. Is the host still sharing?</td></tr>';
    }
  });
}
function uploadOne(file){
  return new Promise(function(resolve){
    var box = document.getElementById('up');
    var row = document.createElement('div');
    var label = document.createElement('div');
    label.textContent = 'Uploading ' + file.name + ' ...';
    var bar = document.createElement('div'); bar.className = 'bar';
    var fill = document.createElement('i'); bar.appendChild(fill);
    row.appendChild(label); row.appendChild(bar); box.appendChild(row);
    var xhr = new XMLHttpRequest();
    xhr.open('POST', '/upload?name=' + encodeURIComponent(file.name));
    xhr.upload.onprogress = function(e){
      if(e.lengthComputable) fill.style.width = (100 * e.loaded / e.total).toFixed(1) + '%';
    };
    xhr.onload = function(){
      if(xhr.status === 200){ fill.style.width = '100%'; label.textContent = 'Sent: ' + file.name; }
      else { label.textContent = 'Failed (' + xhr.status + '): ' + file.name; fill.style.background = '#f87171'; }
      resolve();
    };
    xhr.onerror = function(){
      label.textContent = 'Failed: ' + file.name; fill.style.background = '#f87171'; resolve();
    };
    xhr.send(file);
  });
}
function uploadFiles(files){
  var chain = Promise.resolve();
  files.forEach(function(f){ chain = chain.then(function(){ return uploadOne(f); }); });
  chain.then(function(){ lastJson = ''; refresh(); });
}
var drop = document.getElementById('drop');
var input = document.getElementById('file');
document.getElementById('pick').addEventListener('click', function(e){ e.stopPropagation(); input.click(); });
drop.addEventListener('click', function(){ input.click(); });
input.addEventListener('change', function(){
  if(input.files.length){ uploadFiles(Array.prototype.slice.call(input.files)); input.value = ''; }
});
['dragenter','dragover'].forEach(function(ev){
  drop.addEventListener(ev, function(e){ e.preventDefault(); drop.classList.add('over'); });
});
['dragleave','drop'].forEach(function(ev){
  drop.addEventListener(ev, function(e){ e.preventDefault(); drop.classList.remove('over'); });
});
drop.addEventListener('drop', function(e){
  if(e.dataTransfer && e.dataTransfer.files.length) uploadFiles(Array.prototype.slice.call(e.dataTransfer.files));
});
refresh();
setInterval(refresh, 5000);
</script></body></html>
"""

TMP_PREFIX = ".ipshare-tmp-"


def safe_filename(name: str) -> str:
    name = (name or "").replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch >= " " and ch not in '<>:"|?*')
    name = name.strip().rstrip(". ")
    if not name:
        name = "file"
    if len(name) > 150:
        stem, dot, ext = name.rpartition(".")
        if dot and ext and len(ext) <= 12:
            name = stem[: 150 - len(ext) - 1] + "." + ext
        else:
            name = name[:150]
    return name


def unique_path(folder: Path, name: str) -> Path:
    target = folder / name
    if not target.exists():
        return target
    stem, ext = os.path.splitext(name)
    for index in range(1, 10000):
        candidate = folder / ("%s (%d)%s" % (stem, index, ext))
        if not candidate.exists():
            return candidate
    return folder / ("%s (%s)%s" % (stem, secrets.token_hex(3), ext))


class ShareHandler(http.server.BaseHTTPRequestHandler):
    server_version = "IPShare/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the terminal quiet
        return

    def _send_bytes(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _send_json(self, code: int, obj) -> None:
        self._send_bytes(code, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

    def _send_text(self, code: int, text: str) -> None:
        self._send_bytes(code, text.encode("utf-8"), "text/plain; charset=utf-8")

    def do_GET(self):  # noqa: N802 - name required by BaseHTTPRequestHandler
        url = urllib.parse.urlsplit(self.path)
        folder: Path = self.server.share_dir  # type: ignore[attr-defined]
        if url.path in ("/", "/index.html"):
            self._send_bytes(200, SHARE_PAGE.encode("utf-8"), "text/html; charset=utf-8")
            return
        if url.path == "/api/list":
            items = []
            try:
                for entry in os.scandir(folder):
                    if entry.name.startswith(TMP_PREFIX):
                        continue
                    try:
                        if not entry.is_file():
                            continue
                        stat = entry.stat()
                    except OSError:
                        continue
                    items.append({"name": entry.name, "size": stat.st_size, "mtime": stat.st_mtime})
            except OSError:
                pass
            items.sort(key=lambda item: (-item["mtime"], item["name"].lower()))
            self._send_json(200, [{"name": i["name"], "size": i["size"]} for i in items])
            return
        if url.path == "/file":
            query = urllib.parse.parse_qs(url.query)
            name = query.get("name", [""])[0]
            path = None
            if name and "/" not in name and "\\" not in name and name not in (".", ".."):
                candidate = folder / name
                try:
                    if candidate.is_file() and candidate.resolve().parent == folder.resolve():
                        path = candidate
                except OSError:
                    path = None
            if path is None:
                self._send_text(404, "File not found.")
                return
            try:
                size = path.stat().st_size
                handle = open(path, "rb")
            except OSError:
                self._send_text(404, "File not found.")
                return
            with handle:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header(
                    "Content-Disposition",
                    "attachment; filename=\"download\"; filename*=UTF-8''" + urllib.parse.quote(name),
                )
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                try:
                    while True:
                        chunk = handle.read(256 * 1024)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                except OSError:
                    pass  # download stopped by the browser
            return
        self._send_text(404, "Not found.")

    def do_POST(self):  # noqa: N802 - name required by BaseHTTPRequestHandler
        url = urllib.parse.urlsplit(self.path)
        folder: Path = self.server.share_dir  # type: ignore[attr-defined]
        if url.path != "/upload":
            self._send_text(404, "Not found.")
            return
        query = urllib.parse.parse_qs(url.query)
        name = safe_filename(query.get("name", ["upload.bin"])[0])
        try:
            length = int(self.headers.get("Content-Length", ""))
            if length < 0:
                raise ValueError
        except (TypeError, ValueError):
            self.close_connection = True
            self._send_text(411, "Length required.")
            return
        temp = folder / (TMP_PREFIX + secrets.token_hex(8))
        target = None
        try:
            with open(temp, "wb") as handle:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(256 * 1024, remaining))
                    if not chunk:
                        break
                    handle.write(chunk)
                    remaining -= len(chunk)
            if remaining != 0:
                raise ConnectionError("the upload stopped early")
            target = unique_path(folder, name)
            os.replace(temp, target)
        except Exception as exc:  # noqa: BLE001 - report upload failure to browser
            try:
                temp.unlink()
            except OSError:
                pass
            self.close_connection = True
            self._send_text(500, "Upload failed: %s" % exc)
            return
        self._send_json(200, {"ok": True, "name": target.name})


class ShareServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, folder):
        self.share_dir = Path(folder)
        super().__init__(address, ShareHandler)


# ---------------------------------------------------------------------------
# Tunnel status and terminal output
# ---------------------------------------------------------------------------

def read_friend_status(settings: dict) -> dict:
    """Friend tunnel state from 'wg show': last handshake age and traffic."""
    status = {"connected": False, "age": None, "rx": None, "tx": None, "error": ""}
    rc, out, err = run_cmd(["wg", "show", IFACE, "latest-handshakes"], timeout=5)
    if rc != 0:
        status["error"] = short(err or out, 120) or "wg show failed"
        return status
    pub = settings.get("friend_pub", "")
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == pub:
            try:
                stamp = int(parts[1])
            except ValueError:
                stamp = 0
            if stamp > 0:
                age = max(0, int(time.time() - stamp))
                status["age"] = age
                status["connected"] = age <= 180
    rc, out, _err = run_cmd(["wg", "show", IFACE, "transfer"], timeout=5)
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == pub:
                try:
                    status["rx"], status["tx"] = int(parts[1]), int(parts[2])
                except ValueError:
                    pass
    return status


def format_status(status: dict) -> str:
    if not status:
        return "Friend: no status."
    if status.get("error"):
        return "Friend: cannot read the tunnel status (%s)" % status["error"]
    if status.get("age") is None:
        return "Friend: not connected yet. Send the invite and wait for your friend to press Connect."
    if status.get("connected"):
        text = "Friend: connected (last handshake %d s ago)" % status["age"]
    else:
        text = "Friend: no answer for %d s (offline, or your friend's app is reconnecting)" % status["age"]
    if status.get("rx") is not None:
        text += "; received %s, sent %s" % (human_bytes(status["rx"]), human_bytes(status["tx"]))
    return text


def show_invite(invite: str, path: Path) -> None:
    print("-" * 70)
    print(invite.rstrip("\n"))
    print("-" * 70)
    print("Saved in: %s" % path)
    print('On your friend\'s Windows PC: open IPShare, tab "My friend\'s PC (join)", paste this')
    print('invite and press Connect. Then press "Check my visible IP": it must show your public IP.')


def cleanup_host(server, nat, path: Path, wg_started: bool) -> None:
    if server is not None:
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
    try:
        nat.down()
    except Exception:
        pass
    if wg_started:
        try:
            wg_down(path)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Check mode
# ---------------------------------------------------------------------------

def check_main() -> int:
    print("IPShare Linux host - check")
    ok = True
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print("  root rights: YES")
    else:
        print("  root rights: NO - start the server with sudo")
        ok = False
    for tool in ("wg", "wg-quick", "ip", "iptables", "nft"):
        found = shutil.which(tool)
        print("  %-9s %s" % (tool + ":", found or "not found"))
    problems = tool_problems()
    if problems:
        ok = False
        print("Missing:")
        for problem in problems:
            print("  - " + problem)
        print(WG_INSTALL_HINT)
    else:
        print("All needed programs were found.")
    if sys.version_info < (3, 8):
        print("Python 3.8 or newer is needed.")
        ok = False
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# Main server
# ---------------------------------------------------------------------------

def run_server(folder: Path, use_nat: bool = True, use_upnp: bool = True) -> int:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("IPShare needs administrator (root) rights to set up the tunnel and internet sharing.")
        print("Start it like this:  sudo python3 %s" % sys.argv[0])
        return 1
    problems = tool_problems()
    if problems:
        for problem in problems:
            print("  - " + problem)
        print(WG_INSTALL_HINT)
        return 1

    print("IPShare Linux host (terminal server)")
    print("=" * 37)

    folder = Path(folder).expanduser()
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print("ERROR: could not make the shared folder %s (%s)" % (folder, short(exc, 120)))
        return 1

    settings = load_settings()
    if ensure_keys(settings):
        save_settings(settings)

    public_ip = ""
    invite = ""
    invite_path = data_dir() / "invite.txt"
    path = conf_path()
    nat = Nat()
    server = None
    wg_started = False
    code = ""
    code_session = ""
    code_until = 0.0
    code_seen = set()
    pending_join = ""

    try:
        print("[1/6] Finding your public internet address ...")
        public_ip = get_public_ip()

        print("[2/6] Making the tunnel settings ...")
        path = write_host_conf(settings)
        wg_up(path)
        wg_started = True

        print("[3/6] Turning on internet sharing for your friend ...")
        if use_nat:
            wan = detect_wan_iface()
            nat.up(wan)
            print("      Internet sharing is ON (network card: %s)." % wan)
        else:
            print("      Skipped (--no-nat). Make sure this PC forwards %s by itself." % TUNNEL_NET)

        print("[4/6] Starting the shared folder page ...")
        try:
            server = ShareServer((HOST_ADDR, SHARE_PORT), folder)
        except OSError as exc:
            raise AppError(
                "Could not start the shared folder page on %s (%s). Is another copy running?"
                % (SHARE_URL, short(exc, 100))
            )
        threading.Thread(target=server.serve_forever, name="ipshare-files", daemon=True).start()

        invite = build_invite(settings, "%s:%d" % (public_ip, WG_PORT))
        invite_path = save_invite(invite)

        print("[5/6] Asking your router to open UDP port %d automatically (UPnP) ..." % WG_PORT)
        if use_upnp:
            lan_ip = get_lan_ip()
            upnp_ok, upnp_message, router_external_ip = upnp_add_port_mapping(WG_PORT, lan_ip)
            print("      " + upnp_message)
            if upnp_ok:
                if router_external_ip and router_external_ip != public_ip:
                    print(
                        "      Note: your router reports WAN IP %s, but the internet sees %s. Your provider may use"
                        % (router_external_ip, public_ip)
                    )
                    print("      a shared address (CGNAT). If your friend cannot connect, this is the likely reason.")
            else:
                print(
                    "      If your friend cannot connect: open UDP port %d on your router (port forwarding) and"
                    % WG_PORT
                )
                print("      send it to this PC's local IP %s, or turn on UPnP in the router settings." % lan_ip)
        else:
            print("      Skipped (--no-upnp). Open UDP port %d on your router yourself." % WG_PORT)

        print("[6/6] Sharing is ON")
        print("")
        print("Public IP: %s     WireGuard port: %d UDP" % (public_ip, WG_PORT))
        print("Shared folder: %s" % folder)
        print("Friend link: %s (open it in a browser after connecting)" % SHARE_URL)
        print("")
        show_invite(invite, invite_path)
        print("")
        print("Commands: i = show invite, n = new invite, c = new 4-digit code, a = allow friend, s = status, q = stop")
        print("Keep this terminal open while your friend is connected. Ctrl+C also stops sharing.")
        print("")
        try:
            code, code_session = new_host_code(settings, public_ip)
            code_until = time.time() + CODE_LIFETIME
            code_seen = set()
            print("=" * 70)
            print("  4-digit code for your friend:  %s" % code)
            print("  Your friend types this code in IPShare (Windows) and presses 'Join with code'.")
            print("  You then type a and press Enter here to allow them. Works once, for 10 minutes.")
            print("=" * 70)
        except Exception as exc:  # noqa: BLE001 - the invite still works without a code
            code = ""
            print("Could not make a 4-digit code (the meeting point did not answer: %s)." % short(exc, 120))
            print("Your friend can still use the invite. Type c to try a code again.")
        print("")
        print(format_status(read_friend_status(settings)), flush=True)
    except AppError as exc:
        print("ERROR: %s" % exc)
        cleanup_host(server, nat, path, wg_started)
        return 1
    except Exception as exc:  # noqa: BLE001 - show a clear message and clean up
        print("Unexpected error: %s" % short(exc, 200))
        cleanup_host(server, nat, path, wg_started)
        return 1

    stop = {"flag": False}

    def _handle_signal(signum, frame):
        stop["flag"] = True

    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (OSError, ValueError):
                pass

    last_line = format_status(read_friend_status(settings))
    last_print = time.time()
    next_poll = last_print + 5.0
    next_code_poll = 0.0
    use_stdin = bool(getattr(sys.stdin, "isatty", lambda: False)())
    try:
        while not stop["flag"]:
            now = time.time()
            if code and now >= code_until:
                print("The 4-digit code %s has expired. Type c for a new code." % code, flush=True)
                code = ""
                code_session = ""
                pending_join = ""
            if code and now >= next_code_poll:
                next_code_poll = now + 6.0
                try:
                    for message in code_messages(code):
                        if message.get("kind") != "join" or message.get("session") != code_session:
                            continue
                        friend_pub = message.get("friend_pub")
                        if not is_wg_key(friend_pub) or friend_pub == settings.get("friend_pub"):
                            continue
                        if friend_pub in code_seen or friend_pub == pending_join:
                            continue
                        code_seen.add(friend_pub)
                        pending_join = friend_pub
                        print("", flush=True)
                        print("Code %s: a friend wants to connect through your PC." % code)
                        print("Type a and press Enter to allow (only if you expect your friend).", flush=True)
                except Exception:
                    pass
            if now >= next_poll:
                line = format_status(read_friend_status(settings))
                if line != last_line or now - last_print >= 30.0:
                    print(line, flush=True)
                    last_line = line
                    last_print = now
                next_poll = now + 5.0
            wait = 0.5
            if use_stdin:
                try:
                    ready, _, _ = select.select([sys.stdin], [], [], wait)
                except (OSError, ValueError):
                    ready = []
                    use_stdin = False
                if ready:
                    line_in = sys.stdin.readline()
                    if line_in == "":
                        use_stdin = False
                        continue
                    cmd = line_in.strip().lower()
                    if cmd in ("q", "quit", "exit", "stop"):
                        break
                    if cmd in ("i", "invite"):
                        if invite:
                            show_invite(invite, invite_path)
                        else:
                            print(
                                "The invite was used for a code join. Type n for a new invite, or c for a new code.",
                                flush=True,
                            )
                    elif cmd in ("n", "new"):
                        try:
                            invite = rotate_invite(settings, public_ip)
                            invite_path = data_dir() / "invite.txt"
                        except Exception as exc:  # noqa: BLE001 - keep sharing on the old invite
                            print("ERROR: could not make a new invite: %s" % short(exc, 200), flush=True)
                            continue
                        code = ""
                        code_session = ""
                        pending_join = ""
                        print("New invite made. The old invite no longer works. Send the new invite to your friend.")
                        show_invite(invite, invite_path)
                        print("The old 4-digit code also stopped working. Type c for a new code.")
                    elif cmd in ("c", "code"):
                        try:
                            code, code_session = new_host_code(settings, public_ip)
                            code_until = time.time() + CODE_LIFETIME
                            code_seen = set()
                            pending_join = ""
                            print("")
                            print("=" * 70)
                            print("  4-digit code for your friend:  %s" % code)
                            print("  Your friend types this code in IPShare (Windows) and presses 'Join with code'.")
                            print("  You then type a and press Enter here to allow them. Works once, for 10 minutes.")
                            print("=" * 70, flush=True)
                        except Exception as exc:  # noqa: BLE001 - keep sharing as it is
                            print("ERROR: could not make a 4-digit code: %s" % short(exc, 200), flush=True)
                    elif cmd in ("a", "allow"):
                        if not pending_join:
                            print("No friend is waiting to join. Give your friend the 4-digit code first.", flush=True)
                            continue
                        friend_pub = pending_join
                        join_session = code_session
                        join_code = code
                        pending_join = ""
                        try:
                            allow_friend_by_code(settings, join_code, join_session, friend_pub)
                        except Exception as exc:  # noqa: BLE001 - keep sharing on the old peer
                            print("ERROR: could not allow your friend: %s" % short(exc, 200), flush=True)
                            pending_join = friend_pub
                            print("Type a to try again.", flush=True)
                            continue
                        invite = ""
                        code = ""
                        code_session = ""
                        print(
                            "Your friend was allowed. They connect in a few seconds. The old invite stopped working.",
                            flush=True,
                        )
                        print("Type c for a new code, or n for a new invite.", flush=True)
                    elif cmd in ("s", "status"):
                        print(format_status(read_friend_status(settings)), flush=True)
                    elif cmd:
                        print(
                            "Unknown command. Use i (invite), n (new invite), c (new code), a (allow friend), "
                            "s (status) or q (stop).",
                            flush=True,
                        )
            else:
                time.sleep(wait)
    finally:
        cleanup_host(server, nat, path, wg_started)
    print("Sharing is OFF. The tunnel is closed.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="ipshare_linux_host.py",
        description=(
            "IPShare host for Linux (terminal server): share your internet connection and "
            "files with a friend's Windows PC over WireGuard."
        ),
    )
    parser.add_argument(
        "--folder",
        default=str(Path.home() / "IPShareShare"),
        help="folder to share with your friend (default: ~/IPShareShare)",
    )
    parser.add_argument(
        "--no-upnp",
        action="store_true",
        help="do not ask the router to open UDP port 51820 automatically",
    )
    parser.add_argument(
        "--no-nat",
        action="store_true",
        help="do not set up internet sharing (NAT) yourself; you do it by hand",
    )
    parser.add_argument("--check", action="store_true", help="only check the needed programs and exit")
    args = parser.parse_args(argv)
    if args.check:
        return check_main()
    try:
        return run_server(Path(args.folder).expanduser(), use_nat=not args.no_nat, use_upnp=not args.no_upnp)
    except AppError as exc:
        print("ERROR: %s" % exc)
        return 1
    except KeyboardInterrupt:
        print("")
        return 0


if __name__ == "__main__":
    sys.exit(main())
