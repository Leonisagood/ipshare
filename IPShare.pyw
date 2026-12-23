#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IPShare - share your internet connection and files with a friend (Windows).

How it works
------------
The app builds a private WireGuard tunnel between two PCs:

  * Host PC  : runs a WireGuard tunnel server, forwards the friend's internet
               traffic with NAT (Windows NAT, or Internet Connection Sharing
               as a fallback) and serves a small file-sharing web page on the
               tunnel address 10.77.0.1.
  * Friend PC: runs a WireGuard client that sends ALL internet traffic through
               the host PC (AllowedIPs 0.0.0.0/0, ::/0). Websites therefore see
               the host's public IP address. The shared folder is reachable in
               a browser at http://10.77.0.1:8765/ while connected.

Only the Python standard library is used (Tkinter for the window) plus the
official WireGuard for Windows program. Windows 10/11. Run as administrator
(the app asks for it).
"""

from __future__ import annotations

import base64
import http.server
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from tkinter.scrolledtext import ScrolledText
except Exception:  # pragma: no cover - only matters on machines without Tk
    tk = None
    ttk = filedialog = messagebox = ScrolledText = None


APP_NAME = "IPShare"
VERSION = "1.0"
BUILD = "2026-12-23d"

# Tunnel settings. 10.77.0.0/24 is used only inside the private tunnel.
TUNNEL_HOST = "IPShareHost"      # WireGuard tunnel/service name on the host PC
TUNNEL_FRIEND = "IPShareFriend"  # WireGuard tunnel/service name on the friend PC
HOST_ADDR = "10.77.0.1"
FRIEND_ADDR = "10.77.0.2"
TUNNEL_NET = "10.77.0.0/24"
WG_PORT = 51820
SHARE_PORT = 8765
SHARE_URL = "http://%s:%d/" % (HOST_ADDR, SHARE_PORT)
DNS_SERVERS = "1.1.1.1, 8.8.8.8"
NAT_NAME = "IPShareNAT"
UPNP_DESCRIPTION = "IPShare WireGuard"
WG_INSTALLER_URL = "https://download.wireguard.com/windows-client/wireguard-installer.exe"
WG_WEBSITE = "https://www.wireguard.com/install/"
ICS_REG_PATH = r"HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters"

INVITE_BEGIN = "-----BEGIN IPSHARE INVITE-----"
INVITE_END = "-----END IPSHARE INVITE-----"


class AppError(Exception):
    """An error whose message is safe and useful to show to the user."""


class ManualShareError(AppError):
    """Internet sharing needs the one-time manual Sharing-tab step; the tunnel stays on."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def is_windows() -> bool:
    return sys.platform == "win32"


def sys32(*parts: str) -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return os.path.join(root, "System32", *parts)


def short(text, limit: int = 300) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def data_dir() -> Path:
    """Folder where settings and tunnel config files are kept."""
    base = os.environ.get("APPDATA") or str(Path.home())
    folder = Path(base) / APP_NAME
    folder.mkdir(parents=True, exist_ok=True)
    return folder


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
    os.replace(tmp, path)


def run_cmd(cmd, timeout: float = 60.0, input_text=None):
    """Run a program without showing a console window. Returns (rc, stdout, stderr)."""
    kwargs = {}
    if is_windows():
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
            **kwargs,
        )
    except subprocess.TimeoutExpired:
        return 1, "", "timeout after %d seconds" % int(timeout)
    except OSError as exc:
        return 1, "", str(exc)
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


def powershell(script: str, timeout: float = 60.0):
    ps = sys32("WindowsPowerShell", "v1.0", "powershell.exe")
    prefix = (
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
        "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; "
    )
    return run_cmd(
        [ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", prefix + script],
        timeout=timeout,
    )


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


PING_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,252}$")


def is_valid_ping_target(target: str) -> bool:
    return bool(PING_TARGET_RE.match((target or "").strip()))


def parse_ping_samples(output: str):
    """Reply times in ms from Windows ping output (one number per reply)."""
    times = []
    for value in re.findall(r"[=<]\s*(\d+)\s*ms", output or ""):
        try:
            times.append(int(value))
        except ValueError:
            pass
    return times


def parse_ping_times(output: str):
    """Average reply time in ms from Windows ping output. None when there was no reply."""
    times = parse_ping_samples(output)
    if not times:
        return None
    return int(round(sum(times) / float(len(times))))


def parse_ping_lowest(output: str):
    """Lowest reply time in ms from Windows ping output. None when there was no reply."""
    times = parse_ping_samples(output)
    if not times:
        return None
    return min(times)


def ping_stats_ms(target: str, count: int = 4, timeout_ms: int = 1500):
    """Ping a host with the Windows ping command.

    Returns {'avg': ms, 'min': ms}, or None when there was no reply. IPv4 only (-4):
    inside the tunnel only IPv4 is forwarded, so a name that resolves to IPv6 first
    would show 'no reply' even when the server answers fine over IPv4.
    """
    target = (target or "").strip()
    if not is_valid_ping_target(target):
        raise AppError("Type an address to ping, for example 1.1.1.1 or a game server address.")
    rc, out, err = run_cmd(
        [sys32("ping.exe"), "-4", "-n", str(count), "-w", str(timeout_ms), target],
        timeout=count * (timeout_ms / 1000.0) + 12,
    )
    text = out + "\n" + err
    avg = parse_ping_times(text)
    if avg is None:
        return None
    return {"avg": avg, "min": parse_ping_lowest(text)}


def ping_average_ms(target: str, count: int = 4, timeout_ms: int = 1500):
    """Average ping time in ms, or None when there was no reply."""
    stats = ping_stats_ms(target, count=count, timeout_ms=timeout_ms)
    return stats["avg"] if stats else None


def ping_text(stats) -> str:
    """Readable ping result: '38 ms on average (lowest 31 ms)'."""
    if not stats:
        return ""
    return "%d ms on average (lowest %d ms)" % (stats["avg"], stats["min"])


def ping_verdict(stats, baseline) -> str:
    """Advice for the lowest ping: the tunnel now, or the direct 'before' ping."""
    if not stats or baseline is None:
        return ""
    avg = stats["avg"]
    if avg < baseline:
        return "Best choice: keep the tunnel on. Your ping is LOWER through your friend's PC."
    if avg > baseline:
        return "Best choice: press Disconnect. Your ping is LOWER on your own connection."
    return "The ping is the same with and without the tunnel. Keep it on for your friend's IP address, or disconnect for your own connection."


def format_friend_ping_text(target: str, stats, connected: bool, leg, baseline) -> str:
    """Text for the friend's ping box (manual test, or the automatic test on Connect).

    stats, leg: ping_stats_ms results ({'avg': ms, 'min': ms}) or None.
    baseline: the saved direct ('before') average in ms, or None.
    """
    parts = []
    if not connected:
        if not stats:
            return "Direct ping to %s: no reply. Check the address and your internet connection." % target
        return "Direct ping to %s: %s. Saved as your 'before' number. Press Connect to compare." % (target, ping_text(stats))
    if not stats:
        parts.append(
            "Through your friend's PC to %s: no reply. Check the address, and check that your friend's app is sharing."
            % target
        )
    else:
        parts.append("Through your friend's PC to %s: %s." % (target, ping_text(stats)))
        if baseline is not None:
            diff = stats["avg"] - baseline
            if diff < 0:
                parts.append("Before (direct): %d ms. Now it is %d ms LOWER." % (baseline, -diff))
            elif diff == 0:
                parts.append("Before (direct): %d ms. It is the same as before." % baseline)
            else:
                parts.append("Before (direct): %d ms. Now it is %d ms higher." % (baseline, diff))
    if not leg:
        parts.append("Tunnel to your friend's PC: no reply yet.")
    else:
        parts.append("Tunnel to your friend's PC: %s. That is the added delay." % ping_text(leg))
    verdict = ping_verdict(stats, baseline)
    if verdict:
        parts.append(verdict)
    return " ".join(parts)


def get_saved_ping_baseline(target: str):
    """The last direct ('before') ping to this address, if one was saved."""
    saved = load_settings().get("ping_baseline")
    if isinstance(saved, dict):
        value = saved.get(target)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def save_ping_baseline(target: str, ms) -> None:
    """Remember a direct ('before') ping for this address (up to 25 addresses)."""
    if not isinstance(ms, int) or isinstance(ms, bool):
        return
    settings = load_settings()
    saved = settings.get("ping_baseline")
    if not isinstance(saved, dict) or ("addr" in saved and "ms" in saved):
        saved = {}
    saved[target] = ms
    while len(saved) > 25:
        saved.pop(next(iter(saved)))
    settings["ping_baseline"] = saved
    save_settings(settings)


# ---------------------------------------------------------------------------
# Keys and configuration text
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
# The code is only a meeting point. Both PCs meet on a free public message
# board (ntfy.sh) and swap public keys there. Private keys never leave the PC.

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


def parse_invite(text: str) -> str:
    """Turn pasted invite text into a clean WireGuard client configuration."""
    if not text or not text.strip():
        raise AppError("Paste the invite from your friend first.")
    body = text.replace("\r\n", "\n").replace("\r", "\n")
    if INVITE_BEGIN in body and INVITE_END in body:
        body = body.split(INVITE_BEGIN, 1)[1].split(INVITE_END, 1)[0]
    sections = {}
    current = None
    for raw in body.split("\n"):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip().lower()
            sections.setdefault(current, {})
        elif "=" in line and current:
            key, value = line.split("=", 1)
            sections[current][key.strip().lower()] = value.strip()
    iface = sections.get("interface", {})
    peer = sections.get("peer", {})
    if not (
        iface.get("privatekey")
        and iface.get("address")
        and peer.get("publickey")
        and peer.get("allowedips")
        and peer.get("endpoint")
    ):
        raise AppError(
            "This does not look like an IPShare invite. Ask your friend to press "
            "'Copy invite for friend' again and send you the whole text."
        )
    endpoint = peer["endpoint"]
    if ":" not in endpoint:
        raise AppError("The invite has no valid server address (Endpoint). Ask your friend for a new invite.")
    lines = [
        "[Interface]",
        "PrivateKey = %s" % iface["privatekey"],
        "Address = %s" % iface["address"],
    ]
    if iface.get("dns"):
        lines.append("DNS = %s" % iface["dns"])
    if iface.get("mtu"):
        lines.append("MTU = %s" % iface["mtu"])
    lines += ["", "[Peer]", "PublicKey = %s" % peer["publickey"]]
    if peer.get("presharedkey"):
        lines.append("PresharedKey = %s" % peer["presharedkey"])
    lines.append("AllowedIPs = %s" % peer["allowedips"])
    lines.append("Endpoint = %s" % endpoint)
    if peer.get("persistentkeepalive"):
        lines.append("PersistentKeepalive = %s" % peer["persistentkeepalive"])
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# WireGuard for Windows
# ---------------------------------------------------------------------------

def wg_dir() -> Path:
    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    return Path(program_files) / "WireGuard"


def wireguard_exe() -> Path:
    return wg_dir() / "wireguard.exe"


def wg_tool() -> Path:
    return wg_dir() / "wg.exe"


def wireguard_installed() -> bool:
    return is_windows() and wireguard_exe().exists() and wg_tool().exists()


def install_wireguard(on_status) -> None:
    """Download the official WireGuard installer and open it. Does not wait for it."""
    on_status("Downloading the WireGuard installer (about 5 MB)...")
    dest = Path(tempfile.gettempdir()) / "wireguard-installer.exe"
    req = urllib.request.Request(WG_INSTALLER_URL, headers={"User-Agent": "IPShare/" + VERSION})
    with urllib.request.urlopen(req, timeout=90) as resp, open(dest, "wb") as fh:
        shutil.copyfileobj(resp, fh)
    on_status(
        "Starting the WireGuard setup window. Click 'Install' there and allow the Windows prompt. "
        "IPShare notices by itself when WireGuard is installed."
    )
    os.startfile(str(dest))  # type: ignore[attr-defined]


def service_state(tunnel: str):
    """Return 'running', 'stopped' or None (not installed) for a WireGuard tunnel service."""
    name = "WireGuardTunnel$" + tunnel
    script = (
        "$s = Get-Service -Name '%s' -ErrorAction SilentlyContinue; "
        "if ($s) { $s.Status.ToString() } else { 'Absent' }" % name
    )
    rc, out, err = powershell(script, timeout=25)
    value = ""
    if out:
        value = out.strip().splitlines()[-1].strip().lower()
    if value == "running":
        return "running"
    if value == "stopped":
        return "stopped"
    if value == "absent":
        return None
    return None


def install_tunnel(tunnel: str, conf_path: Path) -> None:
    if not wireguard_installed():
        raise AppError("WireGuard is not installed yet.")
    if service_state(tunnel) is not None:
        run_cmd([str(wireguard_exe()), "/uninstalltunnelservice", tunnel], timeout=45)
        time.sleep(0.5)
    rc, out, err = run_cmd(
        [str(wireguard_exe()), "/installtunnelservice", str(Path(conf_path).resolve())],
        timeout=60,
    )
    if rc != 0:
        raise AppError("Could not start the VPN tunnel (%s)." % short(err or out or "error %d" % rc))


def uninstall_tunnel(tunnel: str) -> None:
    if service_state(tunnel) is None:
        return
    run_cmd([str(wireguard_exe()), "/uninstalltunnelservice", tunnel], timeout=45)


def address_exists(address: str) -> bool:
    """True when this local address is assigned to a network adapter right now."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, 0))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def wait_local_address(address: str, timeout: float = 20.0) -> bool:
    """Wait until the tunnel adapter with the given address exists."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if address_exists(address):
            return True
        time.sleep(0.5)
    return False


def reconnect_delay(attempts: int) -> int:
    """Seconds to wait before the next automatic reconnect try: 5, 10, 20, 30, 30 ..."""
    return min(30, 5 * (2 ** max(0, attempts - 1)))


def tunnel_handshake_age(tunnel: str, pubkey=None):
    """Seconds since the last handshake with the peer (or any peer if pubkey is None)."""
    if not wireguard_installed():
        return None
    try:
        rc, out, err = run_cmd([str(wg_tool()), "show", tunnel, "latest-handshakes"], timeout=10)
    except Exception:
        return None
    if rc != 0:
        return None
    newest = 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        key, stamp = parts
        if pubkey and key != pubkey:
            continue
        try:
            stamp = int(stamp)
        except ValueError:
            continue
        newest = max(newest, stamp)
    if newest <= 0:
        return None
    return max(0, int(time.time()) - newest)


# ---------------------------------------------------------------------------
# Internet sharing on the host PC (NAT)
# ---------------------------------------------------------------------------

def nat_netnat_add() -> None:
    """Preferred way: Windows built-in NAT for the tunnel subnet."""
    script = (
        "if (-not (Get-Command New-NetNat -ErrorAction SilentlyContinue)) "
        "{ throw 'The Windows NAT feature is not available on this PC.' }\n"
        "Get-NetNat -Name '%s' -ErrorAction SilentlyContinue | "
        "Remove-NetNat -Confirm:$false -ErrorAction SilentlyContinue\n"
        "New-NetNat -Name '%s' -InternalIPInterfaceAddressPrefix '%s' | Out-Null\n"
        "Write-Output 'OK'\n" % (NAT_NAME, NAT_NAME, TUNNEL_NET)
    )
    rc, out, err = powershell(script, timeout=60)
    if rc != 0 or "OK" not in out:
        raise AppError(short(err or out or "New-NetNat failed"))


def nat_netnat_remove() -> None:
    script = (
        "if (Get-Command Get-NetNat -ErrorAction SilentlyContinue) { "
        "Get-NetNat -Name '%s' -ErrorAction SilentlyContinue | "
        "Remove-NetNat -Confirm:$false -ErrorAction SilentlyContinue }" % NAT_NAME
    )
    powershell(script, timeout=30)


def read_ics_scope() -> dict:
    script = (
        "$p = '%s'; $i = Get-ItemProperty -Path $p -ErrorAction SilentlyContinue; "
        "'{0}|{1}' -f $i.ScopeAddress, $i.ScopeAddressBackup" % ICS_REG_PATH
    )
    rc, out, err = powershell(script, timeout=20)
    if rc == 0 and out and "|" in out:
        scope, _, backup = out.strip().splitlines()[-1].partition("|")
        return {"scope": scope.strip(), "backup": backup.strip()}
    return {}


def nat_ics_add(tunnel_alias: str) -> dict:
    """Fallback: Internet Connection Sharing (public = internet adapter, private = tunnel)."""
    backup = read_ics_scope()
    if not backup.get("scope"):
        backup["scope"] = "192.168.137.1"
    if not backup.get("backup"):
        backup["backup"] = "192.168.137.1"
    alias = tunnel_alias.replace("'", "''")
    old_scope = backup["scope"].replace("'", "''")
    old_backup = backup["backup"].replace("'", "''")
    # Old failed runs can leave dead sharing flags in the Windows sharing store.
    # Clean them, restart the sharing service, then share in the right order.
    script = (
        "$already = $false\n"
        "$diag = ''\n"
        "function Get-ICSFacts {\n"
        "  $f = @()\n"
        "  foreach ($sn in @('SharedAccess','BFE','NetMan','Winmgmt')) {\n"
        "    try { $s = Get-Service $sn -ErrorAction Stop; $f += ($sn + '=' + $s.Status + '/' + $s.StartType) } catch { $f += ($sn + '=missing') }\n"
        "  }\n"
        "  $dll = Join-Path $env:SystemRoot 'System32\\ipnathlp.dll'\n"
        "  $sys = Join-Path $env:SystemRoot 'System32\\drivers\\ipnat.sys'\n"
        "  $f += ('ipnathlp.dll=' + (Test-Path $dll) + ', ipnat.sys=' + (Test-Path $sys))\n"
        "  return ($f -join ' ')\n"
        "}\n"
        "$reg = '%s'\n"
        "$oldScope = '%s'; $oldBackup = '%s'\n"
        "Set-ItemProperty -Path $reg -Name 'ScopeAddress' -Value '%s'\n"
        "Set-ItemProperty -Path $reg -Name 'ScopeAddressBackup' -Value '%s'\n"
        "try { New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedAccess' -Name 'EnableRebootPersistConnection' -Value 1 -PropertyType DWord -Force | Out-Null } catch { }\n"
        "function Disable-AllICS {\n"
        "  try {\n"
        "    $m = New-Object -ComObject HNetCfg.HNetShare\n"
        "    foreach ($c in @($m.EnumEveryConnection)) {\n"
        "      try {\n"
        "        $cf = $m.INetSharingConfigurationForINetConnection($c)\n"
        "        if ($cf.SharingEnabled) { $cf.DisableSharing() }\n"
        "      } catch { }\n"
        "    }\n"
        "  } catch { }\n"
        "}\n"
        "function Clear-StaleICS {\n"
        "  try {\n"
        "    $sc = New-Object System.Management.ManagementScope('root\\Microsoft\\HomeNet')\n"
        "    $sc.Connect()\n"
        "    $q = New-Object System.Management.ObjectQuery('SELECT * FROM HNet_ConnectionProperties')\n"
        "    $sr = New-Object System.Management.ManagementObjectSearcher($sc, $q)\n"
        "    foreach ($e in @($sr.Get())) {\n"
        "      if ([bool]$e['IsIcsPrivate']) { $e['IsIcsPrivate'] = $false; $e.Put() | Out-Null }\n"
        "      if ([bool]$e['IsIcsPublic']) { $e['IsIcsPublic'] = $false; $e.Put() | Out-Null }\n"
        "    }\n"
        "  } catch { }\n"
        "  $sa = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedAccess'\n"
        "  try {\n"
        "    if (Test-Path $sa) {\n"
        "      $p = Get-ItemProperty -Path $sa -ErrorAction SilentlyContinue\n"
        "      if ([int]$p.PrivateIndex -ne 0) { Set-ItemProperty -Path $sa -Name 'PrivateIndex' -Value 0 }\n"
        "      if ([int]$p.PublicIndex -ne 0) { Set-ItemProperty -Path $sa -Name 'PublicIndex' -Value 0 }\n"
        "    }\n"
        "  } catch { }\n"
        "}\n"
        "function Enable-ICS {\n"
        "  param($pubName, $privName, [bool]$privFirst)\n"
        "  $m = New-Object -ComObject HNetCfg.HNetShare\n"
        "  $pub = $null; $priv = $null\n"
        "  foreach ($c in @($m.EnumEveryConnection)) {\n"
        "    $n = ''\n"
        "    try { $n = $m.NetConnectionProps($c).Name } catch { continue }\n"
        "    if ($n -eq $pubName) { $pub = $c }\n"
        "    if ($n -eq $privName) { $priv = $c }\n"
        "  }\n"
        "  if ($null -eq $pub) { throw ('Internet adapter not found in the sharing list: ' + $pubName) }\n"
        "  if ($null -eq $priv) { throw 'Tunnel adapter not found in the sharing list: %s' }\n"
        "  $pubCfg = $m.INetSharingConfigurationForINetConnection($pub)\n"
        "  $privCfg = $m.INetSharingConfigurationForINetConnection($priv)\n"
        "  $step = 'enable internet adapter'\n"
        "  try {\n"
        "    if ($privFirst) {\n"
        "      $step = 'enable tunnel adapter'\n"
        "      if (-not $privCfg.SharingEnabled) { $privCfg.EnableSharing(1) }\n"
        "      Start-Sleep -Seconds 1\n"
        "      $step = 'enable internet adapter'\n"
        "      if (-not $pubCfg.SharingEnabled) { $pubCfg.EnableSharing(0) }\n"
        "    } else {\n"
        "      if (-not $pubCfg.SharingEnabled) { $pubCfg.EnableSharing(0) }\n"
        "      Start-Sleep -Seconds 1\n"
        "      $step = 'enable tunnel adapter'\n"
        "      if (-not $privCfg.SharingEnabled) { $privCfg.EnableSharing(1) }\n"
        "    }\n"
        "  } catch { throw ($step + ': ' + $_.Exception.Message) }\n"
        "  Start-Sleep -Seconds 3\n"
        "  if ([int]$pubCfg.SharingConnectionType -ne 0) { throw 'The internet adapter is not shared as public.' }\n"
        "  if ([int]$privCfg.SharingConnectionType -ne 1) { throw 'The tunnel adapter is not shared as private.' }\n"
        "}\n"
        "try {\n"
        "  $pubName = (Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Select-Object -First 1).InterfaceAlias\n"
        "  if (-not $pubName) { throw 'No internet connection found.' }\n"
        "  $names = @()\n"
        "  try {\n"
        "    $mm = New-Object -ComObject HNetCfg.HNetShare\n"
        "    foreach ($c in @($mm.EnumEveryConnection)) {\n"
        "      try { $pp = $mm.NetConnectionProps($c); $cc = $mm.INetSharingConfigurationForINetConnection($c); $names += ($pp.Name + '(' + $pp.Status + ')') } catch { }\n"
        "    }\n"
        "  } catch { }\n"
        "  $diag = 'internet adapter: ' + $pubName + '; tunnel: %s; adapters: ' + ($names -join ', ')\n"
        "  try { $diag += '; ' + (Get-ICSFacts) } catch { }\n"
        "  try {\n"
        "    $m0 = New-Object -ComObject HNetCfg.HNetShare\n"
        "    $p0 = $false; $v0 = $false\n"
        "    foreach ($c in @($m0.EnumEveryConnection)) {\n"
        "      $n0 = ''\n"
        "      try { $n0 = $m0.NetConnectionProps($c).Name } catch { continue }\n"
        "      try {\n"
        "        $cf0 = $m0.INetSharingConfigurationForINetConnection($c)\n"
        "        if ($n0 -eq $pubName -and $cf0.SharingEnabled -and [int]$cf0.SharingConnectionType -eq 0) { $p0 = $true }\n"
        "        if ($n0 -eq '%s' -and $cf0.SharingEnabled -and [int]$cf0.SharingConnectionType -eq 1) { $v0 = $true }\n"
        "      } catch { }\n"
        "    }\n"
        "    $already = ($p0 -and $v0)\n"
        "  } catch { }\n"
        "  if (-not $already) {\n"
        "    Disable-AllICS\n"
        "    Clear-StaleICS\n"
        "    $svc = Get-Service SharedAccess -ErrorAction SilentlyContinue\n"
        "    if ($null -eq $svc) { throw 'Internet Connection Sharing (SharedAccess) is not available on this PC.' }\n"
        "    foreach ($dep in @('BFE','NetMan','Winmgmt')) {\n"
        "      try {\n"
        "        $ds = Get-Service $dep -ErrorAction SilentlyContinue\n"
        "        if ($ds -and $ds.Status -ne 'Running' -and $ds.StartType -ne 'Disabled') { Start-Service $dep -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 800 }\n"
        "      } catch { }\n"
        "    }\n"
        "    try { & sc.exe config SharedAccess start= demand | Out-Null } catch { }\n"
        "    try { & regsvr32.exe /s hnetcfg.dll | Out-Null } catch { }\n"
        "    Stop-Service SharedAccess -Force -ErrorAction SilentlyContinue\n"
        "    Start-Sleep -Seconds 2\n"
        "    $startErr = ''\n"
        "    try { Start-Service SharedAccess -ErrorAction Stop } catch { $startErr = $_.Exception.Message }\n"
        "    Start-Sleep -Seconds 5\n"
        "    $svcNow = Get-Service SharedAccess -ErrorAction SilentlyContinue\n"
        "    if ($startErr -or $null -eq $svcNow -or $svcNow.Status -ne 'Running') { throw ('The Windows sharing service (SharedAccess) cannot start. ' + $startErr) }\n"
        "    $done = $false; $last = ''\n"
        "    for ($i = 0; $i -lt 4 -and -not $done; $i++) {\n"
        "      try {\n"
        "        if ($i -eq 2) { Set-ItemProperty -Path $reg -Name 'ScopeAddressBackup' -Value '192.168.137.1' }\n"
        "        if ($i -eq 3) { Set-ItemProperty -Path $reg -Name 'ScopeAddress' -Value $oldScope; Set-ItemProperty -Path $reg -Name 'ScopeAddressBackup' -Value $oldBackup }\n"
        "        Enable-ICS $pubName '%s' ($i -eq 1 -or $i -eq 3); $done = $true\n"
        "      }\n"
        "      catch {\n"
        "        $last = $_.Exception.Message\n"
        "        Disable-AllICS\n"
        "        if ($i -eq 1) { try { Restart-Service SharedAccess -ErrorAction SilentlyContinue; Start-Sleep -Seconds 5 } catch { } }\n"
        "        Start-Sleep -Seconds 2\n"
        "      }\n"
        "    }\n"
        "    if (-not $done) { throw $last }\n"
        "  }\n"
        "  Write-Output 'OK'\n"
        "} catch {\n"
        "  if (-not $already) { Disable-AllICS }\n"
        "  try { Set-ItemProperty -Path $reg -Name 'ScopeAddress' -Value $oldScope } catch { }\n"
        "  try { Set-ItemProperty -Path $reg -Name 'ScopeAddressBackup' -Value $oldBackup } catch { }\n"
        "  Write-Output ('IPSHARE-DIAG ' + $diag)\n"
        "  throw\n"
        "}\n" % (ICS_REG_PATH, old_scope, old_backup, HOST_ADDR, HOST_ADDR, alias, alias, alias, alias)
    )
    rc, out, err = powershell(script, timeout=150)
    if rc != 0 or "OK" not in out:
        diag_line = ""
        for line in (out or "").splitlines():
            if line.strip().startswith("IPSHARE-DIAG "):
                diag_line = line.strip()[len("IPSHARE-DIAG "):].strip()
        err_text = short(err or out or "Internet Connection Sharing failed", 300)
        detail = err_text + ((" [" + diag_line + "]") if diag_line else "")
        if "sharing service (SharedAccess) cannot start" in err_text:
            hint = (
                " This is a Windows problem, not an IPShare problem: the Windows Internet Connection Sharing service "
                "does not start, so Windows cannot share the internet at all. Fix it like this: "
                "1) right-click the Start button and open Terminal (Admin) or Command Prompt (Admin). "
                "2) Type  sfc /scannow  and press Enter. Wait until it finishes. "
                "3) Restart the PC. Then press 'Start sharing' again in IPShare."
            )
        else:
            hint = (
                " One-time fix: keep IPShare open. Open ncpa.cpl. Look for the tunnel adapter named '%s' "
                "(IPShare keeps it on now, so it is in the list). Right-click your internet adapter, click Properties, "
                "open the Sharing tab, tick the first box, pick '%s' in the list and press OK. "
                "Then press 'Start sharing' again in IPShare." % (tunnel_alias, tunnel_alias)
            )
        raise ManualShareError(detail + hint)
    return backup


def nat_ics_remove(tunnel_alias: str) -> None:
    alias = tunnel_alias.replace("'", "''")
    script = (
        "$sm = New-Object -ComObject HNetCfg.HNetShare\n"
        "$alias = (Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | "
        "Select-Object -First 1).InterfaceAlias\n"
        "$pubCfg = $null\n"
        "foreach ($c in $sm.EnumEveryConnection) {\n"
        "  $n = $sm.NetConnectionProps($c).Name\n"
        "  if ($n -eq '%s') {\n"
        "    $cfg = $sm.INetSharingConfigurationForINetConnection($c)\n"
        "    if ($cfg.SharingEnabled) { $cfg.DisableSharing() }\n"
        "  }\n"
        "  if ($alias -and $n -eq $alias) { $pubCfg = $sm.INetSharingConfigurationForINetConnection($c) }\n"
        "}\n"
        "if ($null -ne $pubCfg -and $pubCfg.SharingEnabled) { $pubCfg.DisableSharing() }\n" % alias
    )
    powershell(script, timeout=30)


def restore_ics_scope(backup: dict) -> None:
    if not backup:
        return
    scope = (backup.get("scope") or "").replace("'", "''")
    old_backup = (backup.get("backup") or "").replace("'", "''")
    script = "$p = '%s'; " % ICS_REG_PATH
    if scope:
        script += "Set-ItemProperty -Path $p -Name 'ScopeAddress' -Value '%s'; " % scope
    if old_backup:
        script += "Set-ItemProperty -Path $p -Name 'ScopeAddressBackup' -Value '%s'; " % old_backup
    powershell(script, timeout=20)


def tail_text(path: Path, limit: int = 120000) -> str:
    """Last part of a text file, or an empty string when the file is missing."""
    try:
        data = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return data[-limit:]


def collect_diag_text() -> str:
    """Plain-text facts about this PC, used by the 'Save log file' button."""
    script = (
        "'Windows: ' + [System.Environment]::OSVersion.VersionString\n"
        "try { 'Edition: ' + (Get-CimInstance Win32_OperatingSystem).Caption } catch { }\n"
        "'--- network adapters ---'\n"
        "try { Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' | ' + $_.InterfaceDescription + ' | ' + $_.Status } } catch { }\n"
        "'--- IPv4 addresses ---'\n"
        "try { Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceAlias + ' | ' + $_.IPAddress + '/' + $_.PrefixLength } } catch { }\n"
        "'--- Internet sharing list ---'\n"
        "try {\n"
        "  $m = New-Object -ComObject HNetCfg.HNetShare\n"
        "  foreach ($c in @($m.EnumEveryConnection)) {\n"
        "    try {\n"
        "      $p = $m.NetConnectionProps($c)\n"
        "      $cf = $m.INetSharingConfigurationForINetConnection($c)\n"
        "      $p.Name + ' | status=' + $p.Status + ' | shared=' + $cf.SharingEnabled + ' | type=' + $cf.SharingConnectionType\n"
        "    } catch { 'connection error: ' + $_.Exception.Message }\n"
        "  }\n"
        "} catch { 'sharing list error: ' + $_.Exception.Message }\n"
        "'--- sharing service ---'\n"
        "try { Get-Service -Name @('SharedAccess','BFE','NetMan','Winmgmt') -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' | ' + $_.Status + ' | ' + $_.StartType } } catch { }\n"
        "try { 'ipnathlp.dll=' + (Test-Path (Join-Path $env:SystemRoot 'System32\\ipnathlp.dll')) + ' ipnat.sys=' + (Test-Path (Join-Path $env:SystemRoot 'System32\\drivers\\ipnat.sys')) } catch { }\n"
        "'--- sharing registry ---'\n"
        "try { $p = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters' -ErrorAction SilentlyContinue; 'scope=' + $p.ScopeAddress + ' backup=' + $p.ScopeAddressBackup } catch { }\n"
        "try { $s = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedAccess' -ErrorAction SilentlyContinue; 'indexes private=' + $s.PrivateIndex + ' public=' + $s.PublicIndex } catch { }\n"
        "'--- tunnel services ---'\n"
        "try { Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' | ' + $_.Status } } catch { }\n"
        "'--- Windows NAT feature ---'\n"
        "try { if (Get-Command Get-NetNat -ErrorAction SilentlyContinue) { $n = @(Get-NetNat -ErrorAction SilentlyContinue); if ($n.Count -eq 0) { 'no NAT rule' } else { $n | ForEach-Object { $_.Name + ' | ' + $_.InternalIPInterfaceAddressPrefix } } } else { 'Get-NetNat not available' } } catch { 'Get-NetNat error: ' + $_.Exception.Message }\n"
    )
    try:
        rc, out, err = powershell(script, timeout=40)
    except Exception as exc:  # noqa: BLE001 - diagnostics must never stop the log save
        return "PC information failed: %s" % exc
    text = out or ""
    if err:
        text += "\n[PowerShell messages]\n" + err
    return text or "(no information)"


def firewall_ensure() -> None:
    script = (
        "Remove-NetFirewallRule -Name 'IPShare-WireGuard' -ErrorAction SilentlyContinue\n"
        "New-NetFirewallRule -Name 'IPShare-WireGuard' -DisplayName 'IPShare WireGuard (UDP %d)' "
        "-Direction Inbound -Action Allow -Protocol UDP -LocalPort %d -RemoteAddress Any -Profile Any | Out-Null\n"
        "Remove-NetFirewallRule -Name 'IPShare-Files' -ErrorAction SilentlyContinue\n"
        "New-NetFirewallRule -Name 'IPShare-Files' -DisplayName 'IPShare File Sharing (TCP %d)' "
        "-Direction Inbound -Action Allow -Protocol TCP -LocalPort %d -RemoteAddress '%s' -Profile Any | Out-Null\n"
        "Write-Output 'OK'\n" % (WG_PORT, WG_PORT, SHARE_PORT, SHARE_PORT, TUNNEL_NET)
    )
    rc, out, err = powershell(script, timeout=45)
    if rc != 0 or "OK" not in out:
        raise AppError("Could not add the Windows Firewall rules (%s)." % short(err or out))


def firewall_allow_tunnel_ping() -> None:
    """Best effort: let the other PC ping this PC over the tunnel (for the ping test)."""
    script = (
        "Remove-NetFirewallRule -Name 'IPShare-Ping' -ErrorAction SilentlyContinue\n"
        "New-NetFirewallRule -Name 'IPShare-Ping' -DisplayName 'IPShare Ping test (ICMP from tunnel)' "
        "-Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -RemoteAddress '%s' -Profile Any | Out-Null\n"
        "Write-Output 'OK'\n" % TUNNEL_NET
    )
    powershell(script, timeout=30)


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
# Shared folder web server (only reachable through the tunnel)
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

    def log_message(self, fmt, *args):  # keep the console/log quiet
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
# Windows helpers: administrator rights, single GUI app
# ---------------------------------------------------------------------------

def is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate_if_needed() -> bool:
    """Return True when the app may keep running (already admin or not Windows).

    On Windows without admin rights it asks Windows to start an elevated copy
    and returns False, so the non-elevated copy simply exits.
    """
    if not is_windows():
        return True
    if is_admin():
        return True
    try:
        import ctypes
        script = os.path.abspath(__file__)
        exe = sys.executable
        if exe.lower().endswith("python.exe"):
            pythonw = os.path.join(os.path.dirname(exe), "pythonw.exe")
            if os.path.exists(pythonw):
                exe = pythonw
        result = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, '"%s"' % script, os.path.dirname(script), 1
        )
        if int(result) > 32:
            return False
        ctypes.windll.user32.MessageBoxW(
            None,
            "IPShare needs administrator permission to set up the VPN tunnel and internet sharing.\n\n"
            "Please approve the Windows prompt, or right-click the app and choose 'Run as administrator'.",
            "IPShare",
            0x10,
        )
        return False
    except Exception:
        return False


def enable_dpi_awareness() -> None:
    if not is_windows():
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# The window
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Window look: a clean light theme with a dark header bar
# ---------------------------------------------------------------------------

UI_BG = "#eef2f7"
CARD_BG = "#ffffff"
TEXT_COLOR = "#0f172a"
MUTED_COLOR = "#64748b"
BORDER_COLOR = "#d5dde8"
ACCENT_COLOR = "#0369a1"
ACCENT_DARK = "#075985"
AMBER_COLOR = "#b45309"
GREEN_COLOR = "#15803d"
FONT_UI = "Segoe UI"
FONT_MONO = "Consolas"


class App:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.busy = False
        self.polling = False
        self.host_running = False
        self.friend_running = False
        self.invite = ""
        self.host_info = {}
        self.nat_mode = None
        self.ics_backup = {}
        self.share_server = None
        self.friend_visible_ip = ""
        self.tunnel_lock = threading.Lock()
        self.reconnecting = None
        self.host_stop_requested = False
        self.friend_stop_requested = False
        self.host_reconnect_tries = 0
        self.friend_reconnect_tries = 0
        self.host_reconnect_at = 0.0
        self.friend_reconnect_at = 0.0
        self.join_code = ""
        self.join_session = ""
        self.join_code_until = 0.0
        self.join_code_seen = set()
        self.code_polling = False
        self.code_next_poll = 0.0
        self._reconnect_warning = ""
        self.settings = load_settings()
        self.wireguard_ready = wireguard_installed()

        self._build_ui()
        self._update_buttons()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self._drain)
        self.root.after(3000, self._tick)
        self.start_task(
            "",
            self._task_startup_cleanup,
            self._after_startup_cleanup,
        )

    # ----- window layout ---------------------------------------------------

    def _default_share_dir(self) -> str:
        saved = self.settings.get("share_dir")
        if saved:
            return saved
        return str(Path.home() / "Downloads" / "IPShare")

    def _apply_style(self, root) -> None:
        """Colours, fonts and flat button styles for a clean, modern look."""
        try:
            style = ttk.Style(root)
            if "clam" in style.theme_names():
                style.theme_use("clam")
        except Exception:
            return
        try:
            style.configure(".", font=(FONT_UI, 9), background=UI_BG, foreground=TEXT_COLOR)
            style.configure("TFrame", background=UI_BG)
            style.configure("TLabel", background=UI_BG, foreground=TEXT_COLOR, font=(FONT_UI, 9))
        except Exception:
            pass

        def cfg(name, **options):
            try:
                style.configure(name, **options)
            except Exception:
                pass

        def mapping(name, **options):
            try:
                style.map(name, **options)
            except Exception:
                pass

        # Buttons: flat look. Accent = main action, Danger = stop / disconnect.
        cfg("TButton", background="#e2e8f0", foreground=TEXT_COLOR, bordercolor=BORDER_COLOR,
            lightcolor="#e2e8f0", darkcolor="#e2e8f0", focuscolor="#94a3b8", borderwidth=1,
            relief="flat", padding=(14, 7), font=(FONT_UI, 9))
        mapping("TButton",
                background=[("disabled", "#f1f5f9"), ("pressed", "#94a3b8"), ("active", "#cbd5e1")],
                foreground=[("disabled", "#94a3b8")],
                bordercolor=[("disabled", "#e2e8f0")],
                lightcolor=[("disabled", "#f1f5f9"), ("pressed", "#94a3b8"), ("active", "#cbd5e1")],
                darkcolor=[("disabled", "#f1f5f9"), ("pressed", "#94a3b8"), ("active", "#cbd5e1")])
        cfg("Accent.TButton", background=ACCENT_COLOR, foreground="#ffffff", bordercolor=ACCENT_COLOR,
            lightcolor=ACCENT_COLOR, darkcolor=ACCENT_COLOR, padding=(16, 7), font=(FONT_UI, 9, "bold"))
        mapping("Accent.TButton",
                background=[("disabled", "#cbd5e1"), ("pressed", "#0c4a6e"), ("active", ACCENT_DARK)],
                foreground=[("disabled", "#f8fafc")],
                bordercolor=[("disabled", "#cbd5e1")],
                lightcolor=[("disabled", "#cbd5e1"), ("pressed", "#0c4a6e"), ("active", ACCENT_DARK)],
                darkcolor=[("disabled", "#cbd5e1"), ("pressed", "#0c4a6e"), ("active", ACCENT_DARK)])
        cfg("Danger.TButton", background="#fee2e2", foreground="#b91c1c", bordercolor="#fca5a5",
            lightcolor="#fee2e2", darkcolor="#fee2e2", padding=(14, 7), font=(FONT_UI, 9))
        mapping("Danger.TButton",
                background=[("disabled", "#f8fafc"), ("pressed", "#fecaca"), ("active", "#fecaca")],
                foreground=[("disabled", "#94a3b8")],
                bordercolor=[("disabled", "#e2e8f0"), ("active", "#f87171")],
                lightcolor=[("disabled", "#f8fafc"), ("pressed", "#fecaca"), ("active", "#fecaca")],
                darkcolor=[("disabled", "#f8fafc"), ("pressed", "#fecaca"), ("active", "#fecaca")])

        # Text boxes.
        cfg("TEntry", fieldbackground="#ffffff", foreground=TEXT_COLOR, bordercolor=BORDER_COLOR,
            lightcolor=BORDER_COLOR, darkcolor=BORDER_COLOR, padding=(8, 6), relief="flat")
        mapping("TEntry",
                bordercolor=[("focus", ACCENT_COLOR)],
                lightcolor=[("focus", ACCENT_COLOR)],
                darkcolor=[("focus", ACCENT_COLOR)],
                fieldbackground=[("readonly", "#f1f5f9")],
                foreground=[("readonly", "#475569")])

        # Tabs.
        cfg("TNotebook", background=CARD_BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
        cfg("TNotebook.Tab", background="#e2e8f0", foreground="#475569", bordercolor="#e2e8f0",
            lightcolor="#e2e8f0", darkcolor="#e2e8f0", padding=(18, 9), font=(FONT_UI, 9), borderwidth=0)
        mapping("TNotebook.Tab",
                background=[("selected", CARD_BG)],
                foreground=[("selected", ACCENT_COLOR)],
                lightcolor=[("selected", CARD_BG)],
                darkcolor=[("selected", CARD_BG)],
                bordercolor=[("selected", CARD_BG)])

    def _build_ui(self) -> None:
        root = self.root
        root.title("IPShare - share your internet and files with a friend")
        root.geometry("880x820")
        root.minsize(780, 680)
        try:
            root.configure(background=UI_BG)
        except Exception:
            pass
        self._apply_style(root)

        # Top bar
        header = tk.Frame(root, background="#0f172a")
        header.pack(fill="x")
        header_inner = tk.Frame(header, background="#0f172a")
        header_inner.pack(fill="x", padx=18, pady=12)
        tk.Label(header_inner, text="IPShare", font=(FONT_UI, 17, "bold"),
                 background="#0f172a", foreground="#ffffff").pack(side="left")
        tk.Label(header_inner, text="Share your internet connection and files with a friend",
                 font=(FONT_UI, 9), background="#0f172a", foreground="#94a3b8").pack(side="left", padx=(12, 0), pady=(6, 0))

        main = tk.Frame(root, background=UI_BG)
        main.pack(fill="both", expand=True, padx=16, pady=12)

        # WireGuard missing banner
        self.wg_banner = tk.Frame(main, background="#fffbeb", highlightbackground="#f59e0b", highlightthickness=1)
        tk.Label(
            self.wg_banner,
            text="IPShare needs WireGuard (a free VPN tool) to build the private tunnel. It is not installed yet.",
            background="#fffbeb",
            foreground="#78350f",
            font=(FONT_UI, 9),
            anchor="w",
            justify="left",
            wraplength=560,
        ).pack(side="left", padx=12, pady=9)
        self.btn_wg_install = ttk.Button(self.wg_banner, text="Install WireGuard now", command=self.on_install_wireguard, style="Accent.TButton")
        self.btn_wg_install.pack(side="right", padx=(4, 12), pady=8)
        self.btn_wg_check = ttk.Button(self.wg_banner, text="Check again", command=self.on_check_wireguard)
        self.btn_wg_check.pack(side="right", padx=4, pady=8)
        if not self.wireguard_ready:
            self.wg_banner.pack(fill="x", pady=(0, 10))

        notebook = ttk.Notebook(main)
        notebook.pack(fill="both", expand=True, pady=(0, 10))

        # ============ Host tab ============
        host_tab = tk.Frame(notebook, background=CARD_BG, padx=18, pady=14)
        notebook.add(host_tab, text="  My PC (host)  ")
        tk.Label(
            host_tab,
            text=(
                "On YOUR PC: choose a shared folder and press Start sharing. You get a 4-digit code for your "
                "friend (or you can copy the invite). While sharing is on, your friend's internet goes out "
                "through your PC, so websites see your IP address. You can also swap files through the shared "
                "folder. Keep this app open and your PC on while your friend is connected."
            ),
            background=CARD_BG,
            foreground=MUTED_COLOR,
            font=(FONT_UI, 9),
            anchor="w",
            justify="left",
            wraplength=780,
        ).pack(fill="x")

        folder_row = tk.Frame(host_tab, background=CARD_BG)
        folder_row.pack(fill="x", pady=(14, 8))
        tk.Label(folder_row, text="Shared folder:", background=CARD_BG, foreground=TEXT_COLOR, font=(FONT_UI, 9)).pack(side="left")
        self.folder_var = tk.StringVar(value=self._default_share_dir())
        self.folder_entry = ttk.Entry(folder_row, textvariable=self.folder_var, state="readonly")
        self.folder_entry.pack(side="left", fill="x", expand=True, padx=8)
        self.btn_choose_folder = ttk.Button(folder_row, text="Choose folder...", command=self.on_choose_folder)
        self.btn_choose_folder.pack(side="left")
        self.btn_open_folder = ttk.Button(folder_row, text="Open folder", command=self.on_open_folder)
        self.btn_open_folder.pack(side="left", padx=(6, 0))

        host_buttons = tk.Frame(host_tab, background=CARD_BG)
        host_buttons.pack(fill="x", pady=(2, 10))
        self.btn_host_start = ttk.Button(host_buttons, text="Start sharing", command=self.on_host_start, style="Accent.TButton")
        self.btn_host_start.pack(side="left")
        self.btn_host_stop = ttk.Button(host_buttons, text="Stop sharing", command=self.on_host_stop, style="Danger.TButton")
        self.btn_host_stop.pack(side="left", padx=(6, 0))
        self.btn_invite = ttk.Button(host_buttons, text="Copy invite for friend", command=self.on_copy_invite)
        self.btn_invite.pack(side="left", padx=(22, 0))
        self.btn_new_invite = ttk.Button(host_buttons, text="New invite", command=self.on_new_invite)
        self.btn_new_invite.pack(side="left", padx=(6, 0))
        self.btn_code = ttk.Button(host_buttons, text="New 4-digit code", command=self.on_new_code)
        self.btn_code.pack(side="left", padx=(6, 0))

        tk.Frame(host_tab, background="#e2e8f0", height=1).pack(fill="x", pady=(0, 10))

        self.host_status = tk.Label(host_tab, text="Not sharing", font=(FONT_UI, 11, "bold"), fg=AMBER_COLOR, bg=CARD_BG, anchor="w")
        self.host_status.pack(fill="x")
        self.host_detail = tk.Label(host_tab, text="", anchor="w", justify="left", wraplength=780, bg=CARD_BG, fg=TEXT_COLOR, font=(FONT_UI, 9))
        self.host_detail.pack(fill="x", pady=(3, 0))
        self.host_friend = tk.Label(host_tab, text="", anchor="w", justify="left", wraplength=780, bg=CARD_BG, fg=TEXT_COLOR, font=(FONT_UI, 9))
        self.host_friend.pack(fill="x", pady=(2, 0))
        self.code_label = tk.Label(host_tab, text="", anchor="w", justify="left", wraplength=780, bg=CARD_BG, fg=ACCENT_DARK, font=(FONT_MONO, 13, "bold"))
        self.code_label.pack(fill="x", pady=(6, 0))

        host_ping_row = tk.Frame(host_tab, background=CARD_BG)
        host_ping_row.pack(fill="x", pady=(12, 0))
        tk.Label(host_ping_row, text="Ping test to:", background=CARD_BG, foreground=TEXT_COLOR, font=(FONT_UI, 9)).pack(side="left")
        self.host_ping_var = tk.StringVar(value="1.1.1.1")
        self.host_ping_entry = ttk.Entry(host_ping_row, textvariable=self.host_ping_var, width=22)
        self.host_ping_entry.pack(side="left", padx=8)
        self.btn_host_ping = ttk.Button(host_ping_row, text="Test ping", command=self.on_host_ping)
        self.btn_host_ping.pack(side="left")
        self.host_ping_result = tk.Label(host_tab, text="", anchor="w", justify="left", wraplength=780, bg=CARD_BG, fg=TEXT_COLOR, font=(FONT_UI, 9))
        self.host_ping_result.pack(fill="x", pady=(6, 0))

        # ============ Friend tab ============
        join_tab = tk.Frame(notebook, background=CARD_BG, padx=18, pady=14)
        notebook.add(join_tab, text="  My friend's PC (join)  ")
        tk.Label(
            join_tab,
            text=(
                "On your FRIEND'S PC: type the 4-digit code from your friend and press 'Join with code' (or paste "
                "the invite below and press Connect). All internet traffic then goes through your friend's PC, so "
                "websites see your friend's IP address. Your internet stops working if your friend's PC or app is "
                "off. Press Disconnect to get your normal connection back. When you connect, the app tests the "
                "ping before and after the tunnel starts and tells you which way gives the LOWER ping."
            ),
            background=CARD_BG,
            foreground=MUTED_COLOR,
            font=(FONT_UI, 9),
            anchor="w",
            justify="left",
            wraplength=780,
        ).pack(fill="x")

        code_row = tk.Frame(join_tab, background=CARD_BG)
        code_row.pack(fill="x", pady=(12, 0))
        tk.Label(code_row, text="4-digit code from your friend:", background=CARD_BG, foreground=TEXT_COLOR, font=(FONT_UI, 9)).pack(side="left")
        self.code_var = tk.StringVar(value="")
        self.code_entry = ttk.Entry(code_row, textvariable=self.code_var, width=8, font=(FONT_MONO, 12))
        self.code_entry.pack(side="left", padx=8)
        self.btn_join_code = ttk.Button(code_row, text="Join with code", command=self.on_join_with_code, style="Accent.TButton")
        self.btn_join_code.pack(side="left")
        tk.Label(code_row, text="(your friend must press Yes on their PC)", background=CARD_BG, foreground=MUTED_COLOR, font=(FONT_UI, 8)).pack(side="left", padx=(10, 0))

        tk.Label(join_tab, text="Or paste the invite from your friend:", background=CARD_BG, foreground=TEXT_COLOR, font=(FONT_UI, 9)).pack(anchor="w", pady=(10, 4))
        self.invite_text = tk.Text(
            join_tab,
            height=8,
            wrap="word",
            font=(FONT_MONO, 9),
            background="#f8fafc",
            foreground=TEXT_COLOR,
            relief="flat",
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=BORDER_COLOR,
            highlightcolor=ACCENT_COLOR,
            padx=10,
            pady=8,
            insertbackground=TEXT_COLOR,
        )
        self.invite_text.pack(fill="x")

        friend_buttons = tk.Frame(join_tab, background=CARD_BG)
        friend_buttons.pack(fill="x", pady=(10, 10))
        self.btn_paste = ttk.Button(friend_buttons, text="Paste from clipboard", command=self.on_paste_invite)
        self.btn_paste.pack(side="left")
        self.btn_connect = ttk.Button(friend_buttons, text="Connect", command=self.on_friend_connect, style="Accent.TButton")
        self.btn_connect.pack(side="left", padx=(6, 0))
        self.btn_disconnect = ttk.Button(friend_buttons, text="Disconnect", command=self.on_friend_disconnect, style="Danger.TButton")
        self.btn_disconnect.pack(side="left", padx=(6, 0))
        self.btn_files = ttk.Button(friend_buttons, text="Open shared folder", command=self.on_open_share_page)
        self.btn_files.pack(side="left", padx=(22, 0))
        self.btn_myip = ttk.Button(friend_buttons, text="Check my visible IP", command=self.on_check_my_ip)
        self.btn_myip.pack(side="left", padx=(6, 0))

        tk.Frame(join_tab, background="#e2e8f0", height=1).pack(fill="x", pady=(0, 10))

        self.friend_status = tk.Label(join_tab, text="Not connected", font=(FONT_UI, 11, "bold"), fg=AMBER_COLOR, bg=CARD_BG, anchor="w")
        self.friend_status.pack(fill="x")
        self.friend_detail = tk.Label(join_tab, text="", anchor="w", justify="left", wraplength=780, bg=CARD_BG, fg=TEXT_COLOR, font=(FONT_UI, 9))
        self.friend_detail.pack(fill="x", pady=(3, 0))
        friend_ping_row = tk.Frame(join_tab, background=CARD_BG)
        friend_ping_row.pack(fill="x", pady=(12, 0))
        tk.Label(friend_ping_row, text="Ping test to:", background=CARD_BG, foreground=TEXT_COLOR, font=(FONT_UI, 9)).pack(side="left")
        self.friend_ping_var = tk.StringVar(value="1.1.1.1")
        self.friend_ping_entry = ttk.Entry(friend_ping_row, textvariable=self.friend_ping_var, width=22)
        self.friend_ping_entry.pack(side="left", padx=8)
        self.btn_friend_ping = ttk.Button(friend_ping_row, text="Test ping", command=self.on_friend_ping)
        self.btn_friend_ping.pack(side="left")
        self.friend_ping_result = tk.Label(join_tab, text="", anchor="w", justify="left", wraplength=780, bg=CARD_BG, fg=TEXT_COLOR, font=(FONT_UI, 9))
        self.friend_ping_result.pack(fill="x", pady=(6, 0))

        # ============ Activity log ============
        log_head = tk.Frame(main, background=UI_BG)
        log_head.pack(fill="x")
        tk.Label(log_head, text="Activity", background=UI_BG, foreground=TEXT_COLOR, font=(FONT_UI, 10, "bold")).pack(side="left")
        tk.Label(log_head, text="   What the app is doing, newest at the bottom", background=UI_BG, foreground=MUTED_COLOR, font=(FONT_UI, 8)).pack(side="left", pady=(2, 0))
        self.btn_save_log = ttk.Button(log_head, text="Save log file", command=self.on_save_log)
        self.btn_save_log.pack(side="right")
        log_wrap = tk.Frame(main, background=BORDER_COLOR)
        log_wrap.pack(fill="both", expand=False, pady=(4, 0))
        self.log_text = ScrolledText(
            log_wrap,
            height=8,
            state="disabled",
            font=(FONT_MONO, 9),
            background="#ffffff",
            foreground="#334155",
            relief="flat",
            borderwidth=0,
            padx=10,
            pady=8,
            highlightthickness=0,
        )
        self.log_text.pack(fill="both", expand=True, padx=1, pady=1)
        self._append_log("IPShare %s is ready (build %s)." % (VERSION, BUILD))

    # ----- thread-safe UI helpers ------------------------------------------

    def ui_log(self, message: str) -> None:
        self.q.put(lambda: self._append_log(message))

    def _append_log(self, message: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", "[%s] %s\n" % (time.strftime("%H:%M:%S"), message))
        self.log_text.see("end")
        self.log_text.configure(state="disabled")
        try:
            log_path = data_dir() / "activity.log"
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write("[%s] %s\n" % (time.strftime("%Y-%m-%d"), message))
            if log_path.stat().st_size > 400000:
                keep = log_path.read_text(encoding="utf-8", errors="replace")[-150000:]
                log_path.write_text(keep, encoding="utf-8")
        except Exception:
            pass

    def _drain(self) -> None:
        try:
            while True:
                callback = self.q.get_nowait()
                try:
                    callback()
                except Exception as exc:  # keep the UI alive
                    self._append_log("Internal problem: %s" % exc)
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def start_task(self, title: str, func, on_done=None) -> None:
        if self.busy:
            return
        self.busy = True
        self._update_buttons()
        if title:
            self._append_log(title)

        def runner():
            result = None
            error = None
            try:
                result = func()
            except AppError as exc:
                error = exc
            except Exception as exc:  # noqa: BLE001 - unexpected errors are shown too
                error = exc
                try:
                    with open(data_dir() / "error.log", "a", encoding="utf-8") as fh:
                        fh.write("%s %r: %r\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), title, exc))
                except Exception:
                    pass

            def finish():
                self.busy = False
                if on_done is not None:
                    try:
                        on_done(result, error)
                    except Exception as exc:  # keep the UI alive
                        self._append_log("Internal problem: %s" % exc)
                if error is not None:
                    message = str(error) or error.__class__.__name__
                    self._append_log("Problem: " + message)
                    messagebox.showwarning("IPShare", message, parent=self.root)
                self._update_buttons()

            self.q.put(finish)

        threading.Thread(target=runner, daemon=True, name="ipshare-worker").start()

    def _update_buttons(self) -> None:
        busy = self.busy
        wg = self.wireguard_ready

        def state(condition: bool) -> str:
            return "normal" if condition else "disabled"

        self.btn_wg_install.configure(state=state(not busy))
        self.btn_wg_check.configure(state=state(not busy))
        self.btn_choose_folder.configure(state=state(not busy and not self.host_running))
        self.btn_open_folder.configure(state=state(not busy))
        self.btn_host_start.configure(state=state(not busy and wg and not self.host_running and not self.friend_running))
        self.btn_host_stop.configure(state=state(not busy and self.host_running))
        self.btn_invite.configure(state=state(not busy and self.host_running and bool(self.invite)))
        self.btn_new_invite.configure(state=state(not busy and wg and not self.host_running and not self.friend_running))
        self.btn_code.configure(state=state(not busy and self.host_running))
        self.btn_join_code.configure(state=state(not busy and wg and not self.friend_running and not self.host_running))
        self.btn_paste.configure(state=state(not busy))
        self.btn_connect.configure(state=state(not busy and wg and not self.friend_running and not self.host_running))
        self.btn_disconnect.configure(state=state(not busy and self.friend_running))
        self.btn_files.configure(state=state(not busy and self.friend_running))
        self.btn_myip.configure(state=state(not busy))
        self.btn_host_ping.configure(state=state(not busy))
        self.btn_friend_ping.configure(state=state(not busy))
        self.btn_save_log.configure(state=state(not busy))

    # ----- start-up cleanup ------------------------------------------------

    def _task_startup_cleanup(self):
        cleaned = []
        if wireguard_installed():
            for tunnel in (TUNNEL_HOST, TUNNEL_FRIEND):
                try:
                    if service_state(tunnel) is not None:
                        uninstall_tunnel(tunnel)
                        cleaned.append(tunnel)
                except Exception:
                    pass
            try:
                nat_netnat_remove()
            except Exception:
                pass
        settings = load_settings()
        if settings.get("ics_backup"):
            try:
                nat_ics_remove(TUNNEL_HOST)
                restore_ics_scope(settings["ics_backup"])
            except Exception:
                pass
            settings.pop("ics_backup", None)
            try:
                save_settings(settings)
            except Exception:
                pass
        return cleaned

    def _after_startup_cleanup(self, result, error):
        if result:
            self._append_log("Removed leftover tunnel from an earlier run: " + ", ".join(result))

    # ----- WireGuard install -----------------------------------------------

    def on_install_wireguard(self) -> None:
        self.start_task(
            "Installing WireGuard (the official installer will open)...",
            self._task_install_wireguard,
            self._after_wireguard_install,
        )

    def _task_install_wireguard(self):
        install_wireguard(self.ui_log)
        return wireguard_installed()

    def _after_wireguard_install(self, result, error) -> None:
        if error is not None:
            return
        if result:
            self._set_wireguard_ready()
            return
        self._append_log(
            "WireGuard is not installed yet. Finish the WireGuard setup window; this app notices when it is done. "
            "You can also install WireGuard yourself from " + WG_WEBSITE + "."
        )

    def on_check_wireguard(self) -> None:
        self.wireguard_ready = wireguard_installed()
        if self.wireguard_ready:
            self._set_wireguard_ready()
        else:
            messagebox.showinfo(
                "IPShare",
                "WireGuard is still not found at:\n%s\n\nInstall it with the button, or from %s"
                % (wireguard_exe(), WG_WEBSITE),
                parent=self.root,
            )

    def _set_wireguard_ready(self) -> None:
        self.wireguard_ready = True
        self.wg_banner.pack_forget()
        self._append_log("WireGuard is installed. You can start now.")
        self._update_buttons()

    # ----- host: start / stop ----------------------------------------------

    def on_host_start(self) -> None:
        share_dir_text = self.folder_var.get()
        self.host_stop_requested = False
        self.host_reconnect_tries = 0
        self.host_reconnect_at = 0.0
        self.start_task("Starting to share...", lambda: self._task_host_start(share_dir_text), self._after_host_start)

    def _task_host_start(self, share_dir_text: str):
        if not wireguard_installed():
            raise AppError("WireGuard is not installed yet. Close this message, then click 'Install WireGuard now'.")

        settings = load_settings()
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
        if changed:
            save_settings(settings)

        share_dir = Path(share_dir_text)
        share_dir.mkdir(parents=True, exist_ok=True)
        settings["share_dir"] = str(share_dir)
        save_settings(settings)

        self.nat_mode = None
        self.ics_backup = {}
        try:
            self.ui_log("Finding your public internet address...")
            public_ip = get_public_ip()
            endpoint = "%s:%d" % (public_ip, WG_PORT)
            invite = build_invite(settings, endpoint)

            conf_path = data_dir() / (TUNNEL_HOST + ".conf")
            conf_path.write_text(build_host_config(settings), encoding="utf-8")

            self.ui_log("Starting the secure tunnel...")
            install_tunnel(TUNNEL_HOST, conf_path)
            if not wait_local_address(HOST_ADDR, 25):
                raise AppError(
                    "The VPN tunnel did not come up. Check that WireGuard is installed and that no other "
                    "IPShare window is open, then try again."
                )

            self.ui_log("Turning on internet sharing for your friend...")
            try:
                nat_netnat_add()
                self.nat_mode = "netnat"
                if settings.pop("ics_backup", None) is not None:
                    save_settings(settings)
            except Exception as exc:
                self.ui_log("Windows NAT is not usable here (%s). Trying Internet Connection Sharing..." % short(exc, 140))
                self.ics_backup = nat_ics_add(TUNNEL_HOST)
                self.nat_mode = "ics"
                settings["ics_backup"] = self.ics_backup
                save_settings(settings)

            self.ui_log("Adding Windows Firewall rules...")
            firewall_ensure()
            firewall_allow_tunnel_ping()

            self.ui_log("Starting the shared folder...")
            self._start_share_server(share_dir)

            lan_ip = get_lan_ip()
            self.ui_log("Asking your router to open UDP port %d automatically (UPnP)..." % WG_PORT)
            upnp_ok, upnp_message, router_external_ip = upnp_add_port_mapping(WG_PORT, lan_ip)

            self.host_info = {
                "public_ip": public_ip,
                "lan_ip": lan_ip,
                "share_dir": str(share_dir),
                "upnp_ok": upnp_ok,
                "upnp_message": upnp_message,
                "router_external_ip": router_external_ip,
            }
            self.invite = invite
            return True
        except ManualShareError:
            # Keep the tunnel on, so the tunnel adapter is in the ncpa.cpl list for the manual step.
            self.nat_mode = "ics"
            self.ui_log(
                "Internet sharing needs one manual step. The tunnel '%s' stays on. Do the step in the message, "
                "then press 'Start sharing' again." % TUNNEL_HOST
            )
            raise
        except Exception:
            self.ui_log("Undoing the partial setup...")
            self._cleanup_host()
            raise

    def _after_host_start(self, result, error) -> None:
        self.host_ping_result.configure(text="")
        if error is not None:
            self.host_running = False
            self.invite = ""
            self._clear_code()
            self.host_status.configure(text="Not sharing", fg="#b45309")
            self.host_detail.configure(text="")
            self.host_friend.configure(text="")
            return
        self.host_running = True
        info = self.host_info
        self.host_status.configure(text="Sharing is ON", fg="#15803d")
        self.host_detail.configure(
            text="Your public IP: %s    |    Friend link: %s\nShared folder: %s"
            % (info["public_ip"], SHARE_URL, info["share_dir"])
        )
        self.host_friend.configure(text="Friend status: waiting for your friend to connect...")
        self._append_log("Sharing is on. Press 'Copy invite for friend' and send it to your friend.")
        if info["upnp_ok"]:
            self._append_log(info["upnp_message"])
            router_ip = info.get("router_external_ip")
            if router_ip and router_ip != info["public_ip"]:
                self._append_log(
                    "Note: your router reports WAN IP %s, but the internet sees %s. Your provider may use CGNAT "
                    "(shared address). If your friend cannot connect, this is the likely reason." % (router_ip, info["public_ip"])
                )
        else:
            self._append_log(info["upnp_message"])
            self._append_log(
                "If your friend cannot connect: open UDP port %d on your router, send it to this PC's local IP %s, "
                "or turn on UPnP in the router settings. Then press 'Stop sharing' and 'Start sharing' again."
                % (WG_PORT, info["lan_ip"])
            )
        self._append_log("File sharing: put files into the shared folder. Your friend opens %s after connecting." % SHARE_URL)
        self.on_new_code()

    # ----- host: 4-digit code for a friend ---------------------------------

    def _clear_code(self) -> None:
        self.join_code = ""
        self.join_session = ""
        self.join_code_until = 0.0
        self.join_code_seen = set()
        self.code_next_poll = 0.0
        if hasattr(self, "code_label"):
            self.code_label.configure(text="")

    def on_new_code(self) -> None:
        if not self.host_running:
            return
        if not (self.host_info or {}).get("public_ip"):
            messagebox.showwarning("IPShare", "Press 'Start sharing' first, then make a code.", parent=self.root)
            return
        code = make_join_code()
        session = secrets.token_hex(6)
        self.start_task(
            "Making a 4-digit code...",
            lambda: self._task_new_code(code, session),
            lambda result, error: self._after_new_code(code, session, result, error),
        )

    def _task_new_code(self, code: str, session: str):
        settings = load_settings()
        payload = {
            "app": "ipshare",
            "code": code,
            "kind": "host",
            "session": session,
            "host_pub": settings.get("host_pub", ""),
            "endpoint": "%s:%d" % (self.host_info.get("public_ip", ""), WG_PORT),
            "psk": settings.get("psk", ""),
        }
        code_publish(code, payload)
        return code

    def _after_new_code(self, code: str, session: str, result, error) -> None:
        if error is not None:
            self.code_label.configure(text="No code yet. Press 'New 4-digit code' to try again.")
            self._append_log(
                "Could not make a 4-digit code. Check your internet connection, then press 'New 4-digit code'."
            )
            return
        if not self.host_running:
            return
        self.join_code = code
        self.join_session = session
        self.join_code_until = time.time() + CODE_LIFETIME
        self.join_code_seen = set()
        self.code_next_poll = 0.0
        self.code_label.configure(text="4-digit code for your friend:  %s   (works once, 10 minutes)" % code)
        self._append_log(
            "4-digit code for your friend: %s. Your friend types it in their app and presses 'Join with code'."
            % code
        )
        self._append_log("You get a Yes/No question on this PC before your friend is allowed in.")

    def _start_code_poll(self, code: str) -> None:
        def work():
            messages = None
            try:
                messages = code_messages(code)
            except Exception:
                messages = None

            def apply():
                self.code_polling = False
                if messages and self.join_code == code:
                    self._handle_code_messages(code, messages)

            self.q.put(apply)

        threading.Thread(target=work, daemon=True, name="ipshare-code").start()

    def _publish_quiet(self, code: str, session: str, payload: dict) -> None:
        try:
            body = {"app": "ipshare", "code": code, "session": session}
            body.update(payload)
            code_publish(code, body)
        except Exception:
            pass

    def _handle_code_messages(self, code: str, messages) -> None:
        if not self.host_running or self.join_code != code or self.busy:
            return
        if time.time() >= self.join_code_until:
            return
        settings = load_settings()
        for message in messages:
            if message.get("kind") != "join" or message.get("session") != self.join_session:
                continue
            friend_pub = message.get("friend_pub")
            if not is_wg_key(friend_pub) or friend_pub == settings.get("friend_pub"):
                continue
            if friend_pub in self.join_code_seen:
                continue
            self.join_code_seen.add(friend_pub)
            allow = messagebox.askyesno(
                "IPShare",
                "Code %s: a friend wants to connect through your PC.\n\n"
                "Press Yes only if your friend is joining right now." % code,
                parent=self.root,
            )
            if allow:
                self._allow_code_friend(code, friend_pub)
            else:
                self._append_log("You said No to the join request for code %s." % code)
                threading.Thread(
                    target=self._publish_quiet,
                    args=(code, self.join_session, {"kind": "deny", "friend_pub": friend_pub}),
                    daemon=True,
                ).start()
            return

    def _allow_code_friend(self, code: str, friend_pub: str) -> None:
        session = self.join_session
        self.start_task(
            "Adding your friend to the tunnel...",
            lambda: self._task_code_allow(code, session, friend_pub),
            lambda result, error: self._after_code_allow(code, friend_pub, result, error),
        )

    def _task_code_allow(self, code: str, session: str, friend_pub: str):
        settings = load_settings()
        settings["friend_pub"] = friend_pub
        settings["friend_priv"] = ""
        if not settings.get("psk"):
            settings["psk"] = _b64(secrets.token_bytes(32))
        save_settings(settings)
        conf_path = data_dir() / (TUNNEL_HOST + ".conf")
        conf_path.write_text(build_host_config(settings), encoding="utf-8")
        self.ui_log("Your friend is joining. Restarting the tunnel with your friend's key...")
        with self.tunnel_lock:
            self._reconnect_host()
        if self._reconnect_warning:
            self.ui_log(self._reconnect_warning)
        try:
            code_publish(code, {
                "app": "ipshare",
                "code": code,
                "kind": "allow",
                "session": session,
                "friend_pub": friend_pub,
                "host_pub": settings.get("host_pub", ""),
            })
        except Exception as exc:
            raise AppError(
                "Your friend's key was added to the tunnel, but the answer could not be sent (%s). "
                "Press 'New 4-digit code' and ask your friend to try again." % short(exc, 100)
            )
        return True

    def _after_code_allow(self, code: str, friend_pub: str, result, error) -> None:
        if error is not None:
            return
        self.invite = ""
        self.join_code = ""
        self.join_session = ""
        self.join_code_until = 0.0
        self.code_label.configure(text="Friend joined with code %s." % code)
        self.host_friend.configure(text="Friend status: joining now. Their PC connects in a few seconds.")
        self._append_log(
            "Your friend joined with code %s. The tunnel was updated for their key, so the old invite stops working." % code
        )
        self._append_log("Press 'New 4-digit code' if another friend should join later.")

    def on_host_stop(self) -> None:
        self.host_stop_requested = True
        self.start_task("Stopping sharing...", self._task_host_stop, self._after_host_stop)

    def _cleanup_host(self):
        with self.tunnel_lock:
            return self._cleanup_host_locked()

    def _cleanup_host_locked(self):
        problems = []
        try:
            self._stop_share_server()
        except Exception as exc:
            problems.append("file server: %s" % short(exc, 100))
        if self.nat_mode == "ics":
            try:
                nat_ics_remove(TUNNEL_HOST)
            except Exception as exc:
                problems.append("internet sharing off: %s" % short(exc, 100))
            try:
                restore_ics_scope(self.ics_backup)
            except Exception:
                pass
        elif self.nat_mode == "netnat":
            try:
                nat_netnat_remove()
            except Exception as exc:
                problems.append("NAT off: %s" % short(exc, 100))
        self.nat_mode = None
        self.ics_backup = {}
        try:
            settings = load_settings()
            if settings.pop("ics_backup", None) is not None:
                save_settings(settings)
        except Exception:
            pass
        if wireguard_installed():
            try:
                uninstall_tunnel(TUNNEL_HOST)
            except Exception as exc:
                problems.append("tunnel off: %s" % short(exc, 100))
        return problems

    def _task_host_stop(self):
        problems = self._cleanup_host()
        if problems:
            self.ui_log("Some cleanup steps had problems: " + "; ".join(problems))
        return True

    def _after_host_stop(self, result, error) -> None:
        self.host_ping_result.configure(text="")
        self.host_stop_requested = False
        self.host_reconnect_tries = 0
        self.host_reconnect_at = 0.0
        self.host_running = False
        self.invite = ""
        self._clear_code()
        self.host_status.configure(text="Not sharing", fg="#b45309")
        self.host_detail.configure(text="")
        self.host_friend.configure(text="")
        if error is None:
            self._append_log("Sharing is off. The tunnel and internet sharing are stopped.")

    def on_save_log(self) -> None:
        self.start_task("Saving the log file...", self._task_save_log, self._after_save_log)

    def _task_save_log(self) -> str:
        lines = []
        lines.append("IPShare log")
        lines.append("Saved: %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        lines.append("Version: %s (build %s)" % (VERSION, BUILD))
        lines.append(
            "Mode: %s | host running: %s | friend connected: %s | WireGuard ready: %s"
            % (self.nat_mode or "-", self.host_running, self.friend_running, self.wireguard_ready)
        )
        lines.append("")
        lines.append("=== Activity log ===")
        lines.append(tail_text(data_dir() / "activity.log").strip() or "(empty)")
        lines.append("")
        lines.append("=== Problem details (error.log) ===")
        lines.append(tail_text(data_dir() / "error.log", 40000).strip() or "(no entries)")
        lines.append("")
        lines.append("=== PC information ===")
        lines.append(collect_diag_text())
        path = data_dir() / "ipshare-log.txt"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(path)

    def _after_save_log(self, result, error) -> None:
        if error is not None or not result:
            return
        path = result
        self._append_log("Log saved to: %s" % path)
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(path)
        except Exception:
            pass
        try:
            os.startfile(path)  # type: ignore[attr-defined]
        except Exception:
            try:
                subprocess.Popen(["notepad.exe", path])
            except Exception:
                pass
        try:
            messagebox.showinfo(
                "IPShare",
                "The log file is ready:\n%s\n\nThe path was copied. Send this file to your helper." % path,
                parent=self.root,
            )
        except Exception:
            pass

    def on_copy_invite(self) -> None:
        if not self.invite:
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.invite)
            self.root.update_idletasks()
            self.root.update()
        except Exception as exc:
            messagebox.showerror("IPShare", "Could not copy the invite to the clipboard: %s" % exc, parent=self.root)
            return
        try:
            (data_dir() / "invite.txt").write_text(self.invite, encoding="utf-8")
        except OSError:
            pass
        self._append_log("Invite copied to the clipboard and saved in %s." % (data_dir() / "invite.txt"))
        messagebox.showinfo(
            "IPShare",
            "Invite copied!\n\nPaste it to your friend in any chat app (WhatsApp, Discord, ...).\n\n"
            "Send it only to the friend you trust: whoever has this invite can use your internet "
            "connection and see your shared folder.",
            parent=self.root,
        )

    def on_new_invite(self) -> None:
        if not messagebox.askyesno(
            "IPShare",
            "Make a new invite?\n\nThe old invite stops working. Your friend must use the new invite "
            "(press 'Start sharing', then 'Copy invite for friend').",
            parent=self.root,
        ):
            return
        settings = load_settings()
        priv, pub = gen_keypair()
        settings["friend_priv"], settings["friend_pub"] = priv, pub
        settings["psk"] = _b64(secrets.token_bytes(32))
        save_settings(settings)
        self.invite = ""
        self._append_log("New invite keys made. Press 'Start sharing', then 'Copy invite for friend' and send the new invite.")

    def on_choose_folder(self) -> None:
        initial = self.folder_var.get()
        chosen = filedialog.askdirectory(parent=self.root, initialdir=initial, title="Choose the shared folder")
        if not chosen:
            return
        self.folder_var.set(chosen)
        settings = load_settings()
        settings["share_dir"] = chosen
        save_settings(settings)
        self._append_log("Shared folder set to: %s" % chosen)

    def on_open_folder(self) -> None:
        folder = Path(self.folder_var.get())
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            messagebox.showwarning("IPShare", "Could not create the shared folder:\n%s" % exc, parent=self.root)
            return
        try:
            os.startfile(str(folder))  # type: ignore[attr-defined]
        except Exception:
            webbrowser.open(folder.as_uri())

    # ----- shared folder server --------------------------------------------

    def _start_share_server(self, share_dir: Path) -> None:
        self._stop_share_server()
        try:
            server = ShareServer((HOST_ADDR, SHARE_PORT), share_dir)
        except OSError as exc:
            raise AppError(
                "Could not start file sharing on %s:%d (%s). Press 'Start sharing' again."
                % (HOST_ADDR, SHARE_PORT, short(exc, 100))
            )
        threading.Thread(target=server.serve_forever, name="ipshare-files", daemon=True).start()
        self.share_server = server

    def _stop_share_server(self) -> None:
        server, self.share_server = self.share_server, None
        if server is None:
            return
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass

    # ----- friend: connect / disconnect ------------------------------------

    def on_paste_invite(self) -> None:
        try:
            text = self.root.clipboard_get()
        except Exception:
            text = ""
        if not text.strip():
            messagebox.showinfo("IPShare", "The clipboard is empty. Copy the invite message from your friend first.", parent=self.root)
            return
        self.invite_text.delete("1.0", "end")
        self.invite_text.insert("1.0", text)

    def on_friend_connect(self) -> None:
        raw = self.invite_text.get("1.0", "end")
        try:
            parse_invite(raw)
        except AppError as exc:
            messagebox.showwarning("IPShare", str(exc), parent=self.root)
            return
        self.friend_stop_requested = False
        self.friend_reconnect_tries = 0
        self.friend_reconnect_at = 0.0
        ping_target = self.friend_ping_var.get().strip()
        if not is_valid_ping_target(ping_target):
            ping_target = "1.1.1.1"
        self.start_task(
            "Connecting to your friend's PC...",
            lambda: self._task_friend_connect(raw, ping_target),
            self._after_friend_connect,
        )

    def on_join_with_code(self) -> None:
        code = normalize_code(self.code_var.get())
        if not code:
            messagebox.showwarning("IPShare", "Type the 4-digit code from your friend (for example 2982).", parent=self.root)
            return
        if not self.wireguard_ready and not wireguard_installed():
            messagebox.showwarning("IPShare", "WireGuard is not installed yet. Click 'Install WireGuard now' first.", parent=self.root)
            return
        self.friend_stop_requested = False
        self.friend_reconnect_tries = 0
        self.friend_reconnect_at = 0.0
        ping_target = self.friend_ping_var.get().strip()
        if not is_valid_ping_target(ping_target):
            ping_target = "1.1.1.1"
        self.start_task(
            "Looking for your friend with code %s..." % code,
            lambda: self._task_join_code(code, ping_target),
            self._after_friend_connect,
        )

    def _task_join_code(self, code: str, ping_target: str):
        if not wireguard_installed():
            raise AppError("WireGuard is not installed yet. Close this message, then click 'Install WireGuard now'.")
        host_message = None
        deadline = time.time() + 25.0
        while time.time() < deadline:
            if self.friend_stop_requested:
                raise AppError("Stopped.")
            try:
                messages = code_messages(code)
            except Exception:
                messages = []
            for message in messages:
                if (
                    message.get("kind") == "host"
                    and is_wg_key(message.get("host_pub"))
                    and is_wg_key(message.get("psk"))
                    and isinstance(message.get("session"), str)
                    and len(message["session"]) >= 8
                    and isinstance(message.get("endpoint"), str)
                    and re.fullmatch(r"[0-9A-Za-z.\-:\[\]]+:\d{1,5}", message["endpoint"])
                ):
                    host_message = message
            if host_message is not None:
                break
            time.sleep(5.0)
        if host_message is None:
            raise AppError(
                "No one is sharing with code %s right now. Check the code, or ask your friend to press "
                "'New 4-digit code'." % code
            )
        session = host_message["session"]
        priv, pub = gen_keypair()
        self.ui_log("Code %s found. Asking your friend to allow the connection..." % code)
        code_publish(code, {"app": "ipshare", "code": code, "kind": "join", "session": session, "friend_pub": pub})
        answer = ""
        deadline = time.time() + 90.0
        while time.time() < deadline:
            if self.friend_stop_requested:
                raise AppError("Stopped.")
            time.sleep(6.0)
            try:
                messages = code_messages(code)
            except Exception:
                continue
            for message in messages:
                if message.get("session") != session or message.get("friend_pub") != pub:
                    continue
                if message.get("kind") == "allow":
                    answer = "allow"
                elif message.get("kind") == "deny":
                    answer = "deny"
            if answer:
                break
        if answer == "deny":
            raise AppError("Your friend pressed No to the join request. Check with your friend and try a new code.")
        if answer != "allow":
            raise AppError("Your friend did not allow the connection in time. Ask your friend for the code again.")
        self.ui_log("Your friend said Yes. Connecting now...")
        settings = {"friend_priv": priv, "host_pub": host_message["host_pub"], "psk": host_message["psk"]}
        raw = build_invite(settings, host_message["endpoint"])
        return self._task_friend_connect(raw, ping_target)

    def _task_friend_connect(self, raw_invite: str, ping_target: str):
        if not wireguard_installed():
            raise AppError("WireGuard is not installed yet. Close this message, then click 'Install WireGuard now'.")
        config_text = parse_invite(raw_invite)
        conf_path = data_dir() / (TUNNEL_FRIEND + ".conf")
        conf_path.write_text(config_text, encoding="utf-8")

        # 'Before' ping: measure now, while the internet still uses the normal direct connection.
        ping_result = {"target": ping_target, "before": None, "after": None, "leg": None}
        try:
            self.ui_log("Testing your ping to %s before connecting (this is your 'before' number)..." % ping_target)
            before_stats = ping_stats_ms(ping_target, count=3, timeout_ms=1200)
            if before_stats is not None:
                ping_result["before"] = before_stats["avg"]
                save_ping_baseline(ping_target, before_stats["avg"])
        except Exception as exc:
            self.ui_log("Could not test the ping before connecting (%s)." % short(exc, 120))

        self.ui_log("Starting the tunnel. Your internet will switch over to your friend's PC in a moment...")
        try:
            install_tunnel(TUNNEL_FRIEND, conf_path)
            if not wait_local_address(FRIEND_ADDR, 25):
                raise AppError(
                    "The VPN tunnel did not start. Check that WireGuard is installed and that no other IPShare "
                    "window is open on this PC, then try again."
                )
            firewall_allow_tunnel_ping()
            self.ui_log("Tunnel is on. Checking which IP address websites see now...")
            visible = None
            try:
                visible = get_public_ip(timeout=3.0)
            except Exception:
                visible = None

            # 'After' ping: the tunnel is up, so this ping goes through the friend's PC.
            self.ui_log("Testing your ping to %s through your friend's PC..." % ping_target)
            try:
                ping_result["after"] = ping_stats_ms(ping_target, count=3, timeout_ms=1200)
            except Exception:
                ping_result["after"] = None
            try:
                ping_result["leg"] = ping_stats_ms(HOST_ADDR, count=2, timeout_ms=1000)
            except Exception:
                ping_result["leg"] = None
            return {"visible": visible, "ping": ping_result}
        except Exception:
            try:
                uninstall_tunnel(TUNNEL_FRIEND)
            except Exception:
                pass
            raise

    def _after_friend_connect(self, result, error) -> None:
        if error is not None:
            self.friend_ping_result.configure(text="")
            self.friend_running = False
            self.friend_visible_ip = ""
            self.friend_status.configure(text="Not connected", fg="#b45309")
            self.friend_detail.configure(text="")
            return
        self.friend_running = True
        visible = result.get("visible") if isinstance(result, dict) else None
        self.friend_visible_ip = visible or ""
        self.friend_status.configure(text="Connected through your friend's PC", fg="#15803d")
        if visible:
            self._append_log("Connected. Websites now see you as %s (your friend's internet address)." % visible)
        else:
            self._append_log(
                "Tunnel is on, but the internet check did not get an answer yet. Check that your friend's app "
                "says 'Sharing is ON' and that you used their newest invite."
            )
        ping = result.get("ping") if isinstance(result, dict) else None
        if isinstance(ping, dict):
            text = format_friend_ping_text(ping["target"], ping["after"], True, ping["leg"], ping["before"])
            self.friend_ping_result.configure(text=text)
            self._append_log("Ping test: " + text)
        else:
            self.friend_ping_result.configure(text="")
        self.friend_detail.configure(text="Checking the connection to your friend's PC...")
        self._append_log("Open the shared folder in your browser: " + SHARE_URL)

    def on_friend_disconnect(self) -> None:
        self.friend_stop_requested = True
        self.start_task("Disconnecting...", self._task_friend_disconnect, self._after_friend_disconnect)

    def _task_friend_disconnect(self):
        with self.tunnel_lock:
            uninstall_tunnel(TUNNEL_FRIEND)
        return True

    def _after_friend_disconnect(self, result, error) -> None:
        self.friend_ping_result.configure(text="")
        self.friend_stop_requested = False
        self.friend_reconnect_tries = 0
        self.friend_reconnect_at = 0.0
        self.friend_running = False
        self.friend_visible_ip = ""
        self.friend_status.configure(text="Not connected", fg="#b45309")
        self.friend_detail.configure(text="")
        if error is None:
            self._append_log("Disconnected. Your normal internet connection is back.")

    def on_open_share_page(self) -> None:
        webbrowser.open(SHARE_URL)

    def on_check_my_ip(self) -> None:
        self.start_task("Checking which IP address websites see...", lambda: get_public_ip(timeout=6.0), self._after_check_my_ip)

    def _after_check_my_ip(self, result, error) -> None:
        if error is None and result:
            self._append_log("Websites currently see you as: %s" % result)
            messagebox.showinfo("IPShare", "Websites currently see you as:\n\n%s" % result, parent=self.root)

    # ----- ping / latency test ----------------------------------------------

    def on_host_ping(self) -> None:
        target = self.host_ping_var.get().strip()
        if not is_valid_ping_target(target):
            messagebox.showwarning(
                "IPShare", "Type an address to ping, for example 1.1.1.1 or a game server address.", parent=self.root
            )
            return
        host_running = self.host_running
        self.start_task(
            "Testing ping from your PC to %s..." % target,
            lambda: self._task_host_ping(target, host_running),
            self._after_host_ping,
        )

    def _task_host_ping(self, target: str, host_running: bool):
        stats = ping_stats_ms(target)
        leg = ping_stats_ms(FRIEND_ADDR, count=3, timeout_ms=1000) if host_running else None
        return {"target": target, "stats": stats, "leg": leg, "host_running": host_running}

    def _after_host_ping(self, result, error) -> None:
        if error is not None or not isinstance(result, dict):
            return
        target = result["target"]
        stats = result["stats"]
        parts = []
        if not stats:
            parts.append("From your PC to %s: no reply. Check the address." % target)
        else:
            parts.append(
                "From your PC to %s: %s. Your friend's traffic gets this delay from your PC to %s."
                % (target, ping_text(stats), target)
            )
        if result["host_running"]:
            leg = result["leg"]
            if not leg:
                parts.append("Tunnel to your friend's PC: no reply yet (your friend is not connected).")
            else:
                parts.append("Tunnel to your friend's PC: %s. Your friend gets this extra delay on top." % ping_text(leg))
        text = " ".join(parts)
        self.host_ping_result.configure(text=text)
        self._append_log("Ping test: " + text)

    def on_friend_ping(self) -> None:
        target = self.friend_ping_var.get().strip()
        if not is_valid_ping_target(target):
            messagebox.showwarning(
                "IPShare", "Type an address to ping, for example 1.1.1.1 or a game server address.", parent=self.root
            )
            return
        connected = self.friend_running
        self.start_task(
            "Testing ping to %s..." % target,
            lambda: self._task_friend_ping(target, connected),
            self._after_friend_ping,
        )

    def _task_friend_ping(self, target: str, connected: bool):
        stats = ping_stats_ms(target)
        leg = ping_stats_ms(HOST_ADDR, count=3, timeout_ms=1000) if connected else None
        baseline = None
        if connected:
            baseline = get_saved_ping_baseline(target)
        elif stats is not None:
            save_ping_baseline(target, stats["avg"])
        return {"target": target, "stats": stats, "leg": leg, "connected": connected, "baseline": baseline}

    def _after_friend_ping(self, result, error) -> None:
        if error is not None or not isinstance(result, dict):
            return
        text = format_friend_ping_text(
            result["target"], result["stats"], bool(result["connected"]), result["leg"], result["baseline"]
        )
        self.friend_ping_result.configure(text=text)
        self._append_log("Ping test: " + text)

    # ----- periodic friend/tunnel status -----------------------------------

    def _tick(self) -> None:
        try:
            if not self.wireguard_ready and wireguard_installed():
                self._set_wireguard_ready()
            if (
                not self.busy
                and not self.polling
                and not self.reconnecting
                and (self.host_running or self.friend_running)
                and wireguard_installed()
            ):
                self.polling = True
                mode = "host" if self.host_running else "friend"
                pubkey = load_settings().get("friend_pub") if mode == "host" else None
                tunnel = TUNNEL_HOST if mode == "host" else TUNNEL_FRIEND
                address = HOST_ADDR if mode == "host" else FRIEND_ADDR

                def work(mode=mode, pubkey=pubkey, tunnel=tunnel, address=address):
                    healthy = address_exists(address)
                    age = tunnel_handshake_age(tunnel, pubkey) if healthy else None

                    def apply():
                        self.polling = False
                        if healthy:
                            self._apply_handshake(mode, age)
                        else:
                            self._handle_tunnel_dropped(mode)

                    self.q.put(apply)

                threading.Thread(target=work, daemon=True, name="ipshare-status").start()
            if self.host_running and self.join_code and time.time() >= self.join_code_until and not self.busy:
                expired = self.join_code
                self.join_code = ""
                self.join_session = ""
                self.join_code_until = 0.0
                self.code_label.configure(text="The code has expired. Press 'New 4-digit code' for a new one.")
                self._append_log("The 4-digit code %s has expired." % expired)
            if (
                self.host_running
                and self.join_code
                and not self.code_polling
                and not self.busy
                and not self.reconnecting
                and time.time() < self.join_code_until
                and time.time() >= self.code_next_poll
            ):
                self.code_polling = True
                self.code_next_poll = time.time() + 6.0
                self._start_code_poll(self.join_code)
        finally:
            self.root.after(3000, self._tick)

    def _apply_handshake(self, mode: str, age) -> None:
        if mode == "host":
            if not self.host_running:
                return
            if age is None:
                text = "Friend status: not connected yet. Send them the newest invite and ask them to press Connect."
            elif age <= 180:
                text = "Friend status: CONNECTED (last contact %d s ago). Their traffic is using your internet now." % age
            else:
                text = "Friend status: not connected (last contact %d min ago)." % max(1, age // 60)
            self.host_friend.configure(text=text)
        else:
            if not self.friend_running:
                return
            if age is None:
                contact = (
                    "Tunnel is ON, but your friend's PC has not answered yet. Check that their app says "
                    "'Sharing is ON' and that you pasted their newest invite."
                )
            elif age <= 180:
                contact = "Connected to your friend's PC (last contact %d s ago)." % age
            else:
                contact = "No contact with your friend's PC for %d min. Check that their PC and app are still on." % max(1, age // 60)
            parts = [contact]
            if self.friend_visible_ip:
                parts.append("Websites see you as %s." % self.friend_visible_ip)
            self.friend_detail.configure(text=" ".join(parts))

    # ----- automatic reconnect when the tunnel drops ------------------------

    def _handle_tunnel_dropped(self, mode: str) -> None:
        now = time.time()
        if mode == "host":
            if not self.host_running or self.host_stop_requested or now < self.host_reconnect_at:
                return
            self.host_status.configure(text="Tunnel dropped - reconnecting...", fg="#b45309")
            self.host_friend.configure(text="Tunnel dropped. Reconnecting automatically...")
        else:
            if not self.friend_running or self.friend_stop_requested or now < self.friend_reconnect_at:
                return
            self.friend_status.configure(text="Tunnel dropped - reconnecting...", fg="#b45309")
            self.friend_detail.configure(text="Tunnel dropped. Reconnecting automatically...")
        # The ping result boxes are left as they are on purpose, so the ping test stays visible.
        self._start_reconnect(mode)

    def _start_reconnect(self, mode: str) -> None:
        if mode == "host":
            self.host_reconnect_tries += 1
            attempts = self.host_reconnect_tries
        else:
            self.friend_reconnect_tries += 1
            attempts = self.friend_reconnect_tries
        self.reconnecting = mode
        self._append_log("Tunnel dropped. Reconnecting automatically (try %d)..." % attempts)
        lock = self.tunnel_lock

        def runner():
            result = None
            error = None
            try:
                with lock:
                    if mode == "host":
                        if self.host_stop_requested or not self.host_running:
                            result = "cancelled"
                        else:
                            self._reconnect_host()
                            result = "ok"
                    else:
                        if self.friend_stop_requested or not self.friend_running:
                            result = "cancelled"
                        else:
                            self._reconnect_friend()
                            result = "ok"
            except Exception as exc:
                error = exc

            def finish():
                self.reconnecting = None
                if mode == "host":
                    self._finish_reconnect_host(result, error)
                else:
                    self._finish_reconnect_friend(result, error)

            self.q.put(finish)

        threading.Thread(target=runner, daemon=True, name="ipshare-reconnect").start()

    def _reconnect_host(self) -> None:
        conf_path = data_dir() / (TUNNEL_HOST + ".conf")
        if not conf_path.exists():
            raise AppError("The saved tunnel settings are missing. Press 'Stop sharing' and 'Start sharing' again.")
        self._reconnect_warning = ""
        install_tunnel(TUNNEL_HOST, conf_path)
        if not wait_local_address(HOST_ADDR, 20):
            raise AppError("The tunnel did not come back.")
        if self.nat_mode == "netnat":
            nat_netnat_add()
        elif self.nat_mode == "ics":
            nat_ics_add(TUNNEL_HOST)  # keep the original ScopeAddress backup in self.ics_backup
        firewall_allow_tunnel_ping()
        share_dir = (
            self.host_info.get("share_dir")
            or load_settings().get("share_dir")
            or str(Path.home() / "Downloads" / "IPShare")
        )
        try:
            self._start_share_server(Path(share_dir))
        except Exception as exc:
            self._reconnect_warning = (
                "File sharing could not restart (%s). Press 'Stop sharing' and 'Start sharing' to fix it."
                % short(exc, 120)
            )

    def _reconnect_friend(self) -> None:
        conf_path = data_dir() / (TUNNEL_FRIEND + ".conf")
        if not conf_path.exists():
            raise AppError("The saved invite is missing. Paste the invite and press Connect again.")
        install_tunnel(TUNNEL_FRIEND, conf_path)
        if not wait_local_address(FRIEND_ADDR, 20):
            raise AppError("The tunnel did not come back.")

    def _finish_reconnect_host(self, result, error) -> None:
        if not self.host_running or self.host_stop_requested:
            return
        if result == "ok":
            self.host_reconnect_tries = 0
            self.host_reconnect_at = 0.0
            self.host_status.configure(text="Sharing is ON", fg="#15803d")
            self.host_friend.configure(text="Tunnel was down and is back. Reconnected automatically.")
            self._append_log("Tunnel is back. Reconnected automatically; your friend's internet works again.")
            if self._reconnect_warning:
                self._append_log(self._reconnect_warning)
                self._reconnect_warning = ""
            return
        if result == "cancelled":
            return
        message = short(str(error) or error.__class__.__name__, 140)
        delay = reconnect_delay(self.host_reconnect_tries)
        self.host_reconnect_at = time.time() + delay
        self.host_friend.configure(text="Reconnect failed (%s). Next try in %d s..." % (message, delay))
        self._append_log("Reconnect failed (%s). Next try in %d s." % (message, delay))

    def _finish_reconnect_friend(self, result, error) -> None:
        if not self.friend_running or self.friend_stop_requested:
            return
        if result == "ok":
            self.friend_reconnect_tries = 0
            self.friend_reconnect_at = 0.0
            self.friend_status.configure(text="Connected through your friend's PC", fg="#15803d")
            self.friend_detail.configure(text="Tunnel was down and is back. Reconnected automatically.")
            self._append_log("Tunnel is back. Reconnected automatically; your internet works again.")
            return
        if result == "cancelled":
            return
        message = short(str(error) or error.__class__.__name__, 140)
        delay = reconnect_delay(self.friend_reconnect_tries)
        self.friend_reconnect_at = time.time() + delay
        self.friend_detail.configure(text="Reconnect failed (%s). Next try in %d s..." % (message, delay))
        self._append_log("Reconnect failed (%s). Next try in %d s." % (message, delay))

    # ----- close -----------------------------------------------------------

    def on_close(self) -> None:
        if self.busy:
            messagebox.showinfo("IPShare", "IPShare is still working. Wait until it finishes, then close the window.", parent=self.root)
            return
        if self.host_running:
            if not messagebox.askyesno(
                "IPShare",
                "Sharing is still ON.\n\nStop sharing and close IPShare? Your friend will be disconnected.",
                parent=self.root,
            ):
                return
            self._append_log("Stopping sharing before closing...")
            self.host_stop_requested = True
            try:
                self.root.update_idletasks()
                self._cleanup_host()
            except Exception:
                pass
            self.host_running = False
        if self.friend_running:
            if not messagebox.askyesno(
                "IPShare",
                "You are still connected through your friend's PC.\n\nDisconnect and close IPShare? "
                "Your normal internet connection will come back.",
                parent=self.root,
            ):
                return
            self.friend_stop_requested = True
            try:
                self.root.update_idletasks()
                with self.tunnel_lock:
                    uninstall_tunnel(TUNNEL_FRIEND)
            except Exception:
                pass
            self.friend_running = False
        self.root.destroy()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> int:
    if not is_windows():
        print("IPShare runs on Windows 10 and 11 only.")
        return 1
    if not elevate_if_needed():
        return 0
    enable_dpi_awareness()
    if tk is None:
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                None,
                "The Python installation on this PC does not include Tkinter, which IPShare needs to show its window.\n\n"
                "Install Python 3 from https://www.python.org/downloads/ (the default options include Tkinter), "
                "then start IPShare again.",
                "IPShare",
                0x10,
            )
        except Exception:
            print("Tkinter is missing. Install Python 3 from python.org with the default options.")
        return 1
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
