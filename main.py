#----------------------------------------------------
# PCap Analyzer - A forensic tool to analyze PCAP files
# and detect suspicious network activity.
# (c) 2026, Rui Pinto
#----------------------------------------------------
# Before running, install the required packages:
# 
# pip install PySide6, scapy
#
# Usage:
# python main.py
#----------------------------------------------------

import os
import re
import sys
import math
import base64
import random
import csv
import html
import zlib
import hashlib
import ipaddress
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote_plus

from scapy.all import (
    PcapReader, IP, IPv6, TCP, UDP,
    ICMP, DNS, ARP, Ether, DHCP, BOOTP, Raw
)

try:
    from scapy.layers.kerberos import KRB_AS_REQ
except Exception:  # older scapy versions may not have Kerberos support
    KRB_AS_REQ = None

from PySide6.QtCore import (
    Qt, QThread, Signal, QSettings, QTimer,
    QAbstractTableModel, QModelIndex, QPointF, QRectF,
    QBuffer, QByteArray, QIODevice
)
from PySide6.QtGui import (
    QColor, QPainter, QPixmap, QImage, QPen, QFont, QIcon,
    QLinearGradient, QRadialGradient, QPainterPath
)
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout,
    QHBoxLayout, QPushButton, QLabel, QFileDialog,
    QTableView, QAbstractItemView, QTabWidget,
    QComboBox, QLineEdit, QTextEdit, QStatusBar,
    QMessageBox, QHeaderView, QCheckBox,
    QScrollArea, QSplitter, QProgressBar, QTextBrowser
)


APP_NAME = "PCap Analyzer"

FIELDS = {
    "Timestamp": "time",
    "Source IP": "src",
    "Destination IP": "dst",
    "Source Port": "sport",
    "Destination Port": "dport",
    "Protocol": "protocol",
    "Packet Size": "size",
    "Username": "username",
    "Domain": "domain",
    "Full Identity": "identity",
    "Detection Source": "identity_source",
    "Hostname": "hostname",
    "DNS Query": "dns_query",
    "MAC Address": "mac",
    "TCP Flags": "tcp_flags",
    "Packet Summary": "summary",
}


CYBER = """
QWidget {
    color: #d7e3f4;
    font-size: 13px;
}
QMainWindow, QDialog, QMessageBox {
    background: #070d1a;
}
QLabel, QCheckBox, QSplitter {
    background: transparent;
}
QLabel#appTitle {
    color: #38bdf8;
}
QLabel#appSubtitle {
    color: #7dd3fc;
}
QLabel#statCard {
    background: rgba(14, 40, 70, 190);
    border: 1px solid #1e4d7a;
    border-radius: 8px;
    padding: 8px 12px;
    font-weight: bold;
    color: #e0f2fe;
}
QPushButton {
    background: rgba(14, 40, 70, 210);
    color: #e0f2fe;
    border: 1px solid #0ea5e9;
    padding: 9px;
    border-radius: 6px;
    font-weight: bold;
}
QPushButton:hover {
    background: rgba(14, 116, 144, 230);
}
QPushButton:disabled {
    color: #64748b;
    border-color: #334155;
}
QLineEdit, QComboBox, QTextEdit, QTextBrowser, QTableView {
    background: rgba(8, 18, 34, 225);
    color: #e2e8f0;
    border: 1px solid #1e4d7a;
    padding: 5px;
    selection-background-color: #0e7490;
}
QComboBox QAbstractItemView {
    background: #0b1628;
    color: #e2e8f0;
}
QScrollArea, QScrollArea > QWidget > QWidget {
    background: rgba(8, 18, 34, 200);
    border: 1px solid #1e4d7a;
}
QHeaderView::section {
    background: #0f2f52;
    color: #e0f2fe;
    border: 0px;
    border-right: 1px solid #1e4d7a;
    padding: 7px;
}
QTableCornerButton::section {
    background: #0f2f52;
}
QTabWidget::pane {
    border: 1px solid #1e4d7a;
    background: rgba(8, 18, 34, 160);
}
QTabBar::tab {
    background: rgba(15, 47, 82, 200);
    color: #bae6fd;
    padding: 10px 18px;
    border: 1px solid #1e4d7a;
}
QTabBar::tab:selected {
    background: #0e7490;
    color: white;
}
QProgressBar {
    background: rgba(8, 18, 34, 220);
    border: 1px solid #1e4d7a;
    border-radius: 5px;
    text-align: center;
    color: white;
}
QProgressBar::chunk {
    background: #0ea5e9;
    border-radius: 5px;
}
QStatusBar {
    background: rgba(5, 10, 20, 230);
    color: #7dd3fc;
}
QToolTip {
    background: #0b1628;
    color: white;
    border: 1px solid #0ea5e9;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 2px solid #38bdf8;
    border-radius: 4px;
    background: #0b1628;
}
QCheckBox::indicator:checked {
    background: #0ea5e9;
}
"""


DARK = """
QWidget {
    background: #171c28;
    color: #e5eaf2;
    font-size: 13px;
}
QPushButton {
    background: #303d52;
    border: 1px solid #43516a;
    padding: 9px;
    border-radius: 6px;
}
QPushButton:hover {
    background: #405574;
}
QLineEdit, QComboBox, QTextEdit, QTableView {
    background: #222b3b;
    color: #e5eaf2;
    border: 1px solid #3d4b60;
    padding: 5px;
}
QHeaderView::section {
    background: #303d52;
    padding: 8px;
}
QTabBar::tab {
    background: #252e3e;
    padding: 10px 18px;
}
QTabBar::tab:selected {
    background: #405574;
}
QGroupBox {
    border: 1px solid #43516a;
    border-radius: 7px;
    margin-top: 10px;
    padding: 10px;
}

QCheckBox {
    spacing: 9px;
    color: #e5eaf2;
    padding: 4px;
}

QCheckBox::indicator {
    width: 17px;
    height: 17px;
    border: 2px solid #94a3b8;
    border-radius: 4px;
    background-color: #222b3b;
}

QCheckBox::indicator:hover {
    border: 2px solid #60a5fa;
    background-color: #334155;
}

QCheckBox::indicator:checked {
    background-color: #3b82f6;
    color: white;
    border: 2px solid #93c5fd;
    image: url(none);
}

QCheckBox::indicator:unchecked {
    background-color: #222b3b;
}

QCheckBox::indicator:checked:hover {
    background-color: #2563eb;
    border: 2px solid #93c5fd;
}
"""


LIGHT = """
QWidget {
    background: #f1f5f9;
    color: #1e293b;
    font-size: 13px;
}
QPushButton {
    background: #e2e8f0;
    border: 1px solid #cbd5e1;
    padding: 9px;
    border-radius: 6px;
}
QPushButton:hover {
    background: #cbd5e1;
}
QLineEdit, QComboBox, QTextEdit, QTableView {
    background: white;
    color: #1e293b;
    border: 1px solid #cbd5e1;
    padding: 5px;
}
QHeaderView::section {
    background: #e2e8f0;
    padding: 8px;
}
QTabBar::tab {
    background: #e2e8f0;
    padding: 10px 18px;
}
QTabBar::tab:selected {
    background: #bfdbfe;
}
QGroupBox {
    border: 1px solid #cbd5e1;
    border-radius: 7px;
    margin-top: 10px;
    padding: 10px;
}
"""


# ====================================================================
#  FORENSIC ANALYSIS
# ====================================================================

# Known legitimate domains (not classified as suspicious)
SAFE_SUFFIXES = (
    "microsoft.com", "windows.com", "windows.net", "live.com",
    "msn.com", "bing.com", "office.com", "office.net",
    "officeapps.live.com", "microsoftonline.com", "skype.com",
    "azureedge.net", "azure.com", "akamaized.net", "akamai.net",
    "akamaiedge.net", "msftconnecttest.com", "msftncsi.com",
    "windowsupdate.com", "msedge.net", "sharepoint.com",
    "google.com", "googleapis.com", "gstatic.com", "youtube.com",
    "googleusercontent.com", "gvt1.com", "gvt2.com", "ggpht.com",
    "doubleclick.net", "googlevideo.com",
    "cloudflare.com", "cloudflareinsights.com", "cloudflare-ech.com",
    "adobedtm.com", "adobe.com", "apple.com", "icloud.com",
    "mozilla.org", "mozilla.net", "digicert.com", "amazonaws.com",
    "facebook.com", "fbcdn.net", "github.com",
)

# Suspicious TLDs used many times in malware campaigns / disposable domains
SUSPICIOUS_TLDS = (
    ".su", ".cyou", ".sbs", ".lat", ".cc", ".top", ".xyz", ".icu",
    ".click", ".shop", ".online", ".site", ".buzz", ".rest",
    ".monster", ".pw", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip",
    ".mov", ".bond", ".cfd", ".quest", ".autos", ".beauty",
)

# Typical words found in fake download / phishing sites
SUSPICIOUS_WORDS = (
    "file", "mega", "hub", "download", "crack", "free", "keygen",
    "security", "firewall", "verify", "captcha", "update", "setup",
)

SEVERITY_COLORS = {
    "Critical": "#dc2626",
    "High": "#ea580c",
    "Medium": "#ca8a04",
    "Info": "#2563eb",
}

# Light background for report rows, by severity
SEVERITY_TINTS = {
    "Critical": "#fee2e2",
    "High": "#ffedd5",
    "Medium": "#fef9c3",
}

# Colors for rows in the packets table (white text)
SEVERITY_ROW_COLORS = {
    "Critical": "#b91c1c",
    "High": "#c2410c",
    "Medium": "#a16207",
}

SEVERITY_RANK = {"Info": 0, "Medium": 1, "High": 2, "Critical": 3}

# Signatures (magic bytes) to identify files in HTTP
FILE_MAGIC = (
    (b"MZ", "Windows Executable (.exe / .dll)"),
    (b"PK\x03\x04", "ZIP File (or .docx/.xlsx/.jar)"),
    (b"Rar!", "RAR File"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip File"),
    (b"\xd0\xcf\x11\xe0", "MSI Installer / old Office Document"),
    (b"%PDF", "PDF Document"),
    (b"\x1f\x8b", "GZIP File"),
)


def utc_dt(t):
    return datetime.fromtimestamp(float(t), timezone.utc)


def fmt_time(t):
    return utc_dt(t).strftime("%H:%M:%S") if t else "-"


def fmt_datetime(t):
    return utc_dt(t).strftime("%Y-%m-%d %H:%M:%S") if t else "-"


def fmt_bytes(n):
    if n >= 1024 ** 2:
        return f"{n / 1024 ** 2:.2f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def defang(text):
    """Transform domains/URLs non clickable (good practice in reports)."""
    return str(text).replace("http://", "hxxp://") \
                    .replace("https://", "hxxps://").replace(".", "[.]")


def is_internal(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (a.is_private and not a.is_multicast and not a.is_unspecified
            and not a.is_loopback and not a.is_link_local
            and str(a) != "255.255.255.255")


def to_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00 ")
    return str(value)


def parse_sni(b):
    """Extract the server name (SNI) from a TLS Client"""
    if len(b) < 44 or b[0] != 0x16 or b[5] != 0x01:
        return None
    try:
        pos = 43
        pos += 1 + b[pos]
        pos += 2 + int.from_bytes(b[pos:pos + 2], "big")
        pos += 1 + b[pos]
        end = pos + 2 + int.from_bytes(b[pos:pos + 2], "big")
        pos += 2
        while pos + 4 <= min(end, len(b)):
            ext = int.from_bytes(b[pos:pos + 2], "big")
            length = int.from_bytes(b[pos + 2:pos + 4], "big")
            if ext == 0:
                n = int.from_bytes(b[pos + 7:pos + 9], "big")
                return b[pos + 9:pos + 9 + n].decode("ascii", "replace")
            pos += 4 + length
    except IndexError:
        return None
    return None


def split_http(data):
    """Splits a reconstructed TCP stream into HTTP messages."""
    messages = []
    pos = 0
    while pos < len(data):
        head_end = data.find(b"\r\n\r\n", pos)
        if head_end < 0:
            break
        lines = data[pos:head_end].decode("latin-1").split("\r\n")
        first = lines[0]
        headers = {}
        for line in lines[1:]:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
        start = head_end + 4

        if "chunked" in headers.get("transfer-encoding", "").lower():
            body = b""
            p = start
            while True:
                le = data.find(b"\r\n", p)
                if le < 0:
                    p = len(data)
                    break
                try:
                    n = int(data[p:le].split(b";")[0], 16)
                except ValueError:
                    p = len(data)
                    break
                p = le + 2
                if n == 0:
                    p += 2
                    break
                body += data[p:p + n]
                p += n + 2
            end = p
        elif "content-length" in headers:
            try:
                n = int(headers["content-length"])
            except ValueError:
                n = 0
            body = data[start:start + n]
            end = start + n
        elif first.startswith("HTTP/"):
            nxt = data.find(b"HTTP/1.", start)
            end = nxt if nxt >= 0 else len(data)
            body = data[start:end]
        else:
            end = start
            body = b""

        encoding = headers.get("content-encoding", "").lower()
        if body and ("gzip" in encoding or "deflate" in encoding):
            try:
                body = zlib.decompressobj(47).decompress(body)
            except zlib.error:
                pass

        messages.append((first, headers, body))
        pos = max(end, pos + 1)
    return messages


class ForensicCollector:
    """Collects evidence packet by packet and produces conclusions."""

    MAX_STREAM = 512 * 1024
    MAX_STREAMS = 500

    def __init__(self):
        self.count = 0
        self.first = None
        self.last = None

        self.host_macs = defaultdict(set)
        self.mac_hostname = {}
        self.ip_hostname = {}
        self.dhcp_events = []
        self.dhcp_servers = set()
        self.routers = set()

        self.krb_events = {}
        self.kerberos_servers = set()
        self.ldap_servers = set()
        self.realms = set()
        self.ad_domains = set()
        self.host_users = defaultdict(set)

        self.dns_first = {}
        self.dns_answers = defaultdict(set)
        self.ip_domains = defaultdict(set)

        self.sni = {}
        self.flows = {}
        self.http = []
        self.streams = {}

    # ---------------------------------------------------------------
    def feed(self, p):
        t = float(p.time)
        self.count += 1
        if self.first is None:
            self.first = t
        self.last = t

        if IP in p:
            src, dst = p[IP].src, p[IP].dst
        elif IPv6 in p:
            src, dst = p[IPv6].src, p[IPv6].dst
        else:
            return

        if Ether in p and is_internal(src):
            self.host_macs[src].add(p[Ether].src)

        if DHCP in p:
            self._dhcp(p, t, src)

        if KRB_AS_REQ is not None and KRB_AS_REQ in p:
            self._kerberos(p, t, src, dst)

        if TCP in p:
            self._tcp(p, t, src, dst)
        elif UDP in p and DNS in p:
            self._dns(p, t, src)

    def _dhcp(self, p, t, src):
        opts = {o[0]: o[1] for o in p[DHCP].options if isinstance(o, tuple)}
        mtype = opts.get("message-type")
        mac = p[Ether].src if Ether in p else "-"
        if mtype in (1, 3) and "hostname" in opts:
            name = to_text(opts["hostname"])
            ip = opts.get("requested_addr", src)
            self.mac_hostname[mac] = name
            if is_internal(str(ip)):
                self.ip_hostname[str(ip)] = name
            if not any(e[2] == name for e in self.dhcp_events):
                self.dhcp_events.append((t, mac, name, str(ip)))
        if mtype in (2, 5):
            self.dhcp_servers.add(str(opts.get("server_id", src)))
            router = opts.get("router")
            if router:
                self.routers.update(router if isinstance(router, list)
                                    else [router])
            if BOOTP in p and p[BOOTP].yiaddr != "0.0.0.0":
                cmac = ":".join(f"{x:02x}" for x in bytes(p[BOOTP].chaddr)[:6])
                if cmac in self.mac_hostname:
                    self.ip_hostname[p[BOOTP].yiaddr] = self.mac_hostname[cmac]

    def _kerberos(self, p, t, src, dst):
        try:
            body = p[KRB_AS_REQ].reqBody
            user = "/".join(to_text(x.val) for x in body.cname.nameString)
            realm = to_text(body.realm.val)
        except Exception:
            return
        self.kerberos_servers.add(dst)
        self.realms.add(realm.upper())
        if user and not user.endswith("$"):
            self.host_users[src].add(user)
            self.krb_events.setdefault((src, user), (t, realm))

    def _dns(self, p, t, src):
        dns = p[DNS]
        qd = dns.qd
        if isinstance(qd, list):
            qd = qd[0] if qd else None
        if qd is None:
            return
        name = to_text(qd.qname).rstrip(".").lower()
        if dns.qr == 0:
            self.dns_first.setdefault(name, (t, src))
            m = re.search(r"\._msdcs\.(.+)$", name)
            if m and m.group(1).count(".") == 1:
                self.ad_domains.add(m.group(1))
            return
        answers = dns.an
        if answers is None:
            return
        if not isinstance(answers, list):
            answers = [answers]
        for rr in answers:
            if getattr(rr, "type", None) in (1, 28):
                ip = str(rr.rdata)
                self.dns_answers[name].add(ip)
                self.ip_domains[ip].add(name)

    def _tcp(self, p, t, src, dst):
        tcp = p[TCP]
        sport, dport = tcp.sport, tcp.dport

        if is_internal(dst):
            if dport in (389, 636, 3268):
                self.ldap_servers.add(dst)
            if dport == 88:
                self.kerberos_servers.add(dst)

        if is_internal(src) and not is_internal(dst):
            key, upload = (src, sport, dst, dport), True
        elif is_internal(dst) and not is_internal(src):
            key, upload = (dst, dport, src, sport), False
        else:
            key = None
            upload = True

        size = len(tcp.payload)
        if key:
            flow = self.flows.get(key)
            if flow is None:
                flow = self.flows[key] = [t, t, 0, 0]
            flow[1] = t
            flow[2 if upload else 3] += size

        if Raw not in p:
            return
        b = bytes(p[Raw].load)

        m = re.match(rb"(GET|POST|PUT|HEAD|DELETE|OPTIONS) (\S+) HTTP/1\.[01]\r\n", b)
        if m:
            def header(name):
                h = re.search(rb"\r\n" + name + rb": ([^\r\n]+)", b, re.I)
                return h.group(1).decode("latin-1") if h else ""
            self.http.append({
                "time": t, "src": src, "dst": dst, "dport": dport,
                "method": m.group(1).decode(),
                "uri": m.group(2).decode("latin-1"),
                "host": header(b"Host").lower(),
                "ua": header(b"User-Agent"),
            })
        elif b[:1] == b"\x16":
            name = parse_sni(b)
            if name:
                self.sni.setdefault((src, dst, name.lower()), t)

        if key and key[3] in (80, 8080):
            st = self.streams.get(key)
            if st is None:
                if len(self.streams) >= self.MAX_STREAMS:
                    return
                st = self.streams[key] = {"t": t, "c": {}, "s": {}, "size": 0}
            if st["size"] < self.MAX_STREAM:
                st["c" if upload else "s"][tcp.seq] = b
                st["size"] += len(b)

    # ---------------------------------------------------------------
    def _ignored(self, name):
        if not name or "." not in name or name.startswith("_"):
            return True
        if name.endswith((".local", ".arpa", "mshome.net", ".lan")):
            return True
        if name.startswith("wpad."):
            return True
        return any(name == d or name.endswith("." + d) for d in self.ad_domains)

    @staticmethod
    def _safe(name):
        return any(name == s or name.endswith("." + s) for s in SAFE_SUFFIXES)

    def hostname(self, ip):
        if ip in self.ip_hostname:
            return self.ip_hostname[ip]
        for mac in self.host_macs.get(ip, ()):
            if mac in self.mac_hostname:
                return self.mac_hostname[mac]
        for name in self.ip_domains.get(ip, ()):
            if self._ignored(name) and not name.startswith(("_", "wpad")):
                return name.split(".")[0].upper()
        return "-"

    def host_label(self, ip):
        name = self.hostname(ip)
        return f"{name} ({ip})" if name != "-" else ip

    # ---------------------------------------------------------------
    def finish(self, filename, sha256):
        r = {
            "file": filename,
            "sha256": sha256,
            "packets": self.count,
            "first": self.first,
            "last": self.last,
            "realms": sorted(self.realms),
            "ad_domains": sorted(self.ad_domains),
        }

        # ---------- 1. Domain Classification ----------
        domains = {}
        for name, (t, src) in self.dns_first.items():
            if self._ignored(name) or self._safe(name):
                continue
            score, reasons = 0, []
            tld = "." + name.rsplit(".", 1)[-1]
            if tld in SUSPICIOUS_TLDS:
                score += 2
                reasons.append(f"Suspicious TLD ({tld})")
            base = name.rsplit(".", 1)[0]
            words = [w for w in SUSPICIOUS_WORDS if w in base]
            if words:
                score += min(2, len(words))
                reasons.append("Typical malware/phishing words: "
                               + ", ".join(words))
            if re.search(r"[a-z]\d+\.", name + "."):
                score += 1
                reasons.append("Name with numbers (disposable domain)")
            domains[name] = {
                "name": name, "first_dns": t, "client": src,
                "ips": sorted(self.dns_answers.get(name, ())),
                "score": score, "reasons": reasons,
                "first": None, "last": None, "up": 0, "down": 0,
                "conns": 0, "flows": [], "http": [],
            }

        # Associate TCP connections with each domain (via DNS responses)
        for key, (f0, f1, up, down) in self.flows.items():
            for name in self.ip_domains.get(key[2], ()):
                d = domains.get(name)
                if not d:
                    continue
                d["first"] = f0 if d["first"] is None else min(d["first"], f0)
                d["last"] = f1 if d["last"] is None else max(d["last"], f1)
                d["up"] += up
                d["down"] += down
                if up or down:
                    d["conns"] += 1
                d["flows"].append((key, f0, f1, up, down))

        # HTTP requests in clear text
        for req in self.http:
            names = {req["host"]} | self.ip_domains.get(req["dst"], set())
            for name in names:
                if name in domains:
                    domains[name]["http"].append(req)

        for d in domains.values():
            c2_http = [h for h in d["http"]
                       if "/api/" in h["uri"]
                       or re.search(r"[?&](id|token|bot|uid|hwid)=", h["uri"])]
            d["c2_http"] = bool(c2_http)
            if c2_http:
                d["score"] += 3
                d["reasons"].append("HTTP requests with C2 pattern "
                                    "(/api/, id=, token=)")
            if d["down"] >= 1024 ** 2 and d["down"] > 5 * d["up"]:
                d["payload"] = True
                d["score"] += 1
                d["reasons"].append(f"Large download ({fmt_bytes(d['down'])})")
            else:
                d["payload"] = False
            if d["up"] >= 500 * 1024 and d["up"] > 3 * d["down"]:
                d["exfil"] = True
                d["score"] += 3
                d["reasons"].append(f"Abnormal data upload "
                                    f"({fmt_bytes(d['up'])} uploaded)")
            else:
                d["exfil"] = False

        suspicious = {n: d for n, d in domains.items() if d["score"] >= 2}

        # Unknown domains queried even before malicious ones
        if suspicious:
            start = min(d["first_dns"] for d in suspicious.values())
            for n, d in domains.items():
                if n not in suspicious and start - 5 <= d["first_dns"] <= start:
                    d["score"] = 2
                    d["reasons"].append("Queried immediately before malicious "
                                        "domains (likely redirection)")
                    suspicious[n] = d

        # ---------- 2. Role of each domain ----------
        payload_start = min(
            (d["first"] for d in suspicious.values()
             if d["payload"] and d["first"]), default=None)

        for d in suspicious.values():
            if d["c2_http"] or d["exfil"]:
                d["role"], d["severity"] = ("Command and Control (C2) / "
                                            "destination of stolen data",
                                            "Critical")
            elif d["payload"]:
                d["role"], d["severity"] = ("Malicious file delivery "
                                            "(payload)", "Critical")
            elif payload_start and d["first_dns"] < payload_start:
                d["role"], d["severity"] = ("Redirection / suspicious site",
                                            "Medium")
            elif payload_start:
                d["role"], d["severity"] = ("Post-infection contact (possible "
                                            "secondary C2)",
                                            "High")
            else:
                d["role"], d["severity"] = "Suspicious domain", "Medium"

        ordered = sorted(suspicious.values(), key=lambda d: d["first_dns"])
        r["iocs"] = ordered

        # Suspicious IP -> (severity, domain, role), for color-coding the table
        sus_ip = {}
        for d in ordered:
            for ip in d["ips"]:
                cur = sus_ip.get(ip)
                if not cur or SEVERITY_RANK[d["severity"]] > SEVERITY_RANK[cur[0]]:
                    sus_ip[ip] = (d["severity"], d["name"], d["role"])
        r["sus_ip"] = sus_ip

        # ---------- 3. Computers ----------
        affected = sorted({d["client"] for d in ordered if is_internal(d["client"])})
        dcs = (self.kerberos_servers | self.ldap_servers) & set(self.host_macs)
        hosts = []
        for ip in sorted(self.host_macs, key=lambda x: ipaddress.ip_address(x)):
            if ip in affected:
                role = "Workstation — COMPROMISED"
            elif ip in dcs:
                role = "Domain Controller (Kerberos/LDAP)"
            elif ip in self.routers or ip in self.dhcp_servers:
                role = "Router / Gateway / DHCP Server"
            else:
                role = "Network Equipment"
            hosts.append({
                "ip": ip, "hostname": self.hostname(ip),
                "mac": ", ".join(sorted(self.host_macs[ip])),
                "users": ", ".join(sorted(self.host_users.get(ip, ()))) or "-",
                "role": role, "affected": ip in affected,
            })
        r["hosts"] = hosts
        r["affected"] = [h for h in hosts if h["affected"]]

        # ---------- 4. Exfiltration ----------
        exfil = []
        for d in ordered:
            if not (d["exfil"] or d["c2_http"]):
                continue
            for key, f0, f1, up, down in d["flows"]:
                if up >= 100 * 1024 and up > 3 * down:
                    exfil.append({"time": f0, "end": f1, "host": key[0],
                                  "domain": d["name"], "ip": key[2],
                                  "port": key[3], "up": up, "down": down})
        exfil.sort(key=lambda x: x["time"])
        r["exfil"] = exfil

        # ---------- 5. HTTP Content (C2 in clear text) ----------
        sus_ips = {ip for d in ordered for ip in d["ips"]}
        c2_http, server_msgs, findings = [], [], []
        http_files = {}
        for d in ordered:
            for h in d["http"]:
                c2_http.append(dict(h, domain=d["name"]))
        c2_http.sort(key=lambda h: h["time"])
        public_ips = set()
        for key, st in sorted(self.streams.items(), key=lambda x: x[1]["t"]):
            if key[2] not in sus_ips:
                continue
            for seg_key in ("c", "s"):
                segs = st[seg_key]
                data = b"".join(segs[s] for s in sorted(segs))
                for first, headers, body in split_http(data):
                    if not body:
                        continue
                    text = body.decode("utf-8", errors="replace")
                    if seg_key == "c" and first.startswith("POST"):
                        server_msgs.append((st["t"], key[0], "Sent Data (POST)",
                                            unquote_plus(text[:300])))
                    elif seg_key == "s":
                        for magic, kind in FILE_MAGIC:
                            if body.startswith(magic) and len(body) > 1024:
                                for n in self.ip_domains.get(key[2], ()):
                                    http_files[n] = kind
                                break
                        if "navigator." in text and "<script" in text.lower():
                            findings.append((st["t"], key[0], "The server returned a "
                                             "script that collects information from "
                                             "the system (navigator.*, WebGL) and "
                                             "sends it back — fingerprinting."))
                        elif len(text.strip()) < 400 and "<" not in text:
                            server_msgs.append((st["t"], key[0],
                                                "Server Response",
                                                text.strip()))
                            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
                                try:
                                    if not is_internal(ip) and ipaddress.ip_address(ip):
                                        public_ips.add(ip)
                                except ValueError:
                                    pass
        # remove duplicates while maintaining the order
        seen = set()
        r["server_msgs"] = [m for m in server_msgs
                            if not (m[3] in seen or seen.add(m[3]))]
        seen = set()
        r["findings"] = [f for f in findings
                         if not (f[2] in seen or seen.add(f[2]))]
        r["c2_http"] = c2_http
        r["public_ips"] = sorted(public_ips)

        # ---------- 6. Timeline ----------
        ev = []

        def add(t, host, cat, desc, sev="Info"):
            if t:
                ev.append({"time": t, "host": host, "cat": cat,
                           "desc": desc, "sev": sev})

        for t, mac, name, ip in self.dhcp_events:
            add(t, self.host_label(ip) if is_internal(ip) else name, "Rede",
                f"The computer {name} (MAC {mac}) requested an IP address via DHCP.")
        for (ip, user), (t, realm) in self.krb_events.items():
            add(t, self.host_label(ip), "Authentication",
                f"The user '{user}' authenticated to the domain {realm} "
                f"(Kerberos AS-REQ).")

        if ordered:
            first_sus = ordered[0]["first_dns"]
            victim = ordered[0]["client"]
            context = [n for n, (t, s) in sorted(self.dns_first.items(),
                                                 key=lambda x: x[1][0])
                       if s == victim and first_sus - 10 <= t < first_sus
                       and self._safe(n)
                       and not re.search(r"api|gstatic|clients|-pa\.|events|"
                                         r"static|telemetry|ads", n)]
            if context:
                add(self.dns_first[context[0]][0], self.host_label(victim),
                    "Context",
                    "Immediate previous activity: visited "
                    + ", ".join(defang(c) for c in context[:5]) + ".")

        for d in ordered:
            add(d["first_dns"], self.host_label(d["client"]), "DNS",
                f"DNS Query to {defang(d['name'])} → "
                f"{', '.join(d['ips']) or 'no response'} ({d['role']}).",
                d["severity"])
            if d["payload"]:
                big = max(d["flows"], key=lambda f: f[4])
                add(big[1], self.host_label(big[0][0]), "Download",
                    f"Downloaded {fmt_bytes(big[4])} from {defang(d['name'])} "
                    f"({big[0][2]}:{big[0][3]}) between {fmt_time(big[1])} and "
                    f"{fmt_time(big[2])} — malicious file (payload).",
                    "Critical")
            elif d["role"].startswith("Post-") and d["down"] >= 50 * 1024:
                add(d["first"], self.host_label(d["client"]), "Download",
                    f"Received {fmt_bytes(d['down'])} from {defang(d['name'])} "
                    f"— possible additional component (2nd phase).", "High")

        if payload_start:
            post = [d for d in ordered
                    if d["first"] and d["first"] > payload_start
                    and not d["payload"]
                    and d["first_dns"] >= payload_start]
            if post:
                first_post = min(post, key=lambda d: d["first"])
                r["infection_time"] = first_post["first"]
                add(first_post["first"], self.host_label(first_post["client"]),
                    "Infection",
                    f"First communication of the malware after the download "
                    f"({defang(first_post['name'])}). Indicates that the file "
                    f"was executed.", "Critical")
        r.setdefault("infection_time", None)

        for h in c2_http:
            add(h["time"], self.host_label(h["src"]), "C2 (HTTP)",
                f"{h['method']} hxxp://{defang(h['host'])}{h['uri'][:110]}",
                "Critical")
        for t, ip, text in r["findings"]:
            add(t, self.host_label(ip), "C2 (HTTP)", text, "Critical")
        for t, ip, kind, text in r["server_msgs"]:
            add(t, self.host_label(ip), "C2 (HTTP)",
                f"{kind}: “{text[:200]}”", "Critical")
        for x in exfil:
            add(x["time"], self.host_label(x["host"]), "Exfiltration",
                f"Sent {fmt_bytes(x['up'])} to {defang(x['domain'])} "
                f"({x['ip']}:{x['port']}) and received only {fmt_bytes(x['down'])}.",
                "Critical")
        if ordered:
            last = max((d["last"] for d in ordered if d["last"]), default=None)
            add(last, "-", "End", "Last communication with malicious infrastructure "
                "recorded in the capture.", "High")

        ev.sort(key=lambda e: e["time"])
        r["timeline"] = ev

        # ---------- 7. File and malware type ----------
        r["payload_files"] = [self._file_analysis(d, http_files.get(d["name"]),
                                                  r.get("infection_time"))
                              for d in ordered if d["payload"]]
        r["malware"] = self._malware_analysis(r, ordered)

        # ---------- 8. Conclusion ----------
        r["conclusion"] = self._conclusion(r, ordered)
        return r

    @staticmethod
    def _file_analysis(d, magic_type, infection_time):
        name = d["name"]
        sub = name.split(".")[0]
        evidence = []
        if magic_type:
            ftype = magic_type
            confirmed = True
            evidence.append("Type confirmed by file signature "
                            "(magic bytes) in the HTTP session.")
        else:
            confirmed = False
            if re.search(r"arch|zip|rar|7z|pack", sub):
                ftype = ("Compressed file (ZIP/RAR) with an executable "
                         "(.exe) inside")
                evidence.append(f"The subdomain '{sub}' indicates a file "
                                f"(“archive”).")
            else:
                ftype = "Executable / fake installer (.exe or .msi)"
        if re.search(r"file|mega|hub|download|share", name):
            evidence.append("The domain imitates a file sharing service "
                            "(like MEGA / “file hub”), which is typical "
                            "of “free” or cracked software.")
        if 5 * 1024 ** 2 <= d["down"] <= 300 * 1024 ** 2:
            evidence.append(f"The size ({fmt_bytes(d['down'])}) is typical of "
                            f"fake installers, often increased in size "
                            f"to evade antivirus and sandboxes.")
        if infection_time and d["last"]:
            delta = int(infection_time - d["last"])
            evidence.append(f"The file was opened/executed: {max(delta, 0)} s "
                            f"after the download finished and the computer "
                            f"began communicating with malicious servers.")
        if not confirmed:
            evidence.append("The download was made by HTTPS: the name and content "
                            "of the file are encrypted, so the type is inferred "
                            "and not confirmed.")
        return {
            "domain": name, "ips": d["ips"], "size": d["down"],
            "start": d["first"], "end": d["last"], "type": ftype,
            "confirmed": confirmed, "evidence": evidence,
        }

    @staticmethod
    def _malware_analysis(r, ordered):
        if not ordered:
            return None
        agents = []
        for h in r["c2_http"]:
            m = re.search(r"[?&]agent=([A-Za-z]+)", h["uri"])
            if m and m.group(1) not in agents:
                agents.append(m.group(1))
        c2 = [d for d in ordered if d["c2_http"] or d["exfil"]]
        total_exfil = sum(x["up"] for x in r["exfil"])
        archive_msg = [m for m in r["server_msgs"] if "archive" in m[3].lower()]

        evidence = []
        if agents:
            evidence.append("The malware opened the browsers " + " and ".join(agents)
                            + " and pointed them to the C2 server "
                            "(/api/set_agent). This is a technique used to steal "
                            "session cookies and saved passwords.")
        if r["findings"]:
            evidence.append("The C2 sent a fingerprinting script that collects "
                            "system information (platform, CPU, memory, graphics "
                            "card, language).")
        if total_exfil:
            evidence.append(f"The malware sent {fmt_bytes(total_exfil)} to the C2 "
                            f"over {len(r['exfil'])} encrypted connections "
                            f"(data exfiltration).")
        if archive_msg:
            evidence.append("The server aggregates the stolen data into a .zip file "
                            "identified by the victim's public IP address.")
        post = [d for d in ordered if d["role"].startswith("Post-infection")]
        if post:
            evidence.append("The malware contacted other servers after the infection ("
                            + ", ".join(defang(d["name"]) for d in post)
                            + "), possibly to receive additional modules or configurations.")

        if agents or total_exfil:
            mtype = "Infostealer (information/credential stealer)"
            goal = ("Stealing passwords, session cookies, data of the "
                    "browsers and system information, and sending it to the "
                    "attacker.")
        elif c2:
            mtype = "Trojan with command and control (backdoor)"
            goal = "Providing remote control of the computer to the attacker."
        else:
            mtype = "Malicious file (downloader)"
            goal = "Downloading and executing other malware."
        return {"type": mtype, "goal": goal, "evidence": evidence,
                "c2": [d["name"] for d in c2], "agents": agents}

    def _conclusion(self, r, ordered):
        if not ordered:
            return ("No clear indicators of compromise were identified in this capture "
                    "with the automatic rules used.")
        parts = []
        for h in r["affected"]:
            users = f", utilized by the account '{h['users']}'" if h["users"] != "-" else ""
            dom = f" in the domain {', '.join(r['realms'])}" if r["realms"] else ""
            parts.append(f"The compromise of the computer was identified "
                         f"{h['hostname']} ({h['ip']}){users}{dom}.")
        redirect = [d for d in ordered if d["role"].startswith("Redirec")]
        payload = [d for d in ordered if d["payload"]]
        c2 = [d for d in ordered if d["c2_http"] or d["exfil"]]
        post = [d for d in ordered if d["role"].startswith("Post-infection")]
        if redirect:
            parts.append("The infection started during web browsing: the browser went "
                         "through " + ", ".join(defang(d["name"]) for d in redirect)
                         + f" (starting from {fmt_time(redirect[0]['first_dns'])}).")
        if payload:
            p = payload[0]
            parts.append(f"At {fmt_time(p['first'])} a file of approximately {fmt_bytes(p['down'])} was downloaded from "
                         f"{defang(p['name'])}, which corresponds to the malware.")
        if r.get("infection_time"):
            parts.append(f"At {fmt_time(r['infection_time'])} the computer started communicating with malicious servers, "
                         f"indicating that the file was executed.")
        if c2:
            total = sum(x["up"] for x in r["exfil"])
            parts.append("The command and control server "
                         + ", ".join(defang(d["name"]) for d in c2)
                         + " received information from the system and browsers"
                         + (f", a total of approximately {fmt_bytes(total)} "
                            f"sent (exfiltration)" if total else "") + ".")
        if r["public_ips"]:
            parts.append("The server referenced the victim's public IP address: "
                         + ", ".join(r["public_ips"]) + ".")
        if post:
            parts.append("Afterwards, there was contact with "
                         + ", ".join(defang(d["name"]) for d in post)
                         + ", possibly to download additional components.")
        if r.get("payload_files"):
            f = r["payload_files"][0]
            parts.append(f"The file that infected the computer is, "
                         f"{'comprovadamente' if f['confirmed'] else 'muito provavelmente'}, "
                         f"um(a) {f['type'].lower()}.")
        if r.get("malware"):
            parts.append(f"Based on the observed behavior, the malware is a "
                         f"{r['malware']['type']}.")
        return " ".join(parts)


class RawHTML(str):
    """HTML text that should not be escaped."""


def kill_chain_steps(r):
    """Stages of infection for the diagram."""
    iocs = r.get("iocs") or []
    steps = []
    ctx = [x for x in r.get("timeline", []) if x["cat"] == "Context"]
    if ctx:
        steps.append(("🌐", "Navigation", fmt_time(ctx[0]["time"]),
                      ctx[0]["desc"].split("visited ")[-1].split(",")[0].rstrip(".")))
    redirect = [d for d in iocs if d["role"].startswith("Redirec")]
    if redirect:
        steps.append(("🎣", "Bait website", fmt_time(redirect[0]["first_dns"]),
                      defang(redirect[-1]["name"])))
    payload = [d for d in iocs if d["payload"]]
    if payload:
        steps.append(("📦", "Download", fmt_time(payload[0]["first"]),
                      f"{fmt_bytes(payload[0]['down'])} of {defang(payload[0]['name'])}"))
    if r.get("infection_time"):
        steps.append(("💥", "Execution", fmt_time(r["infection_time"]),
                      "malware executed"))
    c2 = [d for d in iocs if d["c2_http"] or d["exfil"]]
    if c2:
        steps.append(("📡", "C2", fmt_time(c2[0]["first_dns"]), defang(c2[0]["name"])))
    if r.get("exfil"):
        steps.append(("📤", "Exfiltration", fmt_time(r["exfil"][0]["time"]),
                      fmt_bytes(sum(x["up"] for x in r["exfil"])) + " stolen"))
    post = [d for d in iocs if d["role"].startswith("Post-infection")
            and d["first_dns"] > (r.get("infection_time") or 0) + 5]
    if post:
        steps.append(("🔁", "2.ª fase", fmt_time(post[0]["first_dns"]),
                      f"{len(post)} servidor(es)"))
    return steps


def build_forensic_html(r, standalone=False, graph_src=None):
    e = html.escape
    out = []

    def cell(v):
        return v if isinstance(v, RawHTML) else e(str(v))

    def table(headers, rows, tints=None):
        out.append('<table width="100%" border="1" cellspacing="0" '
                   'cellpadding="6" style="border-collapse:collapse;">')
        out.append("<tr>" + "".join(
            f'<th bgcolor="#305080" style="color:white;" align="left">{e(h)}</th>'
            for h in headers) + "</tr>")
        for i, row in enumerate(rows):
            tint = tints[i] if tints else None
            attr = (f' bgcolor="{tint}" style="color:#1e293b;"' if tint else "")
            out.append("<tr>" + "".join(f"<td valign='top'{attr}>{cell(v)}</td>"
                                        for v in row) + "</tr>")
        out.append("</table>")

    def ip_badge(ip, severity):
        c = SEVERITY_COLORS.get(severity, "#64748b")
        return f'<b style="color:{c};">{e(ip)}</b>'

    def legend():
        out.append("<p>Legenda: " + " ".join(
            f'<span style="background-color:{SEVERITY_TINTS[s]}; color:#1e293b;">'
            f'&nbsp;<b style="color:{SEVERITY_COLORS[s]};">■</b> {e(s)}&nbsp;</span>'
            for s in ("Critical", "High", "Medium")) + "</p>")

    def sev(s):
        c = SEVERITY_COLORS.get(s, "#64748b")
        return RawHTML(f'<span style="color:white; background-color:{c};">'
                       f'&nbsp;{e(s)}&nbsp;</span>')

    if standalone:
        out.append("""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>Forensic Report</title><style>
body{font-family:Arial,sans-serif;max-width:1200px;margin:auto;padding:28px;
background:#fff;color:#1e293b;line-height:1.45}
h1{border-bottom:3px solid #305080;padding-bottom:8px}
h2{color:#305080;margin-top:32px}
table{border-collapse:collapse;font-size:13px;margin:8px 0 18px}
th,td{border:1px solid #cbd5e1}
.box{background:#f1f5f9;border-left:5px solid #dc2626;padding:12px 16px}
@media print{h2{page-break-after:avoid} tr{page-break-inside:avoid}}
</style></head><body>""")

    out.append("<h1>Forensic Analysis Report of Network Traffic</h1>")
    out.append(f"<p>Generated by {e(APP_NAME)} on "
               f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}. "
               f"All times are in <b>UTC</b>. Domains appear "
               f"neutralized (e.g., example[.]com) to prevent clicking.</p>")

    # 1. Identificação
    out.append("<h2>1. Evidence Identification</h2>")
    dur = (r["last"] - r["first"]) if r["first"] else 0
    table(["Field", "Value"], [
        ["File", r["file"]],
        ["SHA-256", r["sha256"]],
        ["Number of packets", f"{r['packets']:,}"],
        ["Capture start", fmt_datetime(r["first"]) + " UTC"],
        ["Capture end", fmt_datetime(r["last"]) + " UTC"],
        ["Duration", f"{int(dur // 60)} min {int(dur % 60)} s"],
        ["Windows Domain (AD)", ", ".join(r["ad_domains"] + r["realms"]) or "-"],
    ])

    # 2. Conclusão
    out.append("<h2>2. Executive Summary / Conclusion</h2>")
    color = "#dc2626" if r["iocs"] else "#16a34a"
    verdict = "COMPROMISED CONFIRMED" if r["iocs"] else "NO INDICATIONS OF COMPROMISE"
    out.append(f'<p><b style="color:{color};">Verdict: {verdict}</b></p>')
    out.append(f'<div class="box"><p>{e(r["conclusion"])}</p></div>')

    steps = kill_chain_steps(r)
    if steps:
        out.append("<h3>Chain of infection</h3>")
        out.append('<table cellspacing="0" cellpadding="8"><tr>')
        palette = ["#2563eb", "#ca8a04", "#ea580c", "#dc2626",
                   "#b91c1c", "#7f1d1d", "#9333ea"]
        for i, (icon, title, t, detail) in enumerate(steps):
            if i:
                out.append('<td align="center" valign="middle" '
                           'style="font-size:20px; color:#64748b;">➜</td>')
            c = palette[i % len(palette)]
            out.append(f'<td align="center" valign="top" bgcolor="{c}" '
                       f'style="color:white;">'
                       f'<span style="font-size:22px;">{icon}</span><br>'
                       f'<b>{e(title)}</b><br>{e(t)}<br>'
                       f'<small>{e(detail)}</small></td>')
        out.append("</tr></table>")

    if graph_src:
        out.append("<h3>Communication Map</h3>")
        out.append(f'<p><img src="{graph_src}" width="1000"></p>')

    # 3. Equipaments
    out.append("<h2>3. Devices identified on the network</h2>")
    table(["IP", "Name", "MAC", "User(s)", "Role / Status"],
          [[h["ip"], h["hostname"], h["mac"], h["users"],
            RawHTML(f'<b style="color:#dc2626;">{e(h["role"])}</b>')
            if h["affected"] else h["role"]] for h in r["hosts"]])

    # 4. Affected Computers
    out.append("<h2>4. Affected Computers</h2>")
    if r["affected"]:
        table(["IP", "Name", "MAC", "User", "Public IP (Inferred)"],
              [[h["ip"], h["hostname"], h["mac"], h["users"],
                ", ".join(r["public_ips"]) or "-"] for h in r["affected"]])
    else:
        out.append("<p>No affected computers identified.</p>")

    # 5. IOCs
    out.append("<h2>5. Indicators of Compromise (Suspicious IPs and Domains)</h2>")
    if r["iocs"]:
        legend()
        table(["Severity", "Domain", "IP(s)", "Role in Infection",
               "First Contact", "Last", "Sent", "Received", "Reasons"],
              [[sev(d["severity"]),
                RawHTML(f'<b>{e(defang(d["name"]))}</b>'),
                RawHTML("<br>".join(ip_badge(ip, d["severity"])
                                    for ip in d["ips"]) or "-"),
                d["role"], fmt_time(d["first_dns"]), fmt_time(d["last"]),
                fmt_bytes(d["up"]), fmt_bytes(d["down"]),
                "; ".join(d["reasons"])] for d in r["iocs"]],
              tints=[SEVERITY_TINTS.get(d["severity"]) for d in r["iocs"]])

        out.append("<p><b>Summary by Suspicious IP:</b></p>")
        ips = sorted(r["sus_ip"].items(),
                     key=lambda x: -SEVERITY_RANK[x[1][0]])
        table(["IP", "Severity", "Domain", "Role"],
              [[RawHTML(ip_badge(ip, s)), sev(s), defang(n), role]
               for ip, (s, n, role) in ips],
              tints=[SEVERITY_TINTS.get(s) for _, (s, _n, _r) in ips])
    else:
        out.append("<p>No indicators of compromise found.</p>")

    # 6. Timeline of Events
    out.append("<h2>6. Timeline of Events</h2>")
    legend()
    table(["Time (UTC)", "Severity", "Computer", "Category", "Description"],
          [[fmt_time(x["time"]), sev(x["sev"]), x["host"], x["cat"], x["desc"]]
           for x in r["timeline"]],
          tints=[SEVERITY_TINTS.get(x["sev"]) for x in r["timeline"]])

    # 7. C2
    out.append("<h2>7. Communication with the Command and Control Server (C2)</h2>")
    if r["c2_http"]:
        table(["Time", "Source", "Method", "Host", "URI", "User-Agent"],
              [[fmt_time(h["time"]), h["src"], h["method"], defang(h["host"]),
                h["uri"][:160], h["ua"][:90]] for h in r["c2_http"]])
    else:
        out.append("<p>No clear-text HTTP requests seen for suspicious domains "
                   "(communication might be encrypted).</p>")
    if r["findings"] or r["server_msgs"]:
        out.append("<p><b>Content recovered from HTTP sessions:</b></p><ul>")
        for t, _ip, text in r["findings"]:
            out.append(f"<li>{fmt_time(t)} — {e(text)}</li>")
        for t, ip, kind, text in r["server_msgs"]:
            out.append(f"<li>{fmt_time(t)} — <b>{e(kind)}:</b> "
                       f"<code>{e(text[:300])}</code></li>")
        out.append("</ul>")

    # 8. Data Exfiltration
    out.append("<h2>8. Data Exfiltration</h2>")
    if r["exfil"]:
        total = sum(x["up"] for x in r["exfil"])
        out.append(f"<p>Were detected <b>{len(r['exfil'])}</b> connections with "
                   f"abnormal data transmission, total of <b>{fmt_bytes(total)}</b>.</p>")
        table(["Start", "End", "Computer", "Destination", "IP:Port",
               "Sent", "Received"],
              [[fmt_time(x["time"]), fmt_time(x["end"]), x["host"],
                defang(x["domain"]), f"{x['ip']}:{x['port']}",
                fmt_bytes(x["up"]), fmt_bytes(x["down"])] for x in r["exfil"]])
    else:
        out.append("<p>No significant data exfiltration detected.</p>")

    # 9. File that Infected the Computer and Type of Malware
    out.append("<h2>9. File that Infected the Computer and Type of Malware</h2>")
    files = r.get("payload_files") or []
    mal = r.get("malware")
    if files:
        for f in files:
            status = ("<b style='color:#16a34a;'>Confirmed</b>" if f["confirmed"]
                      else "<b style='color:#ea580c;'>Deducted (not confirmed)</b>")
            table(["Field", "Value"], [
                ["File Type",
                 RawHTML(f'<b style="color:#dc2626;">{e(f["type"])}</b>')],
                ["Level of Certainty", RawHTML(status)],
                ["Source", RawHTML(f"<b>{e(defang(f['domain']))}</b> — "
                                   + ", ".join(ip_badge(ip, "Critical")
                                               for ip in f["ips"]))],
                ["Size", fmt_bytes(f["size"])],
                ["Download", f"{fmt_time(f['start'])} → {fmt_time(f['end'])} UTC"],
            ], tints=[SEVERITY_TINTS["Critical"]] + [None] * 4)
            out.append("<p><b>Reason for obtaining this type of file:</b></p><ul>")
            for ev in f["evidence"]:
                out.append(f"<li>{e(ev)}</li>")
            out.append("</ul>")
    else:
        out.append("<p>No suspicious downloads identified.</p>")

    if mal:
        table(["Field", "Value"], [
            ["Type of Malware",
             RawHTML(f'<b style="color:#dc2626;">{e(mal["type"])}</b>')],
            ["Objective", mal["goal"]],
            ["C2 Server(s)", ", ".join(defang(c) for c in mal["c2"]) or "-"],
            ["Targeted Browsers", ", ".join(mal["agents"]) or "-"],
        ], tints=[SEVERITY_TINTS["Critical"], None, None, None])
        out.append("<p><b>Evidence of Behavior:</b></p><ul>")
        for ev in mal["evidence"]:
            out.append(f"<li>{e(ev)}</li>")
        out.append("</ul>")
        out.append("<p><i>Limitation:</i> the exact family of the malware cannot be "
                   "confirmed with network traffic alone. For this, it is necessary "
                   "to collect the file from the affected computer and "
                   "analyze it (hash, sandbox, antivirus).</p>")

    # 10. Recommendations
    out.append("<h2>10. Recommendations</h2><ol>")
    for h in r["affected"]:
        out.append(f"<li>Isolate immediately {e(h['hostname'])} ({e(h['ip'])}) "
                   f"from the network.</li>")
        if h["users"] != "-":
            out.append(f"<li>Change all passwords for the account "
                       f"<b>{e(h['users'])}</b> (domain and those saved in the "
                       f"browsers) and terminate active sessions.</li>")
    if r["iocs"]:
        out.append("<li>Block the domains and IPs from section 5 in the firewall/DNS.</li>")
        out.append("<li>Collect the downloaded file and analyze it in an "
                   "isolated environment (sandbox).</li>")
    else:
        out.append("<li> Maintain monitoring.</li>")
    out.append("</ol>")

    # 11. Methodology
    out.append("<h2>11. Methodology</h2><ul>"
               "<li>Offline reading of the capture file with Scapy (no "
               "website was visited).</li>"
               "<li>Identification of devices by DHCP (hostname), Ethernet "
               "(MAC) and Kerberos (user and domain).</li>"
               "<li>Correlation of DNS queries with TCP connections to determine "
               "how much data was exchanged with each domain.</li>"
               "<li>Classification of domains by rules: risky TLDs, "
               "suspicious words, C2 patterns in HTTP, large downloads and "
               "abnormal data transmission.</li>"
               "<li>Reconstruction and decompression of HTTP sessions in clear text "
               "to recover the content exchanged with the C2.</li>"
               "<li>The conclusions are automatic and must be confirmed by "
               "a security analyst.</li></ul>")

    if standalone:
        out.append("</body></html>")

    page = "\n".join(out)
    icons = {
        "<h1>": "<h1>🛡️ ",
        "<h2>1.": "<h2>🗂️ 1.", "<h2>2.": "<h2>📋 2.",
        "<h2>3.": "<h2>🖧 3.", "<h2>4.": "<h2>💻 4.",
        "<h2>5.": "<h2>🚨 5.", "<h2>6.": "<h2>⏱️ 6.",
        "<h2>7.": "<h2>📡 7.", "<h2>8.": "<h2>📤 8.",
        "<h2>9.": "<h2>🦠 9.", "<h2>10.": "<h2>✅ 10.",
        "<h2>11.": "<h2>🔬 11.",
    }
    for old, new in icons.items():
        page = page.replace(old, new, 1)
    return page


class PacketModel(QAbstractTableModel):
    """Lightweight model for the table: does not create an object per cell."""

    def __init__(self):
        super().__init__()
        self.packets = []
        self.fields = []
        self.suspicious = {}

    def set_suspicious(self, sus_ip):
        self.beginResetModel()
        self.suspicious = sus_ip or {}
        self.endResetModel()

    def row_severity(self, packet):
        best = None
        for key in ("src", "dst"):
            info = self.suspicious.get(packet.get(key))
            if info and (best is None or
                         SEVERITY_RANK[info[0]] > SEVERITY_RANK[best]):
                best = info[0]
        return best

    def set_content(self, packets, fields):
        self.beginResetModel()
        self.packets = packets
        self.fields = list(fields)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.packets)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.fields)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        packet = self.packets[index.row()]

        if role == Qt.ItemDataRole.DisplayRole:
            key = FIELDS[self.fields[index.column()]]
            return str(packet.get(key, "-"))

        if self.suspicious and role in (Qt.ItemDataRole.BackgroundRole,
                                        Qt.ItemDataRole.ForegroundRole,
                                        Qt.ItemDataRole.ToolTipRole):
            severity = self.row_severity(packet)
            if not severity:
                return None
            if role == Qt.ItemDataRole.BackgroundRole:
                return QColor(SEVERITY_ROW_COLORS[severity])
            if role == Qt.ItemDataRole.ForegroundRole:
                return QColor("white")
            infos = [self.suspicious[packet[k]] for k in ("src", "dst")
                     if packet.get(k) in self.suspicious]
            return "\n".join(f"⚠ {s}: {n} — {r}" for s, n, r in infos)
        return None

    def headerData(self, section, orientation,
                   role=Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation == Qt.Orientation.Horizontal:
            return self.fields[section]
        return str(section + 1)


# ====================================================================
#  GRAPHICS (drawn in code, no external files)
# ====================================================================

def draw_logo(size=56):
    """Logo with magnifying glass: symbol of security analysis."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    s = size
    path = QPainterPath()
    path.moveTo(s * 0.5, s * 0.04)
    path.lineTo(s * 0.9, s * 0.18)
    path.lineTo(s * 0.86, s * 0.55)
    path.quadTo(s * 0.78, s * 0.82, s * 0.5, s * 0.97)
    path.quadTo(s * 0.22, s * 0.82, s * 0.14, s * 0.55)
    path.lineTo(s * 0.1, s * 0.18)
    path.closeSubpath()
    g = QLinearGradient(0, 0, 0, s)
    g.setColorAt(0, QColor("#0ea5e9"))
    g.setColorAt(1, QColor("#1e3a8a"))
    p.setBrush(g)
    p.setPen(QPen(QColor("#7dd3fc"), s * 0.03))
    p.drawPath(path)
    p.setPen(QPen(QColor("white"), s * 0.07))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawEllipse(QPointF(s * 0.45, s * 0.45), s * 0.16, s * 0.16)
    p.drawLine(QPointF(s * 0.57, s * 0.57), QPointF(s * 0.72, s * 0.72))
    p.end()
    return pm


def make_cyber_background(w, h):
    """Background with node network, grid, binary code, and radar."""
    w, h = max(w, 1), max(h, 1)
    pm = QPixmap(w, h)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    g = QLinearGradient(0, 0, w, h)
    g.setColorAt(0, QColor("#050b18"))
    g.setColorAt(0.5, QColor("#0a1a33"))
    g.setColorAt(1, QColor("#06101f"))
    p.fillRect(pm.rect(), g)

    # grid
    p.setPen(QPen(QColor(56, 189, 248, 16), 1))
    for x in range(0, w, 40):
        p.drawLine(x, 0, x, h)
    for y in range(0, h, 40):
        p.drawLine(0, y, w, y)

    # node network
    rnd = random.Random(7)
    nodes = [QPointF(rnd.uniform(0, w), rnd.uniform(0, h))
             for _ in range(max(28, w * h // 38000))]
    for i, a in enumerate(nodes):
        for b in nodes[i + 1:]:
            d = math.hypot(a.x() - b.x(), a.y() - b.y())
            if d < 180:
                p.setPen(QPen(QColor(56, 189, 248, int(55 * (1 - d / 180))), 1))
                p.drawLine(a, b)
    p.setPen(Qt.PenStyle.NoPen)
    for n in nodes:
        p.setBrush(QColor(56, 189, 248, 60))
        p.drawEllipse(n, 5, 5)
        p.setBrush(QColor(186, 230, 253, 170))
        p.drawEllipse(n, 1.8, 1.8)
    # some nodes in red to show infected computers
    for n in nodes[:4]:
        p.setBrush(QColor(239, 68, 68, 140))
        p.drawEllipse(n, 5, 5)
        p.setPen(QPen(QColor(239, 68, 68, 90), 1.5))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(n, 11, 11)
        p.setPen(Qt.PenStyle.NoPen)

    # binary / hexadecimal code columns
    p.setFont(QFont("Consolas", 9))
    p.setPen(QColor(34, 197, 94, 30))
    for x in range(w - 280, w, 18):
        for y in range(12, h, 16):
            p.drawText(x, y, rnd.choice("01"))
    p.setPen(QColor(56, 189, 248, 26))
    for y in range(20, h, 22):
        p.drawText(14, y, " ".join(f"{rnd.randint(0, 255):02X}" for _ in range(6)))

    # radar
    c = QPointF(w - 150, h - 130)
    p.setBrush(Qt.BrushStyle.NoBrush)
    for rad in (45, 90, 130):
        p.setPen(QPen(QColor(56, 189, 248, 40), 1.2))
        p.drawEllipse(c, rad, rad)
    p.drawLine(QPointF(c.x() - 130, c.y()), QPointF(c.x() + 130, c.y()))
    p.drawLine(QPointF(c.x(), c.y() - 130), QPointF(c.x(), c.y() + 130))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(56, 189, 248, 28))
    p.drawPie(QRectF(c.x() - 130, c.y() - 130, 260, 260), 20 * 16, 45 * 16)

    # vignette
    rg = QRadialGradient(w / 2, h / 2, max(w, h) * 0.75)
    rg.setColorAt(0, QColor(0, 0, 0, 0))
    rg.setColorAt(1, QColor(0, 0, 0, 150))
    p.fillRect(pm.rect(), rg)
    p.end()
    return pm


class BackgroundWidget(QWidget):
    """Central widget that paints the themed background."""

    def __init__(self):
        super().__init__()
        self.show_bg = False
        self._cache = None

    def set_background(self, enabled):
        self.show_bg = enabled
        self.update()

    def paintEvent(self, event):
        if not self.show_bg:
            return
        if self._cache is None or self._cache.size() != self.size():
            self._cache = make_cyber_background(self.width(), self.height())
        p = QPainter(self)
        p.drawPixmap(0, 0, self._cache)
        p.end()


def draw_network_graph(r, width=1150):
    """Map of communications from the affected computer to suspicious IPs."""
    iocs = r.get("iocs") or []
    n = max(len(iocs), 1)
    h = max(440, 78 * n + 110)
    img = QImage(width, h, QImage.Format.Format_ARGB32)
    img.fill(QColor("#0b1628"))
    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    p.setPen(QPen(QColor(56, 189, 248, 20), 1))
    for x in range(0, width, 30):
        p.drawLine(x, 0, x, h)
    for y in range(0, h, 30):
        p.drawLine(0, y, width, y)

    p.setPen(QColor("#7dd3fc"))
    p.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
    p.drawText(20, 30, "Communications map of the affected computer")

    victim = r["affected"][0] if r.get("affected") else None
    vpos = QPointF(420, h / 2 + 10)
    others = [x for x in r.get("hosts", []) if not x["affected"]]

    def box(center, color, w_, h_):
        rect = QRectF(center.x() - w_ / 2, center.y() - h_ / 2, w_, h_)
        p.setPen(QPen(QColor(color), 2))
        p.setBrush(QColor(15, 35, 60))
        p.drawRoundedRect(rect, 6, 6)
        return rect

    # internal equipment (left)
    for i, hst in enumerate(others):
        pos = QPointF(135, (i + 1) * h / (len(others) + 1) + 10)
        p.setPen(QPen(QColor(148, 163, 184, 160), 2, Qt.PenStyle.DashLine))
        p.drawLine(pos, vpos)
        rect = box(pos, "#64748b", 230, 54)
        p.setPen(QColor("#e2e8f0"))
        p.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
        p.drawText(rect.adjusted(6, 4, -6, -26), Qt.AlignmentFlag.AlignCenter,
                   hst["hostname"] if hst["hostname"] != "-" else "Internal Equipment")
        p.setFont(QFont("Segoe UI", 8))
        p.drawText(rect.adjusted(6, 22, -6, -4), Qt.AlignmentFlag.AlignCenter,
                   f"{hst['ip']}\n{hst['role'].split(' (')[0]}")

    # suspicious domains / IPs (right)
    xs = 830
    for i, d in enumerate(iocs):
        y = 75 + i * (h - 130) / max(n - 1, 1) if n > 1 else h / 2
        pos = QPointF(xs, y)
        color = QColor(SEVERITY_COLORS.get(d["severity"], "#64748b"))
        total = d["up"] + d["down"]
        pen_w = 1.5 + min(7.0, max(0.0, math.log10(max(total, 10)) - 2))
        p.setPen(QPen(color, pen_w))
        p.drawLine(vpos, pos)
        mid = QPointF((vpos.x() + pos.x()) / 2, (vpos.y() + pos.y()) / 2)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color)
        p.drawEllipse(mid, 11, 11)
        p.setPen(QColor("white"))
        p.setFont(QFont("Segoe UI", 8, QFont.Weight.Bold))
        p.drawText(QRectF(mid.x() - 11, mid.y() - 11, 22, 22),
                   Qt.AlignmentFlag.AlignCenter, str(i + 1))
        # node
        p.setPen(QPen(QColor("white"), 1.5))
        p.setBrush(color)
        p.drawEllipse(pos, 13, 13)
        p.setPen(QColor("white"))
        p.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
        p.drawText(int(xs + 22), int(y - 6), defang(d["name"]))
        p.setFont(QFont("Segoe UI", 8))
        p.setPen(color.lighter(150))
        p.drawText(int(xs + 22), int(y + 9),
                   f"{', '.join(d['ips'][:2])}   ↑{fmt_bytes(d['up'])} ↓{fmt_bytes(d['down'])}")
        p.setPen(QColor("#94a3b8"))
        p.drawText(int(xs + 22), int(y + 23), d["role"].split(" (")[0][:42])

    # affected computer (center)
    rect = box(vpos, "#dc2626", 210, 92)
    p.setPen(QPen(QColor("#dc2626"), 3))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(rect.adjusted(-5, -5, 5, 5), 9, 9)
    p.setPen(QColor("#fca5a5"))
    p.setFont(QFont("Segoe UI", 8, QFont.Weight.Bold))
    p.drawText(rect.adjusted(0, 4, 0, -66), Qt.AlignmentFlag.AlignCenter,
               "⚠ COMPROMISED" if victim else "NOT INFECTED")
    p.setPen(QColor("white"))
    p.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
    p.drawText(rect.adjusted(0, 22, 0, -38), Qt.AlignmentFlag.AlignCenter,
               victim["hostname"] if victim else "-")
    p.setFont(QFont("Segoe UI", 9))
    p.drawText(rect.adjusted(0, 50, 0, -4), Qt.AlignmentFlag.AlignCenter,
               f"{victim['ip']}\nuser: {victim['users']}" if victim else "")

    # legenda
    p.setFont(QFont("Segoe UI", 9))
    lx = 20
    for s in ("Critical", "High", "Medium"):
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(SEVERITY_COLORS[s]))
        p.drawEllipse(QPointF(lx + 6, h - 20), 6, 6)
        p.setPen(QColor("#e2e8f0"))
        p.drawText(lx + 16, h - 15, s)
        lx += 85
    p.setPen(QColor("#94a3b8"))
    p.drawText(lx + 10, h - 15, "Numbers = order of the 1st contact · thickness = data volume")
    p.end()
    return img


def image_to_data_uri(img):
    data = QByteArray()
    buf = QBuffer(data)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    img.save(buf, "PNG")
    buf.close()
    return "data:image/png;base64," + base64.b64encode(bytes(data)).decode()


class ForensicBrowser(QTextBrowser):
    """QTextBrowser that provides the images generated by the program."""

    def __init__(self):
        super().__init__()
        self.images = {}

    def loadResource(self, rtype, url):
        if url.toString() in self.images:
            return self.images[url.toString()]
        return super().loadResource(rtype, url)


class CaptureWorker(QThread):

    loaded = Signal(list)
    forensics = Signal(dict)
    error = Signal(str)
    progress = Signal(int, int)
    finished_reading = Signal(int)

    def __init__(self, filename):
        super().__init__()

        self.filename = filename
        self.cancel_requested = False

    def cancel(self):
        self.cancel_requested = True

    def run(self):

        results = []
        total_size = os.path.getsize(self.filename)
        collector = ForensicCollector()

        try:
            sha = hashlib.sha256()
            with open(self.filename, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    sha.update(chunk)

            with PcapReader(self.filename) as reader:

                last_percent = -1

                for packet in reader:

                    if self.cancel_requested:
                        break

                    results.append(self.analyze(packet))

                    try:
                        collector.feed(packet)
                    except Exception:
                        pass

                    try:
                        position = reader.f.tell()

                        percent = min(
                            99,
                            int(position / total_size * 100)
                        ) if total_size else 0

                    except Exception:
                        percent = 0

                    if percent != last_percent:
                        self.progress.emit(
                            percent,
                            len(results)
                        )
                        last_percent = percent

            if not self.cancel_requested:
                self.progress.emit(100, len(results))
                self.forensics.emit(
                    collector.finish(self.filename, sha.hexdigest())
                )

            self.loaded.emit(results)
            self.finished_reading.emit(len(results))

        except Exception as e:
            self.error.emit(str(e))

    @staticmethod
    def analyze(packet):

        src = dst = "-"
        sport = dport = "-"
        protocol = "OTHER"
        hostname = "-"
        dns_query = "-"
        mac = "-"
        tcp_flags = "-"

        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst

        elif IPv6 in packet:
            src = packet[IPv6].src
            dst = packet[IPv6].dst

        elif ARP in packet:
            src = packet[ARP].psrc
            dst = packet[ARP].pdst
            protocol = "ARP"

        if Ether in packet:
            mac = packet[Ether].src

        if TCP in packet:
            protocol = "TCP"
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            tcp_flags = str(packet[TCP].flags)

        elif UDP in packet:
            protocol = "UDP"
            sport = packet[UDP].sport
            dport = packet[UDP].dport

        elif ICMP in packet:
            protocol = "ICMP"

        elif IPv6 in packet and packet[IPv6].nh == 58:
            protocol = "ICMPv6"

        if DNS in packet:
            protocol = "DNS"

            try:
                qd = packet[DNS].qd

                # scapy >= 2.6: when is a DNSQR list, take the first element (the query)
                if isinstance(qd, list):
                    qd = qd[0] if qd else None

                if qd is not None and qd.qname:
                    dns_query = qd.qname.decode(
                        "utf-8",
                        errors="replace"
                    ).rstrip(".")

            except Exception:
                pass

        if DHCP in packet:
            try:
                for option in packet[DHCP].options:
                    if isinstance(option, tuple):
                        if option[0] == "hostname":
                            value = option[1]
                            if isinstance(value, bytes):
                                value = value.decode(
                                    "utf-8", errors="replace"
                                )
                            hostname = str(value)
            except Exception:
                pass

        timestamp = datetime.fromtimestamp(
            float(packet.time)
        ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

        result = {
            "time": timestamp,
            "src": src,
            "dst": dst,
            "sport": str(sport),
            "dport": str(dport),
            "protocol": protocol,
            "size": len(packet),
            "username": "Not available",
            "domain": "Not available",
            "identity": "Not available",
            "identity_source": "No verified identity metadata",
            "hostname": hostname,
            "dns_query": dns_query,
            "mac": mac,
            "tcp_flags": tcp_flags,
            "summary": packet.summary(),
            # Raw bytes: the detailed structure is only generated
            # when the package is selected (much faster).
            "_raw": (packet.__class__, bytes(packet)),
        }

        result["_search"] = " ".join(
            str(result[key]) for key in FIELDS.values()
        ).lower()

        return result


class MainWindow(QMainWindow):

    def __init__(self):

        super().__init__()

        self.setWindowTitle(APP_NAME)
        self.resize(1450, 850)

        self.settings = QSettings(
            "PCAPAnalyzer",
            "NetworkAnalyzer"
        )

        self.packets = []
        self.filtered = []
        self.checkboxes = {}
        self.worker = None
        self.forensic_report = None

        self.build_ui()

        theme = self.settings.value(
            "theme_v2", "Cyber"
        )

        self.theme_combo.setCurrentText(theme)
        self.apply_theme(theme)

        if self.settings.contains("fields"):

            saved_fields = self.settings.value("fields") or ""

            if isinstance(saved_fields, str):
                saved_fields = (
                    saved_fields.split(",") if saved_fields else []
                )

            for name, checkbox in self.checkboxes.items():
                checkbox.blockSignals(True)
                checkbox.setChecked(name in saved_fields)
                checkbox.blockSignals(False)

        self.update_table()

    def build_ui(self):

        central = BackgroundWidget()
        self.central = central
        self.setCentralWidget(central)

        logo_pixmap = draw_logo(256)
        self.setWindowIcon(QIcon(logo_pixmap))

        root = QVBoxLayout(central)

        # Header
        header = QHBoxLayout()

        logo = QLabel()
        logo.setPixmap(draw_logo(52))

        title = QLabel("PCAP ANALYZER")
        title.setObjectName("appTitle")

        title.setStyleSheet(
            "font-size: 26px; font-weight: bold; letter-spacing: 2px;"
        )

        subtitle = QLabel(
            "Forensic analysis of network traffic · detection of suspicious IPs "
            "· incident timeline"
        )
        subtitle.setObjectName("appSubtitle")

        title_box = QVBoxLayout()
        title_box.setSpacing(0)
        title_box.addWidget(title)
        title_box.addWidget(subtitle)

        self.theme_combo = QComboBox()

        self.theme_combo.addItems([
            "Cyber", "System", "Dark", "Light"
        ])

        self.theme_combo.currentTextChanged.connect(
            self.apply_theme
        )

        header.addWidget(logo)
        header.addLayout(title_box)
        header.addStretch()
        header.addWidget(QLabel("Appearance"))
        header.addWidget(self.theme_combo)

        root.addLayout(header)

        # Toolbar
        toolbar = QHBoxLayout()

        self.open_btn = QPushButton("Open Capture")
        self.open_btn.clicked.connect(self.open_file)

        self.csv_btn = QPushButton("Export to CSV")
        self.csv_btn.clicked.connect(self.export_csv)

        self.html_btn = QPushButton("Export to HTML")
        self.html_btn.clicked.connect(self.export_html)

        self.forensic_btn = QPushButton("Export Forensic Report")
        self.forensic_btn.clicked.connect(self.export_forensic)

        toolbar.addWidget(self.open_btn)
        toolbar.addWidget(self.csv_btn)
        toolbar.addWidget(self.html_btn)
        toolbar.addWidget(self.forensic_btn)

        root.addLayout(toolbar)

        # Progress section

        self.progress_label = QLabel("Ready")

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)

        self.progress_bar.setVisible(False)

        root.addWidget(self.progress_label)
        root.addWidget(self.progress_bar)

        self.file_label = QLabel("No capture loaded")
        root.addWidget(self.file_label)

        # Statistics
        stats = QHBoxLayout()

        self.total_label = QLabel("Packets: 0")
        self.ip_label = QLabel("Unique IPs: 0")
        self.protocol_label = QLabel("Protocols: 0")
        self.size_label = QLabel("Traffic: 0 MB")

        for label in (
            self.total_label,
            self.ip_label,
            self.protocol_label,
            self.size_label
        ):
            label.setObjectName("statCard")
            stats.addWidget(label)

        root.addLayout(stats)

        # Main splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Analysis Options
        field_panel = QWidget()
        field_layout = QVBoxLayout(field_panel)

        field_title = QLabel("Analysis Options")

        field_title.setStyleSheet(
            "font-size: 17px; font-weight: bold;"
        )

        field_layout.addWidget(field_title)

        select_all = QPushButton("Select All")

        select_all.clicked.connect(
            lambda: self.set_all_fields(True)
        )

        clear_all = QPushButton("Clear All")

        clear_all.clicked.connect(
            lambda: self.set_all_fields(False)
        )

        field_layout.addWidget(select_all)
        field_layout.addWidget(clear_all)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)

        field_content = QWidget()
        field_content_layout = QVBoxLayout(field_content)

        for field in FIELDS:

            checkbox = QCheckBox(field)
            checkbox.setChecked(True)

            checkbox.stateChanged.connect(
                self.fields_changed
            )

            self.checkboxes[field] = checkbox

            field_content_layout.addWidget(checkbox)

        field_content_layout.addStretch()

        scroll.setWidget(field_content)
        field_layout.addWidget(scroll)

        splitter.addWidget(field_panel)

        # Data panel
        data_panel = QWidget()
        data_layout = QVBoxLayout(data_panel)

        self.search = QLineEdit()

        self.search.setPlaceholderText(
            "Search IP, protocol, port, hostname..."
        )

        # Debounce: filters 300 ms after you stop typing
        self.search_timer = QTimer(self)
        self.search_timer.setSingleShot(True)
        self.search_timer.setInterval(300)
        self.search_timer.timeout.connect(self.apply_filter)

        self.search.textChanged.connect(
            lambda _: self.search_timer.start()
        )

        data_layout.addWidget(self.search)

        self.tabs = QTabWidget()

        self.model = PacketModel()

        self.table = QTableView()
        self.table.setModel(self.model)

        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        header = self.table.horizontalHeader()
        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        header.setStretchLastSection(True)
        header.setResizeContentsPrecision(200)

        self.table.selectionModel().selectionChanged.connect(
            self.show_details
        )

        # Duplo clique abre o separador de detalhes
        self.table.doubleClicked.connect(
            lambda _: self.tabs.setCurrentIndex(1)
        )

        self.tabs.addTab(self.table, "Packets")

        self.details = QTextEdit()
        self.details.setReadOnly(True)

        self.tabs.addTab(
            self.details, "Packet Details"
        )

        self.stats_text = QTextEdit()
        self.stats_text.setReadOnly(True)

        self.tabs.addTab(
            self.stats_text, "Statistics"
        )

        # Forensic Report (links disabled for security)
        self.forensic_view = ForensicBrowser()
        self.forensic_view.setOpenLinks(False)
        self.forensic_view.setOpenExternalLinks(False)
        self.forensic_view.setHtml(
            "<h2>Forensic Report</h2>"
            "<p>Open a capture to automatically generate the analysis.</p>"
        )

        self.tabs.addTab(
            self.forensic_view, "Forensic Report"
        )

        data_layout.addWidget(self.tabs)

        splitter.addWidget(data_panel)
        splitter.setSizes([230, 1150])

        root.addWidget(splitter, 1)

        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage("Ready")


    def selected_fields(self):

        return [
            name
            for name, checkbox in self.checkboxes.items()
            if checkbox.isChecked()
        ]

    def set_all_fields(self, value):

        for checkbox in self.checkboxes.values():
            checkbox.blockSignals(True)
            checkbox.setChecked(value)
            checkbox.blockSignals(False)

        self.fields_changed()

    def fields_changed(self, *_):

        selected = self.selected_fields()

        self.settings.setValue(
            "fields", ",".join(selected)
        )

        self.update_table()

    def apply_theme(self, theme):

        app = QApplication.instance()

        if theme == "Cyber":
            app.setStyleSheet(CYBER)

        elif theme == "Dark":
            app.setStyleSheet(DARK)

        elif theme == "Light":
            app.setStyleSheet(LIGHT)

        else:
            app.setStyleSheet("")
            app.setPalette(app.style().standardPalette())

        self.central.set_background(theme == "Cyber")

        self.settings.setValue("theme_v2", theme)

    def open_file(self):

        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Open Capture",
            "",
            "Capture Files (*.pcap *.pcapng);;All Files (*)"
        )

        if not filename:
            return

        self.packets = []
        self.filtered = []
        self.update_table()
        self.details.clear()
        self.forensic_report = None
        self.forensic_view.setHtml(
            "<h2>Forensic Report</h2><p>Analyzing capture...</p>"
        )

        self.file_label.setText(filename)

        self.open_btn.setEnabled(False)
        self.csv_btn.setEnabled(False)
        self.html_btn.setEnabled(False)
        self.forensic_btn.setEnabled(False)

        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)

        self.progress_label.setText(
            "Starting capture analysis..."
        )

        self.statusBar().showMessage(
            "Reading capture file..."
        )

        self.worker = CaptureWorker(filename)

        self.worker.progress.connect(
            self.update_progress
        )

        self.worker.loaded.connect(
            self.load_packets
        )

        self.worker.forensics.connect(
            self.load_forensics
        )

        self.worker.error.connect(
            self.load_error
        )

        self.worker.finished_reading.connect(
            self.reading_finished
        )

        self.worker.start()
        

    def update_progress(self, percent, packet_count):

        self.progress_bar.setValue(percent)

        self.progress_label.setText(
            f"Analyzing capture... "
            f"{packet_count:,} packets processed"
        )

        self.statusBar().showMessage(
            f"Reading capture: {percent}%"
        )


    def reading_finished(self, packet_count):

        self.progress_bar.setValue(100)

        self.progress_label.setText(
            f"Analysis completed: {packet_count:,} packets"
        )

        self.open_btn.setEnabled(True)
        self.csv_btn.setEnabled(True)
        self.html_btn.setEnabled(True)
        self.forensic_btn.setEnabled(True)

        self.statusBar().showMessage(
            "Capture analysis completed."
        )

    def load_forensics(self, report):

        self.forensic_report = report
        self.forensic_graph = draw_network_graph(report)
        self.forensic_view.images["graph://network.png"] = self.forensic_graph
        self.forensic_view.setHtml(
            build_forensic_html(report, graph_src="graph://network.png")
        )

        sus = report.get("sus_ip", {})
        self.model.set_suspicious(sus)

        if sus:
            self.progress_label.setText(
                f"⚠ {len(sus)} suspicious IPs detected — rows in "
                f"red (Critical), orange (High) and yellow (Medium)"
            )
            self.progress_label.setStyleSheet(
                "color: #dc2626; font-weight: bold;"
            )

        if report.get("iocs"):
            self.tabs.setCurrentWidget(self.forensic_view)

    def export_forensic(self):

        if not self.forensic_report:
            QMessageBox.warning(
                self, "Forensic Report",
                "Open and analyze a capture first."
            )
            return

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Export Forensic Report",
            "forensic_report.html",
            "HTML Files (*.html)"
        )

        if not filename:
            return

        try:
            with open(filename, "w", encoding="utf-8") as file:
                file.write(build_forensic_html(
                    self.forensic_report, standalone=True,
                    graph_src=image_to_data_uri(self.forensic_graph)
                ))

            QMessageBox.information(
                self, "Forensic Report",
                "Report exported. Open it in your browser and use "
                "Ctrl+P to save as PDF."
            )

        except Exception as e:
            QMessageBox.critical(self, "Export Error", str(e))


    def load_packets(self, packets):

        self.packets = packets
        self.filtered = packets

        self.update_table()
        self.update_statistics()

        self.statusBar().showMessage(
            f"Analysis completed: {len(packets)} packets"
        )

    def load_error(self, message):

        QMessageBox.critical(
            self,
            "Capture Error",
            message
        )

        self.statusBar().showMessage(
            "Analysis failed"
        )

        self.open_btn.setEnabled(True)
        self.csv_btn.setEnabled(True)
        self.html_btn.setEnabled(True)
        self.forensic_btn.setEnabled(True)

        self.progress_label.setText(
            "Analysis failed"
        )

        self.progress_bar.setVisible(False)

    def apply_filter(self, *_):

        text = self.search.text().lower().strip()

        if not text:
            self.filtered = self.packets
        else:
            self.filtered = [
                packet
                for packet in self.packets
                if text in packet["_search"]
            ]

        self.update_table()

    def update_table(self):

        self.model.set_content(
            self.filtered,
            self.selected_fields()
        )

        self.table.resizeColumnsToContents()

    def show_details(self, *_):

        rows = self.table.selectionModel().selectedRows()

        if not rows:
            return

        index = rows[0].row()

        if index >= len(self.filtered):
            return

        packet = self.filtered[index]

        content = "\n".join(
            f"{field}: {packet.get(key, '-')}"
            for field, key in FIELDS.items()
        )

        alerts = [
            self.model.suspicious[packet[k]]
            for k in ("src", "dst")
            if packet.get(k) in self.model.suspicious
        ]
        if alerts:
            content = "\n".join(
                f"⚠ SUSPICIOUS IP ({s}): {defang(n)} — {r}"
                for s, n, r in alerts
            ) + "\n\n" + content

        try:
            cls, raw = packet["_raw"]
            structure = cls(raw).show(dump=True)
        except Exception as e:
            structure = f"Unable to decode packet: {e}"

        content += "\n\nPacket Structure:\n" + structure

        self.details.setPlainText(content)

    def closeEvent(self, event):

        # Avoid crash "QThread destroyed while running"
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait()

        super().closeEvent(event)

    def update_statistics(self):

        protocols = Counter(
            p["protocol"] for p in self.packets
        )

        ips = set()

        for packet in self.packets:

            if packet["src"] != "-":
                ips.add(packet["src"])

            if packet["dst"] != "-":
                ips.add(packet["dst"])

        total_bytes = sum(
            p["size"] for p in self.packets
        )

        self.total_label.setText(
            f"Packets: {len(self.packets):,}"
        )

        self.ip_label.setText(
            f"Unique IPs: {len(ips):,}"
        )

        self.protocol_label.setText(
            f"Protocols: {len(protocols)}"
        )

        self.size_label.setText(
            f"Traffic: {total_bytes / 1024**2:.2f} MB"
        )

        lines = [
            "PROTOCOL DISTRIBUTION",
            ""
        ]

        for protocol, count in protocols.most_common():

            percentage = (
                count / len(self.packets) * 100
                if self.packets else 0
            )

            lines.append(
                f"{protocol}: {count:,} ({percentage:.1f}%)"
            )

        self.stats_text.setPlainText(
            "\n".join(lines)
        )


    def export_csv(self):

        if not self.filtered:
            QMessageBox.warning(
                self, "Export", "No packets available."
            )
            return

        fields = self.selected_fields()

        if not fields:
            QMessageBox.warning(
                self, "Export", "Select at least one field."
            )
            return

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Export CSV",
            "pcap_analysis.csv",
            "CSV Files (*.csv)"
        )

        if not filename:
            return

        try:

            with open(
                filename,
                "w",
                newline="",
                encoding="utf-8-sig"
            ) as file:

                writer = csv.writer(file)

                writer.writerow(fields)

                for packet in self.filtered:

                    writer.writerow([
                        packet.get(FIELDS[field], "-")
                        for field in fields
                    ])

            QMessageBox.information(
                self,
                "Export",
                "CSV report exported successfully."
            )

        except Exception as e:

            QMessageBox.critical(
                self,
                "Export Error",
                str(e)
            )

    def export_html(self):

        packets = self.filtered
        fields = self.selected_fields()

        if not packets or not fields:

            QMessageBox.warning(
                self,
                "HTML Export",
                "Load a capture and select fields first."
            )

            return

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Export HTML Report",
            "pcap_report.html",
            "HTML Files (*.html)"
        )

        if not filename:
            return

        protocols = Counter(
            p["protocol"] for p in packets
        )

        ips = Counter()

        for packet in packets:

            if packet["src"] != "-":
                ips[packet["src"]] += 1

            if packet["dst"] != "-":
                ips[packet["dst"]] += 1

        total_bytes = sum(
            p["size"] for p in packets
        )

        # Protocol chart
        chart = ""

        for protocol, count in protocols.most_common():

            percentage = count / len(packets) * 100

            chart += f"""
            <div class="chart-row">
                <div class="chart-label">
                    <span>{html.escape(protocol)}</span>
                    <span>{count:,} ({percentage:.1f}%)</span>
                </div>

                <div class="bar-bg">
                    <div class="bar"
                         style="width:{percentage}%"></div>
                </div>
            </div>
            """

        # Most active IPs
        ip_rows = ""

        for ip, count in ips.most_common(10):

            ip_rows += f"""
            <tr>
                <td>{html.escape(ip)}</td>
                <td>{count:,}</td>
            </tr>
            """

        # Dynamic table headers
        headers = "".join(
            f"<th>{html.escape(field)}</th>"
            for field in fields
        )

        # Dynamic packet rows
        rows = ""

        for packet in packets:

            cells = "".join(
                "<td>" + html.escape(
                    str(packet.get(FIELDS[field], "-"))
                ) + "</td>"
                for field in fields
            )

            rows += f"<tr>{cells}</tr>"

        generated = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        document = """
<!DOCTYPE html>
<html lang="en">

<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>PCAP Analyzer Report</title>

<style>

:root {
    --bg: #101827;
    --panel: #1b2638;
    --text: #e5edf8;
    --muted: #91a1b8;
    --border: #334155;
    --accent: #3b82f6;
    --input: #253349;
}

[data-theme="light"] {
    --bg: #f1f5f9;
    --panel: white;
    --text: #1e293b;
    --muted: #64748b;
    --border: #e2e8f0;
    --accent: #2563eb;
    --input: #f8fafc;
}

* { box-sizing: border-box; }

body {
    margin: 0;
    padding: 30px;
    background: var(--bg);
    color: var(--text);
    font-family: Arial, sans-serif;
}

.container {
    max-width: 1600px;
    margin: auto;
}

header {
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 15px;
    margin-bottom: 30px;
}

h1 { margin: 0; }

.muted {
    color: var(--muted);
    margin-top: 8px;
}

button {
    background: var(--accent);
    color: white;
    border: 0;
    padding: 11px 16px;
    border-radius: 7px;
    cursor: pointer;
    margin: 3px;
}

.cards {
    display: grid;
    grid-template-columns: repeat(auto-fit,minmax(180px,1fr));
    gap: 15px;
    margin-bottom: 20px;
}

.card, .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
}

.value {
    font-size: 27px;
    font-weight: bold;
    margin-top: 12px;
}

.grid {
    display: grid;
    grid-template-columns: repeat(auto-fit,minmax(300px,1fr));
    gap: 20px;
    margin-bottom: 20px;
}

.chart-row { margin: 15px 0; }

.chart-label {
    display: flex;
    justify-content: space-between;
    margin-bottom: 6px;
}

.bar-bg {
    height: 9px;
    background: var(--border);
    border-radius: 10px;
}

.bar {
    height: 100%;
    background: var(--accent);
    border-radius: 10px;
}

.search {
    width: 100%;
    padding: 12px;
    margin-bottom: 15px;
    background: var(--input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 7px;
}

.table-wrap {
    overflow: auto;
    max-height: 650px;
}

table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}

th, td {
    padding: 12px;
    border-bottom: 1px solid var(--border);
    text-align: left;
    white-space: nowrap;
}

th {
    position: sticky;
    top: 0;
    background: var(--panel);
}

.footer {
    text-align: center;
    color: var(--muted);
    padding: 25px;
}

@media print {
    body {
        background: white;
        color: black;
    }

    button, .search {
        display: none;
    }

    .table-wrap {
        max-height: none;
        overflow: visible;
    }

    th { position: static; }
}

</style>
</head>

<body data-theme="dark">

<div class="container">

<header>

    <div>
        <h1>PCAP Analyzer</h1>

        <div class="muted">
            Network Traffic Analysis Report
        </div>

        <div class="muted">
            Generated: __DATE__
        </div>
    </div>

    <div>
        <button onclick="toggleTheme()">
            Dark / Light
        </button>

        <button onclick="window.print()">
            Export PDF / Print
        </button>
    </div>

</header>

<section class="cards">

    <div class="card">
        <div class="muted">Total Packets</div>
        <div class="value">__TOTAL__</div>
    </div>

    <div class="card">
        <div class="muted">Total Traffic</div>
        <div class="value">__SIZE__</div>
    </div>

    <div class="card">
        <div class="muted">Unique IP Addresses</div>
        <div class="value">__IPS__</div>
    </div>

    <div class="card">
        <div class="muted">Protocols</div>
        <div class="value">__PROTOCOLS__</div>
    </div>

</section>

<section class="grid">

    <div class="panel">
        <h2>Protocol Distribution</h2>
        __CHART__
    </div>

    <div class="panel">
        <h2>Most Active IP Addresses</h2>

        <table>
            <thead>
                <tr>
                    <th>IP Address</th>
                    <th>Packets</th>
                </tr>
            </thead>

            <tbody>
                __IP_ROWS__
            </tbody>
        </table>
    </div>

</section>

<section class="panel">

    <h2>Packet Analysis</h2>

    <input
        class="search"
        id="search"
        placeholder="Search packets..."
        oninput="filterPackets()"
    >

    <div class="table-wrap">

        <table id="packets">

            <thead>
                <tr>__HEADERS__</tr>
            </thead>

            <tbody>
                __ROWS__
            </tbody>

        </table>

    </div>

</section>

<div class="footer">
    Generated by PCAP Analyzer
</div>

</div>

<script>

function toggleTheme() {

    const body = document.body;

    body.dataset.theme =
        body.dataset.theme === "dark"
        ? "light"
        : "dark";
}

function filterPackets() {

    const value = document.getElementById("search")
        .value.toLowerCase();

    document.querySelectorAll(
        "#packets tbody tr"
    ).forEach(row => {

        row.style.display =
            row.textContent.toLowerCase().includes(value)
            ? ""
            : "none";

    });
}

</script>

</body>
</html>
"""

        replacements = {
            "__DATE__": html.escape(generated),
            "__TOTAL__": f"{len(packets):,}",
            "__SIZE__": f"{total_bytes / 1024**2:.2f} MB",
            "__IPS__": f"{len(ips):,}",
            "__PROTOCOLS__": str(len(protocols)),
            "__CHART__": chart,
            "__IP_ROWS__": ip_rows,
            "__HEADERS__": headers,
            "__ROWS__": rows
        }

        for key, value in replacements.items():
            document = document.replace(key, value)

        try:

            with open(
                filename,
                "w",
                encoding="utf-8"
            ) as file:

                file.write(document)

            QMessageBox.information(
                self,
                "HTML Export",
                "HTML report successfully created."
            )

        except Exception as e:

            QMessageBox.critical(
                self,
                "Export Error",
                str(e)
            )


if __name__ == "__main__":

    app = QApplication(sys.argv)

    font = app.font()
    font.setPointSize(10)
    app.setFont(font)

    window = MainWindow()
    window.show()

    # Bring the window to the front (Windows often opens it 
    # behind VS Code when launched from the terminal)
    window.setWindowState(
        window.windowState() & ~Qt.WindowState.WindowMinimized
        | Qt.WindowState.WindowActive
    )
    window.raise_()
    window.activateWindow()

    def bring_to_front():
        window.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
        window.show()
        window.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, False)
        window.show()
        window.raise_()
        window.activateWindow()

    QTimer.singleShot(300, bring_to_front)

    sys.exit(app.exec())

