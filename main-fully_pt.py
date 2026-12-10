#----------------------------------------------------
# Analisador PCap - Ferramenta de análise forense 
# de tráfego de rede e detecção de atividade suspeita.
# (c) 2026, Rui Pinto
#----------------------------------------------------
# Antes de executar, instale os pacotes necessários:
# 
# pip install PySide6, scapy
#
# Uso:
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
except Exception:  # versões antigas do scapy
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


APP_NAME = "Analisador Pacotes (PCap)"

FIELDS = {
    "Data/Hora": "time",
    "IP Fonte": "src",
    "IP Destino": "dst",
    "Porta Fonte": "sport",
    "Porta Destino": "dport",
    "Protocolo": "protocol",
    "Tamanho do Pacote": "size",
    "Nome utilizador": "username",
    "Domínio": "domain",
    "Identidade completa": "identity",
    "Detecção (fonte)": "identity_source",
    "Anfitrião": "hostname",
    "Consulta DNS": "dns_query",
    "Endereço MAC": "mac",
    "Sinalizadores TCP": "tcp_flags",
    "Sumário pacote": "summary",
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
#  ANÁLISE FORENSE
# ====================================================================

# Domínios legítimos conhecidos (não são classificados como suspeitos)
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

# TLDs muito usados em campanhas de malware / domínios descartáveis
SUSPICIOUS_TLDS = (
    ".su", ".cyou", ".sbs", ".lat", ".cc", ".top", ".xyz", ".icu",
    ".click", ".shop", ".online", ".site", ".buzz", ".rest",
    ".monster", ".pw", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip",
    ".mov", ".bond", ".cfd", ".quest", ".autos", ".beauty",
)

# Palavras típicas de sites falsos de download / phishing
SUSPICIOUS_WORDS = (
    "file", "mega", "hub", "download", "crack", "free", "keygen",
    "security", "firewall", "verify", "captcha", "update", "setup",
)

SEVERITY_COLORS = {
    "Crítico": "#dc2626",
    "Alto": "#ea580c",
    "Médio": "#ca8a04",
    "Info": "#2563eb",
}

# Fundo claro das linhas do relatório, por gravidade
SEVERITY_TINTS = {
    "Crítico": "#fee2e2",
    "Alto": "#ffedd5",
    "Médio": "#fef9c3",
}

# Cores das linhas na tabela de pacotes (texto branco)
SEVERITY_ROW_COLORS = {
    "Crítico": "#b91c1c",
    "Alto": "#c2410c",
    "Médio": "#a16207",
}

SEVERITY_RANK = {"Info": 0, "Médio": 1, "Alto": 2, "Crítico": 3}

# Assinaturas (magic bytes) para identificar ficheiros em HTTP
FILE_MAGIC = (
    (b"MZ", "Executável Windows (.exe / .dll)"),
    (b"PK\x03\x04", "Arquivo ZIP (ou .docx/.xlsx/.jar)"),
    (b"Rar!", "Arquivo RAR"),
    (b"7z\xbc\xaf\x27\x1c", "Arquivo 7-Zip"),
    (b"\xd0\xcf\x11\xe0", "Instalador MSI / documento Office antigo"),
    (b"%PDF", "Documento PDF"),
    (b"\x1f\x8b", "Arquivo GZIP"),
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
    """Torna domínios/URLs não clicáveis (boa prática em relatórios)."""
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
    """Extrai o nome do servidor (SNI) de um TLS ClientHello."""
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
    """Divide um fluxo TCP reconstruído em mensagens HTTP."""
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
    """Recolhe evidências pacote a pacote e produz as conclusões."""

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

        # ---------- 1. Classificação dos domínios ----------
        domains = {}
        for name, (t, src) in self.dns_first.items():
            if self._ignored(name) or self._safe(name):
                continue
            score, reasons = 0, []
            tld = "." + name.rsplit(".", 1)[-1]
            if tld in SUSPICIOUS_TLDS:
                score += 2
                reasons.append(f"TLD de risco ({tld})")
            base = name.rsplit(".", 1)[0]
            words = [w for w in SUSPICIOUS_WORDS if w in base]
            if words:
                score += min(2, len(words))
                reasons.append("Palavras típicas de malware/phishing: "
                               + ", ".join(words))
            if re.search(r"[a-z]\d+\.", name + "."):
                score += 1
                reasons.append("Nome com números (domínio descartável)")
            domains[name] = {
                "name": name, "first_dns": t, "client": src,
                "ips": sorted(self.dns_answers.get(name, ())),
                "score": score, "reasons": reasons,
                "first": None, "last": None, "up": 0, "down": 0,
                "conns": 0, "flows": [], "http": [],
            }

        # Associar ligações TCP a cada domínio (via respostas DNS)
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

        # Pedidos HTTP em texto claro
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
                d["reasons"].append("Pedidos HTTP com padrão de C2 "
                                    "(/api/, id=, token=)")
            if d["down"] >= 1024 ** 2 and d["down"] > 5 * d["up"]:
                d["payload"] = True
                d["score"] += 1
                d["reasons"].append(f"Download grande ({fmt_bytes(d['down'])})")
            else:
                d["payload"] = False
            if d["up"] >= 500 * 1024 and d["up"] > 3 * d["down"]:
                d["exfil"] = True
                d["score"] += 3
                d["reasons"].append(f"Envio anormal de dados "
                                    f"({fmt_bytes(d['up'])} enviados)")
            else:
                d["exfil"] = False

        suspicious = {n: d for n, d in domains.items() if d["score"] >= 2}

        # Domínios desconhecidos consultados mesmo antes dos maliciosos
        if suspicious:
            start = min(d["first_dns"] for d in suspicious.values())
            for n, d in domains.items():
                if n not in suspicious and start - 5 <= d["first_dns"] <= start:
                    d["score"] = 2
                    d["reasons"].append("Consultado imediatamente antes dos "
                                        "domínios maliciosos (provável "
                                        "redirecionamento)")
                    suspicious[n] = d

        # ---------- 2. Papel de cada domínio ----------
        payload_start = min(
            (d["first"] for d in suspicious.values()
             if d["payload"] and d["first"]), default=None)

        for d in suspicious.values():
            if d["c2_http"] or d["exfil"]:
                d["role"], d["severity"] = ("Comando e Controlo (C2) / "
                                            "destino dos dados roubados",
                                            "Crítico")
            elif d["payload"]:
                d["role"], d["severity"] = ("Entrega do ficheiro malicioso "
                                            "(payload)", "Crítico")
            elif payload_start and d["first_dns"] < payload_start:
                d["role"], d["severity"] = ("Redirecionamento / site isco",
                                            "Médio")
            elif payload_start:
                d["role"], d["severity"] = ("Contacto pós-infeção (possível "
                                            "2.ª fase ou C2 secundário)",
                                            "Alto")
            else:
                d["role"], d["severity"] = "Domínio suspeito", "Médio"

        ordered = sorted(suspicious.values(), key=lambda d: d["first_dns"])
        r["iocs"] = ordered

        # IP suspeito -> (gravidade, domínio, papel), para colorir a tabela
        sus_ip = {}
        for d in ordered:
            for ip in d["ips"]:
                cur = sus_ip.get(ip)
                if not cur or SEVERITY_RANK[d["severity"]] > SEVERITY_RANK[cur[0]]:
                    sus_ip[ip] = (d["severity"], d["name"], d["role"])
        r["sus_ip"] = sus_ip

        # ---------- 3. Computadores ----------
        affected = sorted({d["client"] for d in ordered if is_internal(d["client"])})
        dcs = (self.kerberos_servers | self.ldap_servers) & set(self.host_macs)
        hosts = []
        for ip in sorted(self.host_macs, key=lambda x: ipaddress.ip_address(x)):
            if ip in affected:
                role = "Estação de trabalho — COMPROMETIDA"
            elif ip in dcs:
                role = "Controlador de domínio (Kerberos/LDAP)"
            elif ip in self.routers or ip in self.dhcp_servers:
                role = "Router / Gateway / servidor DHCP"
            else:
                role = "Equipamento da rede"
            hosts.append({
                "ip": ip, "hostname": self.hostname(ip),
                "mac": ", ".join(sorted(self.host_macs[ip])),
                "users": ", ".join(sorted(self.host_users.get(ip, ()))) or "-",
                "role": role, "affected": ip in affected,
            })
        r["hosts"] = hosts
        r["affected"] = [h for h in hosts if h["affected"]]

        # ---------- 4. Exfiltração ----------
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

        # ---------- 5. Conteúdo HTTP (C2 em texto claro) ----------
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
                        server_msgs.append((st["t"], key[0], "Dados enviados (POST)",
                                            unquote_plus(text[:300])))
                    elif seg_key == "s":
                        for magic, kind in FILE_MAGIC:
                            if body.startswith(magic) and len(body) > 1024:
                                for n in self.ip_domains.get(key[2], ()):
                                    http_files[n] = kind
                                break
                        if "navigator." in text and "<script" in text.lower():
                            findings.append((st["t"], key[0], "O servidor devolveu um "
                                             "script que recolhe informação do "
                                             "sistema (navigator.*, WebGL) e a "
                                             "envia de volta — fingerprinting."))
                        elif len(text.strip()) < 400 and "<" not in text:
                            server_msgs.append((st["t"], key[0],
                                                "Resposta do servidor",
                                                text.strip()))
                            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
                                try:
                                    if not is_internal(ip) and ipaddress.ip_address(ip):
                                        public_ips.add(ip)
                                except ValueError:
                                    pass
        # remover duplicados mantendo a ordem
        seen = set()
        r["server_msgs"] = [m for m in server_msgs
                            if not (m[3] in seen or seen.add(m[3]))]
        seen = set()
        r["findings"] = [f for f in findings
                         if not (f[2] in seen or seen.add(f[2]))]
        r["c2_http"] = c2_http
        r["public_ips"] = sorted(public_ips)

        # ---------- 6. Cronologia ----------
        ev = []

        def add(t, host, cat, desc, sev="Info"):
            if t:
                ev.append({"time": t, "host": host, "cat": cat,
                           "desc": desc, "sev": sev})

        for t, mac, name, ip in self.dhcp_events:
            add(t, self.host_label(ip) if is_internal(ip) else name, "Rede",
                f"O computador {name} (MAC {mac}) pediu endereço IP por DHCP.")
        for (ip, user), (t, realm) in self.krb_events.items():
            add(t, self.host_label(ip), "Autenticação",
                f"O utilizador '{user}' autenticou-se no domínio {realm} "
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
                    "Contexto",
                    "Actividade imediatamente anterior: visitou "
                    + ", ".join(defang(c) for c in context[:5]) + ".")

        for d in ordered:
            add(d["first_dns"], self.host_label(d["client"]), "DNS",
                f"Consulta DNS a {defang(d['name'])} → "
                f"{', '.join(d['ips']) or 'sem resposta'} ({d['role']}).",
                d["severity"])
            if d["payload"]:
                big = max(d["flows"], key=lambda f: f[4])
                add(big[1], self.host_label(big[0][0]), "Download",
                    f"Descarregou {fmt_bytes(big[4])} de {defang(d['name'])} "
                    f"({big[0][2]}:{big[0][3]}) entre {fmt_time(big[1])} e "
                    f"{fmt_time(big[2])} — ficheiro malicioso (payload).",
                    "Crítico")
            elif d["role"].startswith("Contacto pós") and d["down"] >= 50 * 1024:
                add(d["first"], self.host_label(d["client"]), "Download",
                    f"Recebeu {fmt_bytes(d['down'])} de {defang(d['name'])} "
                    f"— possível componente adicional (2.ª fase).", "Alto")

        if payload_start:
            post = [d for d in ordered
                    if d["first"] and d["first"] > payload_start
                    and not d["payload"]
                    and d["first_dns"] >= payload_start]
            if post:
                first_post = min(post, key=lambda d: d["first"])
                r["infection_time"] = first_post["first"]
                add(first_post["first"], self.host_label(first_post["client"]),
                    "Infeção",
                    f"Primeira comunicação do malware após o download "
                    f"({defang(first_post['name'])}). Indica que o ficheiro "
                    f"foi executado.", "Crítico")
        r.setdefault("infection_time", None)

        for h in c2_http:
            add(h["time"], self.host_label(h["src"]), "C2 (HTTP)",
                f"{h['method']} hxxp://{defang(h['host'])}{h['uri'][:110]}",
                "Crítico")
        for t, ip, text in r["findings"]:
            add(t, self.host_label(ip), "C2 (HTTP)", text, "Crítico")
        for t, ip, kind, text in r["server_msgs"]:
            add(t, self.host_label(ip), "C2 (HTTP)",
                f"{kind}: “{text[:200]}”", "Crítico")
        for x in exfil:
            add(x["time"], self.host_label(x["host"]), "Exfiltração",
                f"Enviou {fmt_bytes(x['up'])} para {defang(x['domain'])} "
                f"({x['ip']}:{x['port']}) e recebeu só {fmt_bytes(x['down'])}.",
                "Crítico")
        if ordered:
            last = max((d["last"] for d in ordered if d["last"]), default=None)
            add(last, "-", "Fim", "Última comunicação com infraestrutura "
                "maliciosa registada na captura.", "Alto")

        ev.sort(key=lambda e: e["time"])
        r["timeline"] = ev

        # ---------- 7. Ficheiro e tipo de malware ----------
        r["payload_files"] = [self._file_analysis(d, http_files.get(d["name"]),
                                                  r.get("infection_time"))
                              for d in ordered if d["payload"]]
        r["malware"] = self._malware_analysis(r, ordered)

        # ---------- 8. Conclusão ----------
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
            evidence.append("Tipo confirmado pela assinatura do ficheiro "
                            "(magic bytes) na sessão HTTP.")
        else:
            confirmed = False
            if re.search(r"arch|zip|rar|7z|pack", sub):
                ftype = ("Arquivo comprimido (ZIP/RAR) com um executável "
                         "(.exe) no interior")
                evidence.append(f"O subdomínio '{sub}' indica um arquivo "
                                f"(“archive”).")
            else:
                ftype = "Executável / instalador falso (.exe ou .msi)"
        if re.search(r"file|mega|hub|download|share", name):
            evidence.append("O domínio imita um serviço de partilha de "
                            "ficheiros (tipo MEGA / “file hub”), isco típico "
                            "de software “grátis” ou crackeado.")
        if 5 * 1024 ** 2 <= d["down"] <= 300 * 1024 ** 2:
            evidence.append(f"O tamanho ({fmt_bytes(d['down'])}) é típico de "
                            f"instaladores falsos, muitas vezes aumentados de "
                            f"propósito para escapar a antivírus e sandboxes.")
        if infection_time and d["last"]:
            delta = int(infection_time - d["last"])
            evidence.append(f"O ficheiro foi aberto/executado: {max(delta, 0)} s "
                            f"depois de terminar o download o computador começou "
                            f"a comunicar com servidores maliciosos.")
        if not confirmed:
            evidence.append("O download foi feito por HTTPS: o nome e o "
                            "conteúdo do ficheiro estão cifrados, por isso o "
                            "tipo é deduzido e não confirmado.")
        return {
            "domínio": name, "ips": d["ips"], "tamanho": d["down"],
            "início": d["first"], "fim": d["last"], "tipo": ftype,
            "confirmado": confirmed, "evidência": evidence,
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
            evidence.append("O malware abriu os browsers " + " e ".join(agents)
                            + " e apontou-os para o servidor C2 "
                            "(/api/set_agent). É uma técnica usada para roubar "
                            "cookies de sessão e palavras-passe guardadas.")
        if r["findings"]:
            evidence.append("O C2 enviou um script de fingerprinting que recolhe "
                            "dados do sistema (plataforma, CPU, memória, placa "
                            "gráfica, idioma).")
        if total_exfil:
            evidence.append(f"Foram enviados {fmt_bytes(total_exfil)} para o C2 "
                            f"em {len(r['exfil'])} ligações cifradas "
                            f"(exfiltração dos dados roubados).")
        if archive_msg:
            evidence.append("O servidor junta os dados roubados num arquivo .zip "
                            "identificado pelo IP público da vítima.")
        post = [d for d in ordered if d["role"].startswith("Contacto pós")]
        if post:
            evidence.append("Contactou outros servidores depois da infeção ("
                            + ", ".join(defang(d["name"]) for d in post)
                            + "), possivelmente para receber módulos "
                            "adicionais ou configurações.")

        if agents or total_exfil:
            mtype = "Infostealer (ladrão de informação / credenciais)"
            goal = ("Roubar palavras-passe, cookies de sessão, dados dos "
                    "browsers e informação do sistema, e enviá-los para o "
                    "atacante.")
        elif c2:
            mtype = "Trojan com comando e controlo (backdoor)"
            goal = "Dar controlo remoto do computador ao atacante."
        else:
            mtype = "Ficheiro malicioso (downloader)"
            goal = "Descarregar e executar outro malware."
        return {"type": mtype, "goal": goal, "evidence": evidence,
                "c2": [d["name"] for d in c2], "agents": agents}

    def _conclusion(self, r, ordered):
        if not ordered:
            return ("Não foram identificados indicadores claros de "
                    "compromisso nesta captura com as regras automáticas "
                    "utilizadas.")
        parts = []
        for h in r["affected"]:
            users = f", utilizado pela conta '{h['users']}'" if h["users"] != "-" else ""
            dom = f" no domínio {', '.join(r['realms'])}" if r["realms"] else ""
            parts.append(f"Foi identificado o comprometimento do computador "
                         f"{h['hostname']} ({h['ip']}){users}{dom}.")
        redirect = [d for d in ordered if d["role"].startswith("Redirec")]
        payload = [d for d in ordered if d["payload"]]
        c2 = [d for d in ordered if d["c2_http"] or d["exfil"]]
        post = [d for d in ordered if d["role"].startswith("Contacto pós")]
        if redirect:
            parts.append("A infeção começou na navegação web: o browser passou "
                         "por " + ", ".join(defang(d["name"]) for d in redirect)
                         + f" (a partir das {fmt_time(redirect[0]['first_dns'])}).")
        if payload:
            p = payload[0]
            parts.append(f"Às {fmt_time(p['first'])} foi descarregado um "
                         f"ficheiro de cerca de {fmt_bytes(p['down'])} a partir "
                         f"de {defang(p['name'])}, que corresponde ao malware.")
        if r.get("infection_time"):
            parts.append(f"Às {fmt_time(r['infection_time'])} o computador "
                         f"começou a comunicar com servidores maliciosos, o que "
                         f"mostra que o ficheiro foi executado.")
        if c2:
            total = sum(x["up"] for x in r["exfil"])
            parts.append("O servidor de comando e controlo "
                         + ", ".join(defang(d["name"]) for d in c2)
                         + " recebeu informação do sistema e dos browsers"
                         + (f", num total de cerca de {fmt_bytes(total)} "
                            f"enviados (exfiltração)" if total else "") + ".")
        if r["public_ips"]:
            parts.append("O servidor referiu o IP público da vítima: "
                         + ", ".join(r["public_ips"]) + ".")
        if post:
            parts.append("Depois houve contacto com "
                         + ", ".join(defang(d["name"]) for d in post)
                         + ", possivelmente para descarregar componentes "
                         "adicionais.")
        if r.get("payload_files"):
            f = r["payload_files"][0]
            parts.append(f"O ficheiro que infetou o computador é, "
                         f"{'comprovadamente' if f['confirmed'] else 'muito provavelmente'}, "
                         f"um(a) {f['type'].lower()}.")
        if r.get("malware"):
            parts.append(f"Pelo comportamento observado, o malware é um "
                         f"{r['malware']['type']}.")
        return " ".join(parts)


class RawHTML(str):
    """Texto HTML que não deve ser escapado."""


def kill_chain_steps(r):
    """Passos da infeção para o diagrama."""
    iocs = r.get("iocs") or []
    steps = []
    ctx = [x for x in r.get("timeline", []) if x["cat"] == "Contexto"]
    if ctx:
        steps.append(("🌐", "Navegação", fmt_time(ctx[0]["time"]),
                      ctx[0]["desc"].split("visitou ")[-1].split(",")[0].rstrip(".")))
    redirect = [d for d in iocs if d["role"].startswith("Redirec")]
    if redirect:
        steps.append(("🎣", "Site isco", fmt_time(redirect[0]["first_dns"]),
                      defang(redirect[-1]["name"])))
    payload = [d for d in iocs if d["payload"]]
    if payload:
        steps.append(("📦", "Download", fmt_time(payload[0]["first"]),
                      f"{fmt_bytes(payload[0]['down'])} de {defang(payload[0]['name'])}"))
    if r.get("infection_time"):
        steps.append(("💥", "Execução", fmt_time(r["infection_time"]),
                      "malware executado"))
    c2 = [d for d in iocs if d["c2_http"] or d["exfil"]]
    if c2:
        steps.append(("📡", "C2", fmt_time(c2[0]["first_dns"]), defang(c2[0]["name"])))
    if r.get("exfil"):
        steps.append(("📤", "Exfiltração", fmt_time(r["exfil"][0]["time"]),
                      fmt_bytes(sum(x["up"] for x in r["exfil"])) + " roubados"))
    post = [d for d in iocs if d["role"].startswith("Contacto pós")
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
            for s in ("Crítico", "Alto", "Médio")) + "</p>")

    def sev(s):
        c = SEVERITY_COLORS.get(s, "#64748b")
        return RawHTML(f'<span style="color:white; background-color:{c};">'
                       f'&nbsp;{e(s)}&nbsp;</span>')

    if standalone:
        out.append("""<!DOCTYPE html><html lang="pt"><head><meta charset="UTF-8">
<title>Relatório Forense</title><style>
body{font-family:Arial,sans-serif;max-width:1200px;margin:auto;padding:28px;
background:#fff;color:#1e293b;line-height:1.45}
h1{border-bottom:3px solid #305080;padding-bottom:8px}
h2{color:#305080;margin-top:32px}
table{border-collapse:collapse;font-size:13px;margin:8px 0 18px}
th,td{border:1px solid #cbd5e1}
.box{background:#f1f5f9;border-left:5px solid #dc2626;padding:12px 16px}
@media print{h2{page-break-after:avoid} tr{page-break-inside:avoid}}
</style></head><body>""")

    out.append("<h1>Relatório de Análise Forense de Tráfego de Rede</h1>")
    out.append(f"<p>Gerado por {e(APP_NAME)} em "
               f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}. "
               f"Todas as horas estão em <b>UTC</b>. Os domínios aparecem "
               f"neutralizados (ex.: exemplo[.]com) para não serem clicáveis.</p>")

    # 1. Identificação
    out.append("<h2>1. Identificação da evidência</h2>")
    dur = (r["last"] - r["first"]) if r["first"] else 0
    table(["Campo", "Valor"], [
        ["Ficheiro", r["file"]],
        ["SHA-256", r["sha256"]],
        ["Número de pacotes", f"{r['packets']:,}"],
        ["Início da captura", fmt_datetime(r["first"]) + " UTC"],
        ["Fim da captura", fmt_datetime(r["last"]) + " UTC"],
        ["Duração", f"{int(dur // 60)} min {int(dur % 60)} s"],
        ["Domínio Windows (AD)", ", ".join(r["ad_domains"] + r["realms"]) or "-"],
    ])

    # 2. Conclusão
    out.append("<h2>2. Resumo executivo / Conclusão</h2>")
    color = "#dc2626" if r["iocs"] else "#16a34a"
    verdict = "COMPROMETIMENTO CONFIRMADO" if r["iocs"] else "SEM INDÍCIOS DE COMPROMETIMENTO"
    out.append(f'<p><b style="color:{color};">Veredicto: {verdict}</b></p>')
    out.append(f'<div class="box"><p>{e(r["conclusion"])}</p></div>')

    steps = kill_chain_steps(r)
    if steps:
        out.append("<h3>Cadeia da infeção</h3>")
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
        out.append("<h3>Mapa de comunicações</h3>")
        out.append(f'<p><img src="{graph_src}" width="1000"></p>')

    # 3. Equipamentos
    out.append("<h2>3. Equipamentos identificados na rede</h2>")
    table(["IP", "Nome", "MAC", "Utilizador(es)", "Função / Estado"],
          [[h["ip"], h["hostname"], h["mac"], h["users"],
            RawHTML(f'<b style="color:#dc2626;">{e(h["role"])}</b>')
            if h["affected"] else h["role"]] for h in r["hosts"]])

    # 4. Computadores afetados
    out.append("<h2>4. Computadores afetados</h2>")
    if r["affected"]:
        table(["IP", "Nome", "MAC", "Utilizador", "IP público (deduzido)"],
              [[h["ip"], h["hostname"], h["mac"], h["users"],
                ", ".join(r["public_ips"]) or "-"] for h in r["affected"]])
    else:
        out.append("<p>Nenhum computador afetado identificado.</p>")

    # 5. IOCs
    out.append("<h2>5. Indicadores de compromisso (IPs e domínios suspeitos)</h2>")
    if r["iocs"]:
        legend()
        table(["Gravidade", "Domínio", "IP(s)", "Papel na infeção",
               "1.º contacto", "Último", "Enviado", "Recebido", "Motivos"],
              [[sev(d["severity"]),
                RawHTML(f'<b>{e(defang(d["name"]))}</b>'),
                RawHTML("<br>".join(ip_badge(ip, d["severity"])
                                    for ip in d["ips"]) or "-"),
                d["role"], fmt_time(d["first_dns"]), fmt_time(d["last"]),
                fmt_bytes(d["up"]), fmt_bytes(d["down"]),
                "; ".join(d["reasons"])] for d in r["iocs"]],
              tints=[SEVERITY_TINTS.get(d["severity"]) for d in r["iocs"]])

        out.append("<p><b>Resumo por IP suspeito:</b></p>")
        ips = sorted(r["sus_ip"].items(),
                     key=lambda x: -SEVERITY_RANK[x[1][0]])
        table(["IP", "Gravidade", "Domínio", "Papel"],
              [[RawHTML(ip_badge(ip, s)), sev(s), defang(n), role]
               for ip, (s, n, role) in ips],
              tints=[SEVERITY_TINTS.get(s) for _, (s, _n, _r) in ips])
    else:
        out.append("<p>Nenhum.</p>")

    # 6. Cronologia
    out.append("<h2>6. Cronologia dos acontecimentos</h2>")
    legend()
    table(["Hora (UTC)", "Gravidade", "Computador", "Categoria", "Descrição"],
          [[fmt_time(x["time"]), sev(x["sev"]), x["host"], x["cat"], x["desc"]]
           for x in r["timeline"]],
          tints=[SEVERITY_TINTS.get(x["sev"]) for x in r["timeline"]])

    # 7. C2
    out.append("<h2>7. Comunicação com o servidor de comando e controlo (C2)</h2>")
    if r["c2_http"]:
        table(["Hora", "Origem", "Método", "Host", "URI", "User-Agent"],
              [[fmt_time(h["time"]), h["src"], h["method"], defang(h["host"]),
                h["uri"][:160], h["ua"][:90]] for h in r["c2_http"]])
    else:
        out.append("<p>Não foram vistos pedidos HTTP em texto claro para "
                   "domínios suspeitos (a comunicação pode estar cifrada).</p>")
    if r["findings"] or r["server_msgs"]:
        out.append("<p><b>Conteúdo recuperado das sessões HTTP:</b></p><ul>")
        for t, _ip, text in r["findings"]:
            out.append(f"<li>{fmt_time(t)} — {e(text)}</li>")
        for t, ip, kind, text in r["server_msgs"]:
            out.append(f"<li>{fmt_time(t)} — <b>{e(kind)}:</b> "
                       f"<code>{e(text[:300])}</code></li>")
        out.append("</ul>")

    # 8. Exfiltração
    out.append("<h2>8. Exfiltração de dados</h2>")
    if r["exfil"]:
        total = sum(x["up"] for x in r["exfil"])
        out.append(f"<p>Foram detetadas <b>{len(r['exfil'])}</b> ligações com "
                   f"envio anormal de dados, total de <b>{fmt_bytes(total)}</b>.</p>")
        table(["Início", "Fim", "Computador", "Destino", "IP:porta",
               "Enviado", "Recebido"],
              [[fmt_time(x["time"]), fmt_time(x["end"]), x["host"],
                defang(x["domain"]), f"{x['ip']}:{x['port']}",
                fmt_bytes(x["up"]), fmt_bytes(x["down"])] for x in r["exfil"]])
    else:
        out.append("<p>Não foi detetada exfiltração significativa.</p>")

    # 9. Ficheiro que infetou / tipo de malware
    out.append("<h2>9. Ficheiro que infetou o computador e tipo de malware</h2>")
    files = r.get("payload_files") or []
    mal = r.get("malware")
    if files:
        for f in files:
            status = ("<b style='color:#16a34a;'>Confirmado</b>" if f["confirmed"]
                      else "<b style='color:#ea580c;'>Deduzido (não confirmado)</b>")
            table(["Campo", "Valor"], [
                ["Tipo de ficheiro",
                 RawHTML(f'<b style="color:#dc2626;">{e(f["type"])}</b>')],
                ["Grau de certeza", RawHTML(status)],
                ["Origem", RawHTML(f"<b>{e(defang(f['domain']))}</b> — "
                                   + ", ".join(ip_badge(ip, "Crítico")
                                               for ip in f["ips"]))],
                ["Tamanho", fmt_bytes(f["size"])],
                ["Download", f"{fmt_time(f['start'])} → {fmt_time(f['end'])} UTC"],
            ], tints=[SEVERITY_TINTS["Crítico"]] + [None] * 4)
            out.append("<p><b>Porque se chegou a este tipo de ficheiro:</b></p><ul>")
            for ev in f["evidence"]:
                out.append(f"<li>{e(ev)}</li>")
            out.append("</ul>")
    else:
        out.append("<p>Não foi identificado nenhum download suspeito.</p>")

    if mal:
        table(["Campo", "Valor"], [
            ["Tipo de malware",
             RawHTML(f'<b style="color:#dc2626;">{e(mal["type"])}</b>')],
            ["Objetivo", mal["goal"]],
            ["Servidor(es) C2", ", ".join(defang(c) for c in mal["c2"]) or "-"],
            ["Browsers visados", ", ".join(mal["agents"]) or "-"],
        ], tints=[SEVERITY_TINTS["Crítico"], None, None, None])
        out.append("<p><b>Evidências do comportamento:</b></p><ul>")
        for ev in mal["evidence"]:
            out.append(f"<li>{e(ev)}</li>")
        out.append("</ul>")
        out.append("<p><i>Limitação:</i> a família exata do malware não pode ser "
                   "confirmada só com o tráfego de rede. Para isso é preciso "
                   "recolher o ficheiro do disco do computador afetado e "
                   "analisá-lo (hash, sandbox, antivírus).</p>")

    # 10. Recomendações
    out.append("<h2>10. Recomendações</h2><ol>")
    for h in r["affected"]:
        out.append(f"<li>Isolar imediatamente {e(h['hostname'])} ({e(h['ip'])}) "
                   f"da rede.</li>")
        if h["users"] != "-":
            out.append(f"<li>Alterar todas as palavras-passe da conta "
                       f"<b>{e(h['users'])}</b> (domínio e as guardadas nos "
                       f"browsers) e terminar as sessões ativas.</li>")
    if r["iocs"]:
        out.append("<li>Bloquear na firewall/DNS os domínios e IPs da secção 5.</li>")
        out.append("<li>Recolher o ficheiro descarregado e analisá-lo num "
                   "ambiente isolado (sandbox).</li>")
        out.append("<li>Procurar os mesmos indicadores nos registos de outros "
                   "computadores da organização.</li>")
        out.append("<li>Reinstalar o sistema operativo do computador afetado.</li>")
    else:
        out.append("<li>Manter a monitorização.</li>")
    out.append("</ol>")

    # 11. Metodologia
    out.append("<h2>11. Metodologia</h2><ul>"
               "<li>Leitura offline do ficheiro de captura com Scapy (nenhum "
               "site foi visitado).</li>"
               "<li>Identificação dos equipamentos por DHCP (nome), Ethernet "
               "(MAC) e Kerberos (utilizador e domínio).</li>"
               "<li>Correlação das consultas DNS com as ligações TCP para saber "
               "quantos dados foram trocados com cada domínio.</li>"
               "<li>Classificação dos domínios por regras: TLD de risco, "
               "palavras suspeitas, padrões de C2 em HTTP, downloads grandes e "
               "envio anormal de dados.</li>"
               "<li>Reconstrução e descompressão das sessões HTTP em texto claro "
               "para recuperar o conteúdo trocado com o C2.</li>"
               "<li>As conclusões são automáticas e devem ser confirmadas por "
               "um analista.</li></ul>")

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
    """Modelo leve para a tabela: não cria um objeto por célula."""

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
#  GRÁFICOS (desenhados no código, sem ficheiros externos)
# ====================================================================

def draw_logo(size=56):
    """Escudo com lupa: símbolo de análise de segurança."""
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
    """Fundo com rede de nós, grelha, código binário e radar."""
    w, h = max(w, 1), max(h, 1)
    pm = QPixmap(w, h)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    g = QLinearGradient(0, 0, w, h)
    g.setColorAt(0, QColor("#050b18"))
    g.setColorAt(0.5, QColor("#0a1a33"))
    g.setColorAt(1, QColor("#06101f"))
    p.fillRect(pm.rect(), g)

    # grelha
    p.setPen(QPen(QColor(56, 189, 248, 16), 1))
    for x in range(0, w, 40):
        p.drawLine(x, 0, x, h)
    for y in range(0, h, 40):
        p.drawLine(0, y, w, y)

    # rede de nós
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
    # alguns nós "ameaça" a vermelho
    for n in nodes[:4]:
        p.setBrush(QColor(239, 68, 68, 140))
        p.drawEllipse(n, 5, 5)
        p.setPen(QPen(QColor(239, 68, 68, 90), 1.5))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(n, 11, 11)
        p.setPen(Qt.PenStyle.NoPen)

    # colunas de código binário / hexadecimal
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

    # vinheta
    rg = QRadialGradient(w / 2, h / 2, max(w, h) * 0.75)
    rg.setColorAt(0, QColor(0, 0, 0, 0))
    rg.setColorAt(1, QColor(0, 0, 0, 150))
    p.fillRect(pm.rect(), rg)
    p.end()
    return pm


class BackgroundWidget(QWidget):
    """Widget central que pinta o fundo temático."""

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
    """Mapa das comunicações do computador afetado com os IPs suspeitos."""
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
    p.drawText(20, 30, "Mapa de comunicações do computador afetado")

    victim = r["affected"][0] if r.get("affected") else None
    vpos = QPointF(420, h / 2 + 10)
    others = [x for x in r.get("hosts", []) if not x["affected"]]

    def box(center, color, w_, h_):
        rect = QRectF(center.x() - w_ / 2, center.y() - h_ / 2, w_, h_)
        p.setPen(QPen(QColor(color), 2))
        p.setBrush(QColor(15, 35, 60))
        p.drawRoundedRect(rect, 6, 6)
        return rect

    # equipamentos internos (esquerda)
    for i, hst in enumerate(others):
        pos = QPointF(135, (i + 1) * h / (len(others) + 1) + 10)
        p.setPen(QPen(QColor(148, 163, 184, 160), 2, Qt.PenStyle.DashLine))
        p.drawLine(pos, vpos)
        rect = box(pos, "#64748b", 230, 54)
        p.setPen(QColor("#e2e8f0"))
        p.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
        p.drawText(rect.adjusted(6, 4, -6, -26), Qt.AlignmentFlag.AlignCenter,
                   hst["hostname"] if hst["hostname"] != "-" else "Equipamento")
        p.setFont(QFont("Segoe UI", 8))
        p.drawText(rect.adjusted(6, 22, -6, -4), Qt.AlignmentFlag.AlignCenter,
                   f"{hst['ip']}\n{hst['role'].split(' (')[0]}")

    # domínios / IPs suspeitos (direita)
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
        # nó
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

    # computador afetado (centro)
    rect = box(vpos, "#dc2626", 210, 92)
    p.setPen(QPen(QColor("#dc2626"), 3))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(rect.adjusted(-5, -5, 5, 5), 9, 9)
    p.setPen(QColor("#fca5a5"))
    p.setFont(QFont("Segoe UI", 8, QFont.Weight.Bold))
    p.drawText(rect.adjusted(0, 4, 0, -66), Qt.AlignmentFlag.AlignCenter,
               "⚠ COMPROMETIDO" if victim else "SEM INFEÇÃO")
    p.setPen(QColor("white"))
    p.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
    p.drawText(rect.adjusted(0, 22, 0, -38), Qt.AlignmentFlag.AlignCenter,
               victim["hostname"] if victim else "-")
    p.setFont(QFont("Segoe UI", 9))
    p.drawText(rect.adjusted(0, 50, 0, -4), Qt.AlignmentFlag.AlignCenter,
               f"{victim['ip']}\nutilizador: {victim['users']}" if victim else "")

    # legenda
    p.setFont(QFont("Segoe UI", 9))
    lx = 20
    for s in ("Crítico", "Alto", "Médio"):
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(SEVERITY_COLORS[s]))
        p.drawEllipse(QPointF(lx + 6, h - 20), 6, 6)
        p.setPen(QColor("#e2e8f0"))
        p.drawText(lx + 16, h - 15, s)
        lx += 85
    p.setPen(QColor("#94a3b8"))
    p.drawText(lx + 10, h - 15, "Números = ordem do 1.º contacto · espessura = volume de dados")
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
    """QTextBrowser que fornece as imagens geradas pelo programa."""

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

                # scapy >= 2.6: qd é uma lista de DNSQR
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
            # Bytes brutos: a estrutura detalhada só é gerada
            # quando o pacote é selecionado (muito mais rápido).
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

        title = QLabel("Analisador PCAP")
        title.setObjectName("appTitle")

        title.setStyleSheet(
            "font-size: 26px; font-weight: bold; letter-spacing: 2px;"
        )

        subtitle = QLabel(
            "Análise forense de tráfego de rede · deteção de IPs "
            "suspeitos · cronologia de incidentes"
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
        header.addWidget(QLabel("Aparência"))
        header.addWidget(self.theme_combo)

        root.addLayout(header)

        # Toolbar
        toolbar = QHBoxLayout()

        self.open_btn = QPushButton("Abrir Captura")
        self.open_btn.clicked.connect(self.open_file)

        self.csv_btn = QPushButton("Exporta CSV")
        self.csv_btn.clicked.connect(self.export_csv)

        self.html_btn = QPushButton("Exporta HTML")
        self.html_btn.clicked.connect(self.export_html)

        self.forensic_btn = QPushButton("Exporta Relatório Forense")
        self.forensic_btn.clicked.connect(self.export_forensic)

        toolbar.addWidget(self.open_btn)
        toolbar.addWidget(self.csv_btn)
        toolbar.addWidget(self.html_btn)
        toolbar.addWidget(self.forensic_btn)

        root.addLayout(toolbar)

        # Progress section

        self.progress_label = QLabel("Pronto")

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)

        self.progress_bar.setVisible(False)

        root.addWidget(self.progress_label)
        root.addWidget(self.progress_bar)

        self.file_label = QLabel("Sem captura carregada")
        root.addWidget(self.file_label)

        # Estatísticas
        stats = QHBoxLayout()

        self.total_label = QLabel("Pacotes: 0")
        self.ip_label = QLabel("IPs únicos: 0")
        self.protocol_label = QLabel("Protocolos: 0")
        self.size_label = QLabel("Tráfego: 0 MB")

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

        field_title = QLabel("Opções de Análise")

        field_title.setStyleSheet(
            "font-size: 17px; font-weight: bold;"
        )

        field_layout.addWidget(field_title)

        select_all = QPushButton("Seleccionar Tudo")

        select_all.clicked.connect(
            lambda: self.set_all_fields(True)
        )

        clear_all = QPushButton("Limpar tudo")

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
            "Pesquisar IP, protocolo, porta, hostname..."
        )

        # Debounce: filtra 300 ms depois de parar de escrever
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

        self.tabs.addTab(self.table, "Pacotes")

        self.details = QTextEdit()
        self.details.setReadOnly(True)

        self.tabs.addTab(
            self.details, "Detalhes Pacotes"
        )

        self.stats_text = QTextEdit()
        self.stats_text.setReadOnly(True)

        self.tabs.addTab(
            self.stats_text, "Estatísticas"
        )

        # Relatório forense (links desativados por segurança)
        self.forensic_view = ForensicBrowser()
        self.forensic_view.setOpenLinks(False)
        self.forensic_view.setOpenExternalLinks(False)
        self.forensic_view.setHtml(
            "<h2>Relatório Forense</h2>"
            "<p>Abra uma captura para gerar automaticamente a análise.</p>"
        )

        self.tabs.addTab(
            self.forensic_view, "Relatório Forense"
        )

        data_layout.addWidget(self.tabs)

        splitter.addWidget(data_panel)
        splitter.setSizes([230, 1150])

        root.addWidget(splitter, 1)

        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage("Pronto")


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
            "<h2>Relatório Forense</h2><p>A analisar a captura...</p>"
        )

        self.file_label.setText(filename)

        self.open_btn.setEnabled(False)
        self.csv_btn.setEnabled(False)
        self.html_btn.setEnabled(False)
        self.forensic_btn.setEnabled(False)

        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)

        self.progress_label.setText(
            "Iniciando análise..."
        )

        self.statusBar().showMessage(
            "Lendo arquivo de captura..."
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
            f"Analisando captura... "
            f"{packet_count:,} pacotes processados"
        )

        self.statusBar().showMessage(
            f"Lendo captura: {percent}%"

        )


    def reading_finished(self, packet_count):

        self.progress_bar.setValue(100)

        self.progress_label.setText(
            f"Análise concluída: {packet_count:,} pacotes"
        )

        self.open_btn.setEnabled(True)
        self.csv_btn.setEnabled(True)
        self.html_btn.setEnabled(True)
        self.forensic_btn.setEnabled(True)

        self.statusBar().showMessage(
            "Análise da captura concluída."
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
                f"⚠ {len(sus)} IPs suspeitos detetados — linhas a "
                f"vermelho (Crítico), laranja (Alto) e amarelo (Médio)"
            )
            self.progress_label.setStyleSheet(
                "color: #dc2626; font-weight: bold;"
            )

        if report.get("iocs"):
            self.tabs.setCurrentWidget(self.forensic_view)

    def export_forensic(self):

        if not self.forensic_report:
            QMessageBox.warning(
                self, "Relatório Forense",
                "Abra e analise uma captura primeiro."
            )
            return

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar Relatório Forense",
            "relatorio_forense.html",
            "Ficheiros HTML (*.html)"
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
                self, "Relatório Forense",
                "Relatório exportado. Abra-o no browser e use "
                "Ctrl+P para guardar em PDF."
            )

        except Exception as e:
            QMessageBox.critical(self, "Erro na Exportação", str(e))


    def load_packets(self, packets):

        self.packets = packets
        self.filtered = packets

        self.update_table()
        self.update_statistics()

        self.statusBar().showMessage(
            f"Análise concluída: {len(packets)} pacotes"
        )

    def load_error(self, message):

        QMessageBox.critical(
            self,
            "Erro na Captura",
            message
        )

        self.statusBar().showMessage(
            "Análise falhou"
        )

        self.open_btn.setEnabled(True)
        self.csv_btn.setEnabled(True)
        self.html_btn.setEnabled(True)
        self.forensic_btn.setEnabled(True)

        self.progress_label.setText(
            "Análise falhou"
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
                f"⚠ IP SUSPEITO ({s}): {defang(n)} — {r}"
                for s, n, r in alerts
            ) + "\n\n" + content

        try:
            cls, raw = packet["_raw"]
            structure = cls(raw).show(dump=True)
        except Exception as e:
            structure = f"Impossível decodificar pacote: {e}"

        content += "\n\nEstrutura do Pacote:\n" + structure

        self.details.setPlainText(content)

    def closeEvent(self, event):

        # Evita crash "QThread destroyed while running"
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
            f"Pacotes: {len(self.packets):,}"
        )

        self.ip_label.setText(
            f"IPs Únicos: {len(ips):,}"
        )

        self.protocol_label.setText(
            f"Protocolos: {len(protocols)}"
        )

        self.size_label.setText(
            f"Tráfego: {total_bytes / 1024**2:.2f} MB"
        )

        lines = [
            "DISTRIBUIÇÃO DE PROTOCOLOS",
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
                self, "Exportação", "Sem pacotes para exportar."
            )
            return

        fields = self.selected_fields()

        if not fields:
            QMessageBox.warning(
                self, "Exportação", "Selecione pelo menos um campo."
            )
            return

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar CSV",
            "pcap_analysis.csv",
            "Ficheiros CSV (*.csv)"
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
                "Exportação",
                "Relatório CSV exportado com sucesso."
            )

        except Exception as e:

            QMessageBox.critical(
                self,
                "Erro na Exportação",
                str(e)
            )

    def export_html(self):

        packets = self.filtered
        fields = self.selected_fields()

        if not packets or not fields:

            QMessageBox.warning(
                self,
                "Exportação",
                "Carregue uma captura e selecione os campos primeiro."
            )

            return

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar Relatório HTML",
            "pcap_report.html",
            "Ficheiros HTML (*.html)"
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

<title>Relatório Analisador PCAP</title>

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
            Relatório do Analisador de Tráfego
        </div>

        <div class="muted">
            Gerado: __DATE__
        </div>
    </div>

    <div>
        <button onclick="toggleTheme()">
            Escuro / Claro
        </button>

        <button onclick="window.print()">
            Exportar PDF / Imprimir
        </button>
    </div>

</header>

<section class="cards">

    <div class="card">
        <div class="muted">Total Pacotes</div>
        <div class="value">__TOTAL__</div>
    </div>

    <div class="card">
        <div class="muted">Total Tráfego</div>
        <div class="value">__SIZE__</div>
    </div>

    <div class="card">
        <div class="muted">Endereços IP Únicos</div>
        <div class="value">__IPS__</div>
    </div>

    <div class="card">
        <div class="muted">Protocolos</div>
        <div class="value">__PROTOCOLS__</div>
    </div>

</section>

<section class="grid">

    <div class="panel">
        <h2>Distribuição de Protocolos</h2>
        __CHART__
    </div>

    <div class="panel">
        <h2>Endereços IP Mais Ativos</h2>

        <table>
            <thead>
                <tr>
                    <th>Endereços IP</th>
                    <th>Pacotes</th>
                </tr>
            </thead>

            <tbody>
                __IP_ROWS__
            </tbody>
        </table>
    </div>

</section>

<section class="panel">

    <h2>Análise de Pacotes</h2>

    <input
        class="search"
        id="search"
        placeholder="Pesquisar pacotes..."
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
    Gerado pelo Analisador PCAP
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
                "Exportação HTML",
                "Relatório HTML criado com sucesso."
            )

        except Exception as e:

            QMessageBox.critical(
                self,
                "Erro na Exportação",
                str(e)
            )


if __name__ == "__main__":

    app = QApplication(sys.argv)

    font = app.font()
    font.setPointSize(10)
    app.setFont(font)

    window = MainWindow()
    window.show()

    # Trazer a janela para a frente (o Windows abre-a muitas vezes
    # atrás do VS Code quando é lançada a partir do terminal)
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

