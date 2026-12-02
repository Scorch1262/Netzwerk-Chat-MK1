#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Netzwerk-Chat  -  v1.6.0

Lokaler Netzwerk-Chat als Website. Läuft auf EINEM Rechner im Netzwerk,
alle anderen öffnen nur die Seite im Browser (keine Installation).

- Anmeldung automatisch über den Windows-Benutzer (integrierte Windows-
  Anmeldung / NTLM - derselbe Name, den "whoami" liefert)
  Firefox: einmalige Freigabe per /einrichten.reg (wird vom Server passend
  erzeugt und auf der Anmeldeseite angeboten)
- Eigenes App-Symbol, wenn die Seite auf iPad/iPhone ("Zum Home-Bildschirm")
  oder Android als Web-App gespeichert wird
- Hinweis auf neue Nachrichten auch bei minimiertem Fenster: blinkender
  Fenstertitel, Symbol mit Zähler und - nach einmaliger Freigabe über
  /einrichten.reg - Windows-Benachrichtigungen (Chrome, Edge, Firefox)
- Live-Anzeige, wer die Seite gerade geöffnet hat (online / offline)
- Chatverlauf je Person wird verschlüsselt in SQLite gespeichert und beim
  erneuten Öffnen automatisch wiederhergestellt. Der Schlüssel liegt nur im
  Arbeitsspeicher und wird bei jedem Programmstart neu erzeugt - alte Chats
  werden beim Neustart verworfen.
- Nur Python-Standardbibliothek, keine zusätzlichen Pakete

Start:  python netzwerk_chat.py            (Port 8090)
        python netzwerk_chat.py --port 9000
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import socket
import sqlite3
import struct
import sys
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "1.6.0"

# --------------------------------------------------------------------------
# Einstellungen (per Kommandozeile überschreibbar)
# --------------------------------------------------------------------------
if getattr(sys, "frozen", False):          # als exe (PyInstaller)
    APP_DIR = os.path.dirname(sys.executable)
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))

CFG = {
    "host": "0.0.0.0",
    "port": 8090,     # 8000, 8080, 8081-8083, 8097, 5000-5003 sind im Netz bereits belegt
    "db": os.path.join(APP_DIR, "netzwerk_chat.db"),
    "manual_login": True,      # Ersatz-Anmeldung per Namenseingabe, falls NTLM nicht klappt
    "session_days": 30,
}
COOKIE_NAME = "nchat_sid"
KEEPALIVE_S = 10          # Ping-Intervall der Live-Verbindung
OFFLINE_GRACE_S = 4       # Karenzzeit, damit ein Seiten-Neuladen nicht "offline" blinkt
MAX_MSG_LEN = 4000
MAX_BODY = 64 * 1024


def log(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


# --------------------------------------------------------------------------
# NTLM (nur Benutzername auslesen - keine Passwortprüfung)
# --------------------------------------------------------------------------
NTLM_SIG = b"NTLMSSP\x00"


def ntlm_type(data):
    if len(data) < 12 or data[:8] != NTLM_SIG:
        return 0
    return struct.unpack_from("<I", data, 8)[0]


def ntlm_build_challenge():
    """Type-2-Nachricht (Challenge) an den Browser."""
    flags = 0xA2898205  # UNICODE|REQUEST_TARGET|NTLM|ALWAYS_SIGN|TARGET_TYPE_DOMAIN|
    #                     EXT_SESSIONSECURITY|TARGET_INFO|VERSION|128|56
    domain = "NETZCHAT".encode("utf-16-le")
    computer = (socket.gethostname().split(".")[0].upper()[:15] or "SERVER").encode("utf-16-le")

    def av(av_id, value):
        return struct.pack("<HH", av_id, len(value)) + value

    target_info = av(2, domain) + av(1, computer) + av(4, domain) + av(3, computer) + av(0, b"")
    version = struct.pack("<BBH", 10, 0, 19041) + b"\x00\x00\x00" + bytes([15])
    header_len = 56
    msg = (
        NTLM_SIG
        + struct.pack("<I", 2)
        + struct.pack("<HHI", len(domain), len(domain), header_len)
        + struct.pack("<I", flags)
        + os.urandom(8)
        + b"\x00" * 8
        + struct.pack("<HHI", len(target_info), len(target_info), header_len + len(domain))
        + version
        + domain
        + target_info
    )
    return msg


def ntlm_parse_authenticate(data):
    """Type-3-Nachricht auswerten -> {'user', 'domain', 'workstation'}"""
    if len(data) < 52 or ntlm_type(data) != 3:
        return None
    flags = struct.unpack_from("<I", data, 60)[0] if len(data) >= 64 else 1
    enc = "utf-16-le" if flags & 1 else "cp850"

    def field(off):
        length, _maxlen, offset = struct.unpack_from("<HHI", data, off)
        return data[offset:offset + length].decode(enc, "replace").strip()

    try:
        return {"domain": field(28), "user": field(36), "workstation": field(44)}
    except (struct.error, ValueError):
        return None


# --------------------------------------------------------------------------
# Verschlüsselung der gespeicherten Nachrichten
# --------------------------------------------------------------------------
class RamCipher:
    """Verschlüsselt Nachrichtentexte für die Datenbank.

    Der Schlüssel wird bei jedem Programmstart zufällig erzeugt und existiert
    nur im Arbeitsspeicher - in der Datei steht nie ein lesbarer Text.
    Verfahren (nur Standardbibliothek): HMAC-SHA256 als Schlüsselstrom im
    Zählermodus + HMAC-SHA256-Prüfsumme (Encrypt-then-MAC).
    """

    def __init__(self):
        master = secrets.token_bytes(32)
        self.k_enc = hmac.new(master, b"enc", hashlib.sha256).digest()
        self.k_mac = hmac.new(master, b"mac", hashlib.sha256).digest()

    def _stream(self, nonce, length):
        out = bytearray()
        counter = 0
        while len(out) < length:
            out += hmac.new(self.k_enc, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
            counter += 1
        return bytes(out[:length])

    def encrypt(self, text):
        data = text.encode("utf-8")
        nonce = secrets.token_bytes(16)
        ct = bytes(a ^ b for a, b in zip(data, self._stream(nonce, len(data))))
        tag = hmac.new(self.k_mac, nonce + ct, hashlib.sha256).digest()[:16]
        return base64.b64encode(nonce + tag + ct).decode("ascii")

    def decrypt(self, blob):
        try:
            raw = base64.b64decode(blob)
        except (ValueError, base64.binascii.Error):
            return None
        nonce, tag, ct = raw[:16], raw[16:32], raw[32:]
        if not hmac.compare_digest(tag, hmac.new(self.k_mac, nonce + ct, hashlib.sha256).digest()[:16]):
            return None
        return bytes(a ^ b for a, b in zip(ct, self._stream(nonce, len(ct)))).decode("utf-8", "replace")


CIPHER = RamCipher()


# --------------------------------------------------------------------------
# Datenbank
# --------------------------------------------------------------------------
class Store:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS users(
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, domain TEXT,
                    host TEXT, last_seen REAL);
                CREATE TABLE IF NOT EXISTS sessions(
                    token TEXT PRIMARY KEY, user_id TEXT NOT NULL, created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS messages(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT NOT NULL,
                    recipient TEXT NOT NULL, text TEXT NOT NULL, ts REAL NOT NULL,
                    read INTEGER NOT NULL DEFAULT 0);
                CREATE INDEX IF NOT EXISTS idx_pair ON messages(sender, recipient, id);
                CREATE INDEX IF NOT EXISTS idx_unread ON messages(recipient, read);
                DROP TABLE IF EXISTS keys;
                """
            )
            # Schlüssel des letzten Laufs ist weg -> alte Chats sind nicht mehr lesbar
            removed = self.db.execute("DELETE FROM messages").rowcount
            self.db.commit()
            self.db.execute("VACUUM")
            if removed:
                log("%d Nachricht(en) aus dem letzten Lauf verworfen" % removed)

    def _q(self, sql, args=(), commit=False):
        with self.lock:
            cur = self.db.execute(sql, args)
            rows = cur.fetchall()
            if commit:
                self.db.commit()
            return rows, cur.lastrowid

    def upsert_user(self, uid, name, domain, host):
        self._q(
            """INSERT INTO users(id, name, domain, host, last_seen) VALUES(?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET name=excluded.name, domain=excluded.domain,
               host=excluded.host, last_seen=excluded.last_seen""",
            (uid, name, domain, host, time.time()), commit=True)

    def user(self, uid):
        rows, _ = self._q("SELECT * FROM users WHERE id=?", (uid,))
        return dict(rows[0]) if rows else None

    def users(self):
        rows, _ = self._q("SELECT * FROM users ORDER BY name COLLATE NOCASE")
        return [dict(r) for r in rows]

    def create_session(self, uid):
        token = secrets.token_urlsafe(32)
        self._q("INSERT INTO sessions(token, user_id, created) VALUES(?,?,?)",
                (token, uid, time.time()), commit=True)
        return token

    def user_for_token(self, token):
        min_created = time.time() - CFG["session_days"] * 86400
        rows, _ = self._q(
            """SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
               WHERE s.token=? AND s.created > ?""", (token, min_created))
        return dict(rows[0]) if rows else None

    def add_message(self, sender, recipient, text):
        ts = time.time()
        _, mid = self._q("INSERT INTO messages(sender, recipient, text, ts) VALUES(?,?,?,?)",
                         (sender, recipient, CIPHER.encrypt(text), ts), commit=True)
        return {"id": mid, "from": sender, "to": recipient, "text": text, "ts": ts}

    def history(self, me, partner, limit=500):
        rows, _ = self._q(
            """SELECT * FROM (
                 SELECT id, sender, recipient, text, ts FROM messages
                 WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?)
                 ORDER BY id DESC LIMIT ?) ORDER BY id ASC""",
            (me, partner, partner, me, limit))
        out = []
        for r in rows:
            text = CIPHER.decrypt(r["text"])
            if text is not None:
                out.append({"id": r["id"], "from": r["sender"], "to": r["recipient"],
                            "text": text, "ts": r["ts"]})
        return out

    def mark_read(self, me, partner):
        self._q("UPDATE messages SET read=1 WHERE recipient=? AND sender=? AND read=0",
                (me, partner), commit=True)

    def unread_counts(self, me):
        rows, _ = self._q(
            "SELECT sender, COUNT(*) AS n FROM messages WHERE recipient=? AND read=0 GROUP BY sender",
            (me,))
        return {r["sender"]: r["n"] for r in rows}

    def last_contact(self, me):
        rows, _ = self._q(
            """SELECT CASE WHEN sender=? THEN recipient ELSE sender END AS partner, MAX(ts) AS t
               FROM messages WHERE sender=? OR recipient=? GROUP BY partner""", (me, me, me))
        return {r["partner"]: r["t"] for r in rows}


# --------------------------------------------------------------------------
# Präsenz / Live-Verbindungen
# --------------------------------------------------------------------------
class Hub:
    def __init__(self):
        self.lock = threading.Lock()
        self.conns = {}            # cid -> (uid, queue)
        self.by_user = {}          # uid -> set(cid)
        self.pending_offline = set()

    def online_ids(self):
        with self.lock:
            return list(self.by_user.keys())

    def _broadcast(self, event):
        for _uid, q in self.conns.values():
            q.put(event)

    def add(self, cid, uid):
        q = queue.Queue()
        with self.lock:
            old = self.conns.pop(cid, None)
            if old:
                old[1].put(None)
                self.by_user.get(old[0], set()).discard(cid)
            was_online = bool(self.by_user.get(uid))
            self.conns[cid] = (uid, q)
            self.by_user.setdefault(uid, set()).add(cid)
            if uid in self.pending_offline:
                self.pending_offline.discard(uid)   # war nur kurz weg -> nichts melden
            elif not was_online:
                self._broadcast({"type": "presence", "id": uid, "online": True})
        return q

    def remove(self, cid, q=None, uid=None):
        with self.lock:
            entry = self.conns.get(cid)
            if not entry or (q is not None and entry[1] is not q) or (uid and entry[0] != uid):
                return
            self.conns.pop(cid)
            entry[1].put(None)
            owner = entry[0]
            cids = self.by_user.get(owner, set())
            cids.discard(cid)
            if not cids:
                self.by_user.pop(owner, None)
                self.pending_offline.add(owner)
                t = threading.Timer(OFFLINE_GRACE_S, self._check_offline, (owner,))
                t.daemon = True
                t.start()

    def _check_offline(self, uid):
        with self.lock:
            if uid in self.pending_offline and not self.by_user.get(uid):
                self.pending_offline.discard(uid)
                self._broadcast({"type": "presence", "id": uid, "online": False})
                log("offline: " + uid)

    def send_to_user(self, uid, event):
        with self.lock:
            for cid in self.by_user.get(uid, ()):
                self.conns[cid][1].put(event)


STORE = None
HUB = Hub()


def login_user(name, domain, host):
    name = name.strip()
    uid = name.lower()
    known = STORE.user(uid) is not None
    STORE.upsert_user(uid, name, domain or "", host or "")
    log("Anmeldung: %s%s (%s)%s" % (domain + "\\" if domain else "", name, host,
                                     "" if known else "  [neu]"))
    return uid


# --------------------------------------------------------------------------
# HTTP-Server
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"          # Keep-Alive wird für NTLM benötigt
    server_version = "NetzwerkChat/" + VERSION

    def log_message(self, fmt, *args):     # Zugriffslog unterdrücken
        pass

    # ---- Hilfsfunktionen ----
    def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self.close_connection = True
            return None
        return self.rfile.read(length) if length else b""

    def _session_user(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw)
        except cookies.CookieError:
            return None
        morsel = jar.get(COOKIE_NAME)
        return STORE.user_for_token(morsel.value) if morsel else None

    def _cookie(self, token):
        return ("Set-Cookie", "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax"
                % (COOKIE_NAME, token, CFG["session_days"] * 86400))

    def _is_firefox(self):
        return "Firefox/" in (self.headers.get("User-Agent") or "")

    def _request_host(self):
        host = (self.headers.get("Host") or "").strip()
        if host.startswith("["):                     # IPv6 [::1]:port
            return host.split("]")[0] + "]"
        return host.rsplit(":", 1)[0] if ":" in host else host

    def setup_reg(self):
        """Registry-Datei zur einmaligen Einrichtung eines Arbeitsplatzes (nur HKEY_CURRENT_USER).

        - Firefox: Windows-Anmeldung (NTLM) an diesen Server erlauben
        - Chrome / Edge / Firefox: diese http-Adresse als "sicher" behandeln und
          Benachrichtigungen erlauben (Browser erlauben Meldungen sonst nur über HTTPS)
        - Windows: Server der Zone "Lokales Intranet" zuordnen (automatische Anmeldung
          in Edge/Chrome auch bei Aufruf über die IP-Adresse)
        """
        def clean(text):
            return "".join(c for c in text if c.isalnum() or c in ".-_:[]")

        hosts = []
        for h in (self._request_host(), socket.gethostname().split(".")[0], socket.getfqdn()):
            h = clean((h or "").strip().lower())
            if h and h not in hosts and h not in ("localhost", "localhost.localdomain"):
                hosts.append(h)
        port = CFG["port"]
        origins = [("http://%s" % h) if port == 80 else ("http://%s:%d" % (h, port)) for h in hosts]

        def reg_list(key, values):
            out = ["", "[%s]" % key]
            out += ['"%d"="%s"' % (i, v) for i, v in enumerate(values, 1)]
            return out

        def hex7(text):   # REG_MULTI_SZ
            raw = (text + "\0\0").encode("utf-16-le")
            return "hex(7):" + ",".join("%02x" % b for b in raw)

        ff = r"HKEY_CURRENT_USER\Software\Policies\Mozilla\Firefox"
        prefs = json.dumps({"dom.securecontext.allowlist": {"Value": ",".join(hosts), "Status": "default"}})
        lines = ["Windows Registry Editor Version 5.00", "",
                 "; Netzwerk-Chat v%s - Arbeitsplatz einmalig einrichten (nur aktueller Benutzer)" % VERSION,
                 "; - Firefox: automatische Windows-Anmeldung",
                 "; - Chrome/Edge/Firefox: Windows-Benachrichtigungen bei neuen Nachrichten",
                 "; Danach den Browser komplett schliessen und neu starten",
                 "; (Edge: edge://restart  -  Chrome: chrome://restart)."]
        lines += reg_list(ff + r"\Authentication\NTLM", hosts)
        lines += ["", "[%s]" % (ff + r"\Authentication\AllowNonFQDN"), '"NTLM"=dword:00000001']
        lines += reg_list(ff + r"\Permissions\Notifications\Allow", origins)
        lines += ["", "[%s]" % ff, '"Preferences"=' + hex7(prefs)]
        for browser in (r"Google\Chrome", r"Microsoft\Edge"):
            base = r"HKEY_CURRENT_USER\Software\Policies\%s" % browser
            lines += reg_list(base + r"\OverrideSecurityRestrictionsOnInsecureOrigin", origins)
            lines += reg_list(base + r"\NotificationsAllowedForUrls", origins)
        zone = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap"
        n_range = 0
        for h in hosts:
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", h):
                n_range += 1
                lines += ["", r"[%s\Ranges\NetzwerkChat%d]" % (zone, n_range), '"http"=dword:00000001',
                          '":Range"="%s"' % h]
            elif not h.startswith("["):
                lines += ["", r"[%s\Domains\%s]" % (zone, h), '"http"=dword:00000001']
        lines.append("")
        body = "\ufeff".encode("utf-16-le") + "\r\n".join(lines).encode("utf-16-le")
        self._send(200, body, "application/octet-stream",
                   [("Content-Disposition", 'attachment; filename="netzwerk-chat-einrichten.reg"')])

    def _client_host(self):
        ip = self.client_address[0]
        try:
            return socket.gethostbyaddr(ip)[0].split(".")[0].upper()
        except OSError:
            return ip

    # ---- Routing ----
    def do_GET(self):
        url = urlparse(self.path)
        qs = parse_qs(url.query)
        if url.path == "/":
            return self.page_index()
        if url.path in ICON_ROUTES:
            return self._send(200, ICON_PNG[ICON_ROUTES[url.path]], "image/png",
                              [("Cache-Control", "max-age=604800")])
        if url.path == "/manifest.webmanifest":
            return self._send(200, MANIFEST, "application/manifest+json; charset=utf-8",
                              [("Cache-Control", "max-age=86400")])
        if url.path == "/favicon.svg":
            return self._send(200, FAVICON, "image/svg+xml")
        if url.path == "/favicon.ico":
            return self._send(204)
        if url.path in ("/einrichten.reg", "/firefox-einrichten.reg"):
            return self.setup_reg()
        user = self._session_user()
        if not user:
            return self._json({"error": "nicht angemeldet"}, 401)
        if url.path == "/events":
            return self.stream_events(user, qs)
        if url.path == "/api/users":
            return self.api_users(user)
        if url.path == "/api/history":
            return self.api_history(user, qs)
        return self._send(404, "Nicht gefunden")

    def do_POST(self):
        url = urlparse(self.path)
        body = self._read_body()
        if body is None:
            return self._send(413, "Zu groß")
        if url.path == "/anmelden":
            return self.form_login(body)
        user = self._session_user()
        if not user:
            return self._json({"error": "nicht angemeldet"}, 401)
        if url.path == "/api/bye":
            return self.api_bye(user, body)
        # Schutz gegen fremde Seiten: JSON-POSTs nur mit passendem Content-Type
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._json({"error": "falscher Content-Type"}, 415)
        try:
            data = json.loads(body.decode("utf-8") or "{}")
        except ValueError:
            return self._json({"error": "ungültiges JSON"}, 400)
        if url.path == "/api/send":
            return self.api_send(user, data)
        if url.path == "/api/read":
            return self.api_read(user, data)
        return self._send(404, "Nicht gefunden")

    # ---- Seiten ----
    def page_index(self):
        if self._session_user():
            return self._send(200, APP_HTML, "text/html; charset=utf-8")

        auth = self.headers.get("Authorization", "")
        if auth[:5].upper() == "NTLM ":
            try:
                data = base64.b64decode(auth[5:].strip())
            except (ValueError, base64.binascii.Error):
                data = b""
            mtype = ntlm_type(data)
            if mtype == 1:
                challenge = base64.b64encode(ntlm_build_challenge()).decode()
                return self._send(401, b"", headers=[("WWW-Authenticate", "NTLM " + challenge)])
            if mtype == 3:
                info = ntlm_parse_authenticate(data)
                if info and info["user"]:
                    uid = login_user(info["user"], info["domain"],
                                     info["workstation"] or self._client_host())
                    token = STORE.create_session(uid)
                    return self._send(200, APP_HTML, "text/html; charset=utf-8", [self._cookie(token)])
            # anonym / unlesbar -> Ersatzanmeldung ohne erneute Abfrage
            return self._send(200, login_html(firefox=self._is_firefox()), "text/html; charset=utf-8")

        # Browser zur Windows-Anmeldung auffordern. Kann er das nicht (oder bricht
        # der Benutzer einen Dialog ab), zeigt er den Inhalt dieser Antwort an.
        return self._send(401, login_html(firefox=self._is_firefox()), "text/html; charset=utf-8",
                          [("WWW-Authenticate", "NTLM")])

    def form_login(self, body):
        if not CFG["manual_login"]:
            return self._send(403, "Manuelle Anmeldung ist deaktiviert.")
        name = (parse_qs(body.decode("utf-8", "replace")).get("name") or [""])[0].strip()
        if not (1 <= len(name) <= 40) or any(ord(c) < 32 for c in name) or "\\" in name:
            return self._send(400, login_html("Bitte einen gültigen Namen (1–40 Zeichen) eingeben.", self._is_firefox()),
                              "text/html; charset=utf-8")
        uid = login_user(name, "", self._client_host())
        token = STORE.create_session(uid)
        return self._send(303, b"", headers=[("Location", "/"), self._cookie(token)])

    # ---- Live-Verbindung (Server-Sent Events) ----
    def stream_events(self, user, qs):
        cid = (qs.get("cid") or [""])[0][:64] or secrets.token_hex(8)
        q = HUB.add(cid, user["id"])
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(b"retry: 3000\n\n")
            self._sse({"type": "hello", "online": HUB.online_ids()})
            while True:
                try:
                    event = q.get(timeout=KEEPALIVE_S)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                if event is None:
                    break
                self._sse(event)
        except OSError:
            pass
        finally:
            HUB.remove(cid, q=q)

    def _sse(self, event):
        self.wfile.write(b"data: " + json.dumps(event, ensure_ascii=False).encode("utf-8") + b"\n\n")
        self.wfile.flush()

    # ---- API ----
    def api_users(self, user):
        me = user["id"]
        online = set(HUB.online_ids())
        unread = STORE.unread_counts(me)
        last = STORE.last_contact(me)
        users = [{"id": u["id"], "name": u["name"], "host": u["host"] or "",
                  "online": u["id"] in online, "unread": unread.get(u["id"], 0),
                  "last": last.get(u["id"])}
                 for u in STORE.users() if u["id"] != me]
        self._json({"me": {"id": me, "name": user["name"], "host": user["host"] or ""},
                    "users": users, "version": VERSION})

    def api_history(self, user, qs):
        partner = (qs.get("with") or [""])[0]
        if not STORE.user(partner):
            return self._json({"error": "unbekannter Teilnehmer"}, 404)
        messages = STORE.history(user["id"], partner)
        STORE.mark_read(user["id"], partner)
        HUB.send_to_user(user["id"], {"type": "read", "with": partner})
        self._json({"messages": messages})

    def api_send(self, user, data):
        partner = str(data.get("to") or "")
        text = str(data.get("text") or "").strip()
        if not text:
            return self._json({"error": "leere Nachricht"}, 400)
        if len(text) > MAX_MSG_LEN:
            return self._json({"error": "Nachricht zu lang (max. %d Zeichen)" % MAX_MSG_LEN}, 400)
        if partner == user["id"] or not STORE.user(partner):
            return self._json({"error": "unbekannter Teilnehmer"}, 404)
        msg = STORE.add_message(user["id"], partner, text)
        event = {"type": "message", "msg": msg}
        HUB.send_to_user(partner, event)
        HUB.send_to_user(user["id"], event)   # weitere eigene Tabs
        self._json({"ok": True, "msg": msg})

    def api_read(self, user, data):
        partner = str(data.get("with") or "")
        STORE.mark_read(user["id"], partner)
        HUB.send_to_user(user["id"], {"type": "read", "with": partner})
        self._json({"ok": True})

    def api_bye(self, user, body):
        try:
            cid = str(json.loads(body.decode("utf-8") or "{}").get("cid") or "")
        except ValueError:
            cid = ""
        if cid:
            HUB.remove(cid, uid=user["id"])
        self._send(204)


# --------------------------------------------------------------------------
# Oberfläche  (Stil: Drucker Dashboard - dunkel, Amber/Türkis)
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# App-Symbol (Home-Bildschirm iPad/iPhone, Android) - eingebettete PNGs
# --------------------------------------------------------------------------
_ICON_B64 = {
    180: """
iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAMAAAAKE/YAAAADAFBMVEX/txv/thv/thr/tRr/sxr/sRr/sBr/rhrgtTIg3s0g2cgf
1MMf0cEf0cAf0MAfzr4fzb0dv7H/rRr+rRr9rRr8rRr8rBr8rBn8qxr6qxrzqh3ypxrsoxrlnxvTniTUmh+9mizFjx2rnjuhcRaX
bxsrg26QZhaHYBZ+WxZDXz11VBVqTxZhRxVbQxQ8SCooSjgVR0AQQj5UPhRQPBNNOhRKOBRINhNFNRRENBI7OBxCMxNBMhNAMRI9
MRQ+MBM9LxI8LhI7LhM7LRI4LhQ6LBI5LBI4KxI3KxI2KhEsOiYeOy8RPDkRNjQpMB4UMCwOPDoONzYNNDMNMC8NLi0NLSwzKRMy
KBIyJxExJxEwJxMwJhEuJhMnKBgXKCIOKSkMKikMJicuJREtJBEsJBMqJBQrIxEqIxMpIhEoIhInIBEjIhUlIBMlHxEmHxAjHxMk
HhEjHhEiHRIhHRMgHBEfHBQgGxEfGxIfGxEfGxAeGxIeGhEdGhEeGhAdGREVIx4VHxoNIiMMJCQMISILICALHh8cGxMXGxUPGxwL
HB4LGxwLGhscGREbGBEaGRMaGBEaGBAZGBIYGBMQGBgLGRsLGBoZFxEYFxEXFxMXFhEVFxQVFhQWFhEUFhQWFREVFREUFRMUFBET
FRQTFBMTFBETFBATExESFRURFBUSFBIRExMSExESExAQExQREhEQEhMQEhEQEhAPFhcPFBkOFBgOFBYOExgOExcOExYPExQOEhYO
EhQPEhINFRgNExYNEhcNEhYNEhUNEhQQEREPERMPEREPERAOERIOEBEOEBANERYNERUNERMNEBMNERINEBINEBENEBALFxkLFhgL
FRcLFBYKFBYMExYKExYKExUKExQLEhULEhQKEhUKEhQKEhMMERUMERQMERMLERQKERQLERMKERMKERIMEBQMEBMLEBMMEBIMEBEM
EBALEBILEBEKEBQKEBMKEBIKEBELDxIMDxEMDxALDxELDxALDw8KDxILDhALDA8KDREKCw8IBwwKAgaSoMKVAAAfzElEQVR42u2d
CVhUV7bv0SB+Ds+hMb7rjcQYoqJIBGWSUTAMzqgUAsYBlABCAyWkaaBbEUFQBBlknrWhhGYw0TBzGaLIE3MZRNqGeBNA0iBNrqS0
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
""",
    192: """
iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAMAAABlApw1AAADAFBMVEX/uBv/txv/thr/tBr/shv/shr/sBr/rxr/rhr/rhnWtzog
28sf08Mf0cEf0cAfz78fzb0dva//rRr+rRr+rBr9rRr8rRr8rBr8qxr6qxr3qRr0pxrxphrroxrnnxrlnRnhnhzgmxrOmiO4mzDA
jB2rmDWodRekfSA/jWyYaxZ+Yh1qTRViSBU5UjYdUUZPRR0bRTtaQhRXQBRUPhRPPRZOOxRMOhRJNxNHNhJGNRRFNBJDMxNCMhIy
PCQ5Mxc/MRM/MBI+LxI9LxI3LxY8LhI7LhI6LRM0LRU5LBI3KxI3KhE1KhI0KREzKBEyKBMxJxEtKBQwJhEtJhQuJREtJBEsJBIr
JBIqIxMpIhEoIRInIRIgPjESPzsPQD0OPDoWNzEONzYNNTQeMCURMS4OLy8NMjENLSwaKCAfIhgmIBIiIBQOKioOJycOJCQOISEM
KCgMJCQLISIlHxEkHhEjHhIjHREiHREgHRMhHBEgHBEfHBMfGxEeGxIdHBQcGhMdGhEdGhAYHBUQHBsMHh8MHR4MHB0NGxwLGhwc
GREbGBEaGRMaGBEaFxAZGBIXGBQXFxQYFxEYFxAWFxMXFhEWFhIWFRAVFhQRFxYUFRMVFRETFRQVFBAUFBEUFBATFBISFBMRFBQO
FBgOFBYTExESExESEhARExMREhEREhAQExQQEhMQEhEQEREPExQPEhMPERIPEREPERAOExgOExcOExYOEhUOEhMOERMOERENFxkN
ExYNEhYNEhUNEhMNERUNERQNERMNERILGRoLGBoLFxkLFhgLFRcLFRYLFBYKFBYMExYLExUMEhYLEhULEhQKExUKEhQMERQMERMM
ERILERQKERQKERMLERIPEBAOEBEOEBAODxANEBMNEBENEBANDw8MEBQMEBIMEBAMDxEMDxAMDw8LEBQLEBMLEBILDxMLDxILDxEL
DxAKEBMKEBIKEBEKDxELDhILDhEMDhALDhALDg8KDhAMDQ8LDRELDRALDQ8LDA8JDREKCg4HCg8JAwiXdiWVAAAiKklEQVR42u19
CViVR5a2hnGZxwX5HWITd2P4RYytIpugKAKC7PtiVJLgAghGRFZZXFBARGQHRYggiiAjk0iDYtqAIKKgImq0f8kQ6V/6omgjnWlG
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
""",
    512: """
iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAADAFBMVEX/thv/sBr/rxr/rhr/rRr9sRr+rhr9rhr+rRr9rRr8rBr6
qxr4qRr1qhr2qBr2qBn1qBrzphrsoxrnoBqKtWUf1MQf0cEfzr8dwLLfnRzYmx7NmSPBmSm5mi+snDiheB1rThZjSBRdRRVbQhRZ
QRNXQRVWPxNSPxZSPRRQPBVOOhRMORNKOhdKOBNJNxIna1gvUTonSTgsQy8RQj8zPCMXPDUOPjwOOjhHNhNFNhVGNRJFNBJEMxJD
MxJEMxE7NRkcNisONzUONTQOMzJCMhJBMRJAMRI+MRU/MBI+LxI8LxI8LhI7LxM6LRI2LhY6LBI3LBM4KxE3KxE2KxE2KhE1KhE0
KRIxKhUzKBEyKBExJxEwJhEsKxktJxceLSEvJhEuJREpJRYtJBEsJBErIxEmIxURLy0NMTANLi0PKyoMKioQKCYMJycQJCIMJCQq
IhEoIhEoIREnIRMnIBEmIBEkIRUlHxEkHhEjHhEjHREhHxUiHREhHREhHBEgHBEcHxcdHBQgGxEfGxEcGxMeGhEdGhEcGhEdGREc
GREcGRAcGBEbGREbGBEZGhUaGBEXGRcaFxEZFxEYFxEYFxAYFhAXFxEXFhEXFhAXFREWFxMWFRESHhsTGBcTFxcSFhcQFhsQFhoQ
FhcVFREVFRATFRMNISILISEMHyAOHR4LHR4LHB0OGhwLGxwLGhsLGRoOFxoOFhoLGBoLFxkLFxgLFhgOFRcLFRcLFRYVFBEUFBEU
FBATFBETExESFBMSExESExASEhEQExUQExIREhEREhAQEhEQEhAPEhEQEREPEREPERAPEBAOFBQOExcOExYOExQOEhUOERMOEREO
ERAOEBEOEBANExcLFBYMExQKFBYKExYKExUKExQMEhQKEhUKEhQKEhMJExUMERIKERQKERMKERIMEBMNEBEMEBENEBALEBMLEBIL
EBEKEBMKEBINDxAMDxIMDxEMDxALDxQLDxMLDxILDxELDxAKDxIMDhALDhILDhELDhAKDhELDBAIBQlf2/oEAAB7dElEQVR42u29
CVyXVfY/rvmtUWssm1eTkzMj7qJoi5kLWqkobiwqgkomilqmpua+IC6gOCC4ICruC0lpaZPmgpmGfsVqbMapaLKsX1YyWPa3/xd+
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
""",
}
ICON_PNG = {n: base64.b64decode("".join(b.split())) for n, b in _ICON_B64.items()}
ICON_ROUTES = {
    "/apple-touch-icon.png": 180,
    "/apple-touch-icon-precomposed.png": 180,
    "/apple-touch-icon-180x180.png": 180,
    "/apple-touch-icon-180x180-precomposed.png": 180,
    "/icon-192.png": 192,
    "/icon-512.png": 512,
}
MANIFEST = json.dumps({
    "name": "Netzwerk-Chat",
    "short_name": "Netzwerk-Chat",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "background_color": "#080b0e",
    "theme_color": "#0b0f12",
    "lang": "de",
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"},
        {"src": "/apple-touch-icon.png", "sizes": "180x180", "type": "image/png"},
    ],
}, ensure_ascii=False)
WEBAPP_HEAD = """<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<link rel="manifest" href="/manifest.webmanifest">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="Netzwerk-Chat">
<meta name="application-name" content="Netzwerk-Chat">
<meta name="apple-mobile-web-app-status-bar-style" content="black">
<meta name="theme-color" content="#0b0f12">"""

FAVICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
<rect width="32" height="32" rx="6" fill="#0b0f12"/>
<path d="M7 9h18v11H15l-5 4v-4H7z" fill="none" stroke="#ffae1a" stroke-width="2.4" stroke-linejoin="round"/>
<circle cx="25" cy="8" r="4" fill="#1fd1c1"/></svg>"""

BASE_CSS = r"""
:root{
  --bg:#080b0e; --bg2:#0b1014; --panel:#0e1419; --panel2:#121a20; --line:#1c2730; --line2:#2a3843;
  --text:#d5dfe5; --muted:#6f818c; --dim:#4a5964;
  --amber:#ffae1a; --amber-d:rgba(255,174,26,.12); --amber-g:rgba(255,174,26,.35);
  --teal:#1fd1c1; --teal-d:rgba(31,209,193,.10); --teal-g:rgba(31,209,193,.45);
  --red:#ff5a5a;
  --mono:"Cascadia Mono","JetBrains Mono",Consolas,"SFMono-Regular",monospace;
  --sans:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--text);font:14px/1.45 var(--sans);
  background-image:linear-gradient(rgba(255,255,255,.018) 1px,transparent 1px),
                   linear-gradient(90deg,rgba(255,255,255,.018) 1px,transparent 1px);
  background-size:32px 32px}
.mono{font-family:var(--mono)}
button,input,textarea{font:inherit;color:inherit}
.panel{position:relative;background:var(--panel);border:1px solid var(--line)}
.panel::before,.panel::after{content:"";position:absolute;width:10px;height:10px;pointer-events:none}
.panel::before{top:-1px;left:-1px;border-top:2px solid var(--amber);border-left:2px solid var(--amber)}
.panel::after{bottom:-1px;right:-1px;border-bottom:2px solid var(--amber);border-right:2px solid var(--amber)}
.panel-h{display:flex;align-items:center;gap:10px;min-height:44px;padding:0 14px;border-bottom:1px solid var(--line);
  font:600 11px/1 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--muted);background:var(--panel2)}
.btn{background:var(--amber);color:#1a1200;border:0;padding:10px 18px;font:700 12px/1 var(--mono);
  letter-spacing:.14em;cursor:pointer;text-transform:uppercase}
.btn:hover{filter:brightness(1.1)}
.btn:disabled{background:var(--line2);color:var(--dim);cursor:not-allowed}
.field{width:100%;background:var(--bg2);border:1px solid var(--line2);padding:10px 12px;outline:none}
.field:focus{border-color:var(--amber);box-shadow:0 0 0 1px var(--amber-g)}
"""

APP_HTML = (r"""<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Netzwerk-Chat</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
""" + WEBAPP_HEAD + r"""
<style>""" + BASE_CSS + r"""
body{display:flex;flex-direction:column;overflow:hidden}
.top{display:flex;align-items:center;justify-content:space-between;gap:16px;height:58px;padding:0 18px;
  border-bottom:1px solid var(--line);background:rgba(11,16,20,.92)}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:26px;height:26px;border:2px solid var(--amber);position:relative;transform:rotate(45deg)}
.logo::after{content:"";position:absolute;inset:5px;background:var(--teal);box-shadow:0 0 10px var(--teal-g)}
.title{font:700 15px/1 var(--mono);letter-spacing:.22em}
.sub{font:500 10px/1 var(--mono);letter-spacing:.18em;color:var(--muted);margin-top:5px}
.top-right{display:flex;align-items:center;gap:14px}
.tbtn{background:transparent;border:1px solid var(--line2);color:var(--muted);padding:6px 10px;
  font:600 10px/1 var(--mono);letter-spacing:.14em;cursor:pointer}
.tbtn:hover{color:var(--text);border-color:var(--muted)}
.tbtn.warn{color:var(--amber);border-color:var(--amber-g)}
.tbtn.ok{color:var(--teal);border-color:var(--teal-g)}
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.65);display:none;align-items:center;justify-content:center;padding:16px;z-index:10}
.modal-bg.show{display:flex}
.modal{width:min(540px,100%);max-height:90vh;overflow:auto}
.modal .in{padding:18px 20px}
.modal p{margin:0 0 12px;color:#a9b7bf;font-size:13px}
.modal ol{margin:0 0 12px;padding-left:20px;color:#c5d0d6;font-size:13px}
.modal li{margin-bottom:9px}
.modal code{font-family:var(--mono);color:var(--amber);font-size:12px}
.modal .small{color:var(--muted);font-size:12px}
.modal a.btn{display:inline-block;text-decoration:none}
.conn{display:flex;align-items:center;gap:8px;font:600 10px/1 var(--mono);letter-spacing:.16em;color:var(--muted)}
.led{width:8px;height:8px;border-radius:50%;background:var(--dim)}
.conn.ok{color:var(--teal)} .conn.ok .led{background:var(--teal);box-shadow:0 0 8px var(--teal-g)}
.conn.bad{color:var(--amber)} .conn.bad .led{background:var(--amber);animation:blink 1s infinite}
@keyframes blink{50%{opacity:.25}}
.me{display:flex;flex-direction:column;align-items:flex-end;padding-left:14px;border-left:1px solid var(--line)}
.me .lbl{font:600 9px/1 var(--mono);letter-spacing:.18em;color:var(--muted)}
.me #meName{font-weight:600;margin-top:3px;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

.app{flex:1;display:grid;grid-template-columns:300px 1fr;gap:14px;padding:14px;min-height:0}
.side,.chat{display:flex;flex-direction:column;min-height:0}
.count b{color:var(--teal);font-weight:700}
.search{padding:10px;border-bottom:1px solid var(--line)}
.search input{padding:8px 10px;font-size:13px}
.users{list-style:none;margin:0;padding:6px;overflow-y:auto;flex:1}
.user{display:flex;align-items:center;gap:10px;padding:10px;cursor:pointer;border:1px solid transparent;margin-bottom:2px}
.user:hover{background:var(--panel2);border-color:var(--line)}
.user.active{background:var(--amber-d);border-color:var(--amber-g)}
.dot{width:9px;height:9px;border-radius:50%;flex:none;background:transparent;border:1.5px solid var(--dim)}
.dot.on{background:var(--teal);border-color:var(--teal);box-shadow:0 0 8px var(--teal-g)}
.u-main{flex:1;min-width:0}
.u-name{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.user.off .u-name{color:#9aa9b2}
.u-sub{font:500 10px/1.3 var(--mono);letter-spacing:.08em;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.badge{min-width:20px;height:20px;padding:0 6px;border-radius:10px;background:var(--amber);color:#1a1200;
  font:700 11px/20px var(--mono);text-align:center}
.sep-h{font:600 9px/1 var(--mono);letter-spacing:.2em;color:var(--dim);padding:12px 10px 6px}
.empty-side{padding:22px 16px;color:var(--muted);font-size:13px;text-align:center;display:none}

.chat-h{gap:12px}
.chat-h #chatName{color:var(--text);font-size:12px}
.status-tag{margin-left:auto;padding:4px 8px;border:1px solid var(--line2);font-size:9px}
.status-tag.on{color:var(--teal);border-color:var(--teal-g);background:var(--teal-d)}
.back{display:none;background:none;border:1px solid var(--line2);color:var(--text);width:30px;height:30px;cursor:pointer;font-size:18px;line-height:1}
.messages{flex:1;overflow-y:auto;padding:18px 20px;display:flex;flex-direction:column;gap:6px}
.placeholder{margin:auto;text-align:center;color:var(--muted);font-size:13px;max-width:320px}
.placeholder .big{font:700 12px/1 var(--mono);letter-spacing:.2em;color:var(--dim);margin-bottom:10px}
.day{align-self:center;margin:12px 0 6px;font:600 10px/1 var(--mono);letter-spacing:.18em;color:var(--muted);
  padding:5px 10px;border:1px solid var(--line)}
.msg{max-width:min(70%,640px);padding:9px 12px 6px;border:1px solid var(--line2);background:var(--panel2);
  border-left:2px solid var(--teal);align-self:flex-start;white-space:pre-wrap;word-wrap:break-word;overflow-wrap:anywhere}
.msg.own{align-self:flex-end;border-left:1px solid var(--line2);border-right:2px solid var(--amber);background:#17150f}
.msg .t{display:block;margin-top:3px;font:500 10px/1 var(--mono);color:var(--muted);text-align:right}
.composer{display:flex;gap:10px;padding:12px;border-top:1px solid var(--line);background:var(--panel2)}
.composer textarea{flex:1;resize:none;max-height:160px;min-height:42px;padding:10px 12px}
.composer textarea:disabled{opacity:.5}
.err{color:var(--red);font:600 11px/1 var(--mono);padding:0 14px 10px;display:none;background:var(--panel2)}

@media (max-width:760px){
  .app{grid-template-columns:1fr;padding:8px}
  .chat{display:none} body.chat-open .chat{display:flex} body.chat-open .side{display:none}
  .back{display:block}
  .me{display:none} .sub{display:none}
  .msg{max-width:85%}
}
</style></head>
<body>
<header class="top">
  <div class="brand"><div class="logo"></div>
    <div><div class="title">NETZWERK-CHAT</div><div class="sub">LOKALES NETZ · V__VERSION__</div></div></div>
  <div class="top-right">
    <button id="noteBtn" class="tbtn" title="Windows-Benachrichtigung bei neuer Nachricht">MELDUNG</button>
    <button id="soundBtn" class="tbtn" title="Ton bei neuer Nachricht">TON: AN</button>
    <div id="conn" class="conn"><span class="led"></span><span id="connTxt">VERBINDE …</span></div>
    <div class="me"><span class="lbl">ANGEMELDET ALS</span><span id="meName">–</span></div>
  </div>
</header>
<main class="app">
  <aside class="side panel">
    <div class="panel-h"><span>Teilnehmer</span><span class="mono count" id="count" style="margin-left:auto"></span></div>
    <div class="search"><input id="filter" class="field" placeholder="Suchen …" autocomplete="off"></div>
    <ul id="userList" class="users"></ul>
    <div id="noUsers" class="empty-side">Noch keine anderen Teilnehmer.<br>Sobald jemand die Seite öffnet, erscheint er hier.</div>
  </aside>
  <section class="chat panel">
    <div class="panel-h chat-h">
      <button id="back" class="back" title="Zurück">‹</button>
      <span id="chatDot" class="dot" style="display:none"></span>
      <span id="chatName">Kein Chat gewählt</span>
      <span id="chatStatus" class="status-tag" style="display:none"></span>
    </div>
    <div id="messages" class="messages">
      <div class="placeholder"><div class="big">BEREIT</div>Links einen Teilnehmer auswählen – der bisherige Verlauf wird automatisch geladen.</div>
    </div>
    <div id="err" class="err"></div>
    <form id="composer" class="composer">
      <textarea id="input" class="field" rows="1" placeholder="Nachricht … (Enter = senden, Umschalt+Enter = neue Zeile)" disabled></textarea>
      <button id="sendBtn" class="btn" type="submit" disabled>Senden</button>
    </form>
  </section>
</main>
<div id="noteModal" class="modal-bg"><div class="modal panel">
  <div class="panel-h"><span>Windows-Benachrichtigungen</span><button id="noteClose" class="tbtn" style="margin-left:auto">SCHLIESSEN</button></div>
  <div class="in" id="noteBody"></div>
</div></div>
<script>
(() => {
const $ = s => document.querySelector(s);
const CID = 'c' + Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
const S = { me: null, users: new Map(), active: null, shown: new Set(), lastDay: null, es: null, lost: false, sound: true };
try { S.sound = localStorage.getItem('nchat_sound') !== '0'; } catch (e) {}

async function api(path, body) {
  const opt = body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
                   : { cache: 'no-store' };
  const r = await fetch(path, opt);
  if (r.status === 401) { location.reload(); throw new Error('Nicht angemeldet'); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || ('Fehler ' + r.status));
  return d;
}

// ---------- Zeit ----------
const pad = n => String(n).padStart(2, '0');
const fmtTime = ts => { const d = new Date(ts * 1000); return pad(d.getHours()) + ':' + pad(d.getMinutes()); };
function dayKey(ts) { const d = new Date(ts * 1000); return d.getFullYear() + '-' + d.getMonth() + '-' + d.getDate(); }
function fmtDay(ts) {
  const d = new Date(ts * 1000), now = new Date(), y = new Date(); y.setDate(now.getDate() - 1);
  if (dayKey(ts) === dayKey(now / 1000)) return 'HEUTE';
  if (dayKey(ts) === dayKey(y / 1000)) return 'GESTERN';
  return d.toLocaleDateString('de-DE', { weekday: 'short', day: '2-digit', month: '2-digit', year: 'numeric' }).toUpperCase();
}
function fmtLast(ts) {
  if (!ts) return '';
  return dayKey(ts) === dayKey(Date.now() / 1000) ? fmtTime(ts) : new Date(ts * 1000).toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit' });
}

// ---------- Teilnehmerliste ----------
async function loadUsers() {
  const d = await api('/api/users');
  S.me = d.me;
  $('#meName').textContent = d.me.name;
  S.users = new Map(d.users.map(u => [u.id, u]));
  renderUsers(); renderChatHeader(); updateTitle();
}

function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

function renderUsers() {
  const f = $('#filter').value.trim().toLowerCase();
  const all = [...S.users.values()];
  const list = all.filter(u => !f || u.name.toLowerCase().includes(f) || (u.host || '').toLowerCase().includes(f));
  list.sort((a, b) => (b.online - a.online) || ((b.unread > 0) - (a.unread > 0)) || ((b.last || 0) - (a.last || 0)) || a.name.localeCompare(b.name, 'de'));
  const ul = $('#userList'); ul.innerHTML = '';
  let section = null;
  for (const u of list) {
    const sec = u.online ? 'ONLINE' : 'OFFLINE';
    if (sec !== section) { section = sec; ul.appendChild(el('li', 'sep-h', sec)); }
    const li = el('li', 'user ' + (u.online ? 'on' : 'off') + (u.id === S.active ? ' active' : ''));
    li.appendChild(el('span', 'dot' + (u.online ? ' on' : '')));
    const main = el('div', 'u-main');
    main.appendChild(el('div', 'u-name', u.name));
    const sub = [u.host, u.last ? 'zuletzt ' + fmtLast(u.last) : ''].filter(Boolean).join(' · ');
    main.appendChild(el('div', 'u-sub', sub || (u.online ? 'Seite geöffnet' : 'Seite geschlossen')));
    li.appendChild(main);
    if (u.unread > 0 && u.id !== S.active) li.appendChild(el('span', 'badge', u.unread > 99 ? '99+' : u.unread));
    li.onclick = () => openChat(u.id);
    ul.appendChild(li);
  }
  const on = all.filter(u => u.online).length;
  $('#count').innerHTML = '<b>' + on + '</b> / ' + all.length + ' ONLINE';
  $('#noUsers').style.display = all.length ? 'none' : 'block';
}

function renderChatHeader() {
  const u = S.active && S.users.get(S.active);
  const dot = $('#chatDot'), st = $('#chatStatus');
  if (!u) { $('#chatName').textContent = 'Kein Chat gewählt'; dot.style.display = st.style.display = 'none'; return; }
  $('#chatName').textContent = u.name;
  dot.style.display = st.style.display = '';
  dot.className = 'dot' + (u.online ? ' on' : '');
  st.className = 'status-tag' + (u.online ? ' on' : '');
  st.textContent = u.online ? 'SEITE GEÖFFNET' : 'NICHT GEÖFFNET';
}

function unreadTotal() {
  let n = 0; S.users.forEach(u => { if (u.id !== S.active || document.hidden) n += u.unread || 0; });
  return n;
}
function updateTitle() {
  const n = unreadTotal();
  if (!ATT.timer) { document.title = (n ? '(' + n + ') ' : '') + 'Netzwerk-Chat'; setFavicon(n, false); }
}

// ---------- Hinweis bei neuer Nachricht (Fenster minimiert / im Hintergrund) ----------
const ATT = { timer: null, flip: false, from: '' };
const FAV = document.querySelector('link[rel="icon"]');
const FAV_BASE = '<rect width="32" height="32" rx="6" fill="#0b0f12"/><path d="M7 9h18v11H15l-5 4v-4H7z" fill="none" stroke="#ffae1a" stroke-width="2.4" stroke-linejoin="round"/>';
function setFavicon(n, bright) {
  let svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' + FAV_BASE;
  if (n > 0) {
    const t = n > 9 ? '9+' : String(n);
    svg += '<circle cx="23" cy="9" r="9" fill="' + (bright ? '#ff4d4d' : '#ffae1a') + '" stroke="#0b0f12" stroke-width="1.5"/>' +
           '<text x="23" y="13" font-family="Arial,sans-serif" font-size="' + (t.length > 1 ? 10 : 12) + '" font-weight="700" text-anchor="middle" fill="' + (bright ? '#fff' : '#1a1200') + '">' + t + '</text>';
  } else {
    svg += '<circle cx="25" cy="8" r="4" fill="#1fd1c1"/>';
  }
  svg += '</svg>';
  FAV.href = 'data:image/svg+xml,' + encodeURIComponent(svg);
}
function needsAttention() { return document.hidden || !document.hasFocus(); }
function attentionTick() {
  if (!needsAttention()) { stopAttention(); return; }
  ATT.flip = !ATT.flip;
  const n = unreadTotal() || 1;
  document.title = ATT.flip ? '✉ ' + ATT.from + ' schreibt …' : '(' + n + ') Neue Nachricht – Netzwerk-Chat';
  setFavicon(n, ATT.flip);
}
function startAttention(name) {
  ATT.from = name;
  if (!ATT.timer) { ATT.flip = false; ATT.timer = setInterval(attentionTick, 1000); }
  attentionTick();
}
function stopAttention() {
  if (ATT.timer) { clearInterval(ATT.timer); ATT.timer = null; }
  updateTitle();
}

// Windows-Benachrichtigung (Toast) - Browser erlauben sie nur in "sicheren" Seiten:
// https, localhost oder per /einrichten.reg freigegebene http-Adresse.
const NOTE = { enabled: true, icon: null };
try { NOTE.enabled = localStorage.getItem('nchat_note') !== '0'; } catch (e) {}
const noteSupported = () => 'Notification' in window && window.isSecureContext;
function noteIcon() {   // PNG fuer die Meldung (SVG zeigt Windows nicht ueberall an)
  if (NOTE.icon !== null) return;
  NOTE.icon = '';
  try {
    const img = new Image();
    img.onload = () => { try { const c = document.createElement('canvas'); c.width = c.height = 128;
      c.getContext('2d').drawImage(img, 0, 0, 128, 128); NOTE.icon = c.toDataURL('image/png'); } catch (e) {} };
    img.src = 'data:image/svg+xml,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="128" height="128">' + FAV_BASE + '<circle cx="25" cy="8" r="4" fill="#1fd1c1"/></svg>');
  } catch (e) {}
}
function renderNote() {
  const b = $('#noteBtn');
  if (!noteSupported()) { b.textContent = 'MELDUNG: EINRICHTEN'; b.className = 'tbtn warn'; return; }
  const p = Notification.permission;
  if (p === 'granted') { b.textContent = 'MELDUNG: ' + (NOTE.enabled ? 'AN' : 'AUS'); b.className = 'tbtn' + (NOTE.enabled ? ' ok' : ''); }
  else if (p === 'denied') { b.textContent = 'MELDUNG: GESPERRT'; b.className = 'tbtn warn'; }
  else { b.textContent = 'MELDUNG: ERLAUBEN'; b.className = 'tbtn warn'; }
}
function showNoteHelp(kind) {
  const body = $('#noteBody');
  if (kind === 'denied') {
    body.innerHTML = '<p>Benachrichtigungen für diese Seite wurden im Browser <b>blockiert</b>.</p>' +
      '<ol><li>Links neben der Adresse auf das Info-/Schloss-Symbol klicken.</li>' +
      '<li>Bei <b>Benachrichtigungen</b> „Zulassen“ wählen und die Seite neu laden.</li></ol>';
  } else {
    body.innerHTML = '<p>Damit neue Nachrichten auch bei <b>minimiertem Fenster</b> als Windows-Meldung erscheinen, ' +
      'muss diese Adresse einmal pro PC freigegeben werden – Browser erlauben Meldungen sonst nur für HTTPS-Seiten.</p>' +
      '<ol><li><a class="btn" href="/einrichten.reg">Freigabe herunterladen</a></li>' +
      '<li>Datei <code>netzwerk-chat-einrichten.reg</code> doppelklicken → <b>Ja</b> → <b>OK</b> ' +
      '<span class="small">(keine Adminrechte nötig)</span></li>' +
      '<li>Browser komplett neu starten – in die Adresszeile <code>edge://restart</code> bzw. <code>chrome://restart</code> eingeben, ' +
      'Firefox ganz schließen und neu öffnen.</li>' +
      '<li>Hier auf <b>MELDUNG: ERLAUBEN</b> klicken (falls der Browser fragt: „Zulassen“).</li></ol>' +
      '<p class="small">Gilt für Chrome, Edge und Firefox. Auch ohne Freigabe blinken bei neuen Nachrichten ' +
      'der Fenstertitel und das Symbol mit der Anzahl.</p>';
  }
  $('#noteModal').classList.add('show');
}
function notify(m, u) {
  if (!NOTE.enabled || !noteSupported() || Notification.permission !== 'granted') return;
  try {
    const n = new Notification(u ? u.name : m.from, {
      body: m.text.length > 180 ? m.text.slice(0, 180) + ' …' : m.text,
      tag: 'nchat-' + m.from, renotify: true, icon: NOTE.icon || undefined });
    n.onclick = () => { window.focus(); n.close(); openChat(m.from); };
  } catch (e) {}
}

// ---------- Chat ----------
async function openChat(id, keepScroll) {
  S.active = id;
  document.body.classList.add('chat-open');
  const u = S.users.get(id); if (u) u.unread = 0;
  renderUsers(); renderChatHeader(); updateTitle();
  $('#input').disabled = $('#sendBtn').disabled = false;
  if (!keepScroll) { const box = $('#messages'); box.innerHTML = ''; box.appendChild(el('div', 'placeholder', 'Lade Verlauf …')); }
  try {
    const d = await api('/api/history?with=' + encodeURIComponent(id));
    if (S.active !== id) return;
    const box = $('#messages'); box.innerHTML = ''; S.shown.clear(); S.lastDay = null;
    if (!d.messages.length) {
      const p = el('div', 'placeholder'); p.appendChild(el('div', 'big', 'NEUER CHAT'));
      p.appendChild(document.createTextNode('Noch keine Nachrichten mit ' + (u ? u.name : id) + '.'));
      box.appendChild(p);
    }
    d.messages.forEach(m => appendMessage(m, false));
    box.scrollTop = box.scrollHeight;
  } catch (e) { showErr(e.message); }
  if (window.innerWidth > 760) $('#input').focus();
}

function appendMessage(m, scroll = true) {
  if (S.shown.has(m.id)) return;
  S.shown.add(m.id);
  const box = $('#messages');
  const ph = box.querySelector('.placeholder'); if (ph) ph.remove();
  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
  const dk = dayKey(m.ts);
  if (dk !== S.lastDay) { S.lastDay = dk; box.appendChild(el('div', 'day', fmtDay(m.ts))); }
  const own = m.from === S.me.id;
  const div = el('div', 'msg' + (own ? ' own' : ''), m.text);
  div.appendChild(el('span', 't', fmtTime(m.ts)));
  box.appendChild(div);
  if (scroll && (own || nearBottom)) box.scrollTop = box.scrollHeight;
}

async function send() {
  const inp = $('#input'), text = inp.value.trim();
  if (!text || !S.active) return;
  $('#sendBtn').disabled = true;
  try {
    const d = await api('/api/send', { to: S.active, text });
    inp.value = ''; autosize();
    appendMessage(d.msg);
    const u = S.users.get(S.active); if (u) { u.last = d.msg.ts; renderUsers(); }
    showErr('');
  } catch (e) { showErr(e.message); }
  $('#sendBtn').disabled = false; inp.focus();
}

function showErr(t) { const e = $('#err'); e.textContent = t; e.style.display = t ? 'block' : 'none'; }
function autosize() { const t = $('#input'); t.style.height = 'auto'; t.style.height = Math.min(t.scrollHeight + 2, 160) + 'px'; }

// ---------- Ton ----------
let actx = null;
function beep() {
  if (!S.sound) return;
  try {
    actx = actx || new (window.AudioContext || window.webkitAudioContext)();
    const o = actx.createOscillator(), g = actx.createGain();
    o.type = 'sine'; o.frequency.value = 880; o.frequency.setValueAtTime(1320, actx.currentTime + 0.08);
    g.gain.setValueAtTime(0.0001, actx.currentTime);
    g.gain.exponentialRampToValueAtTime(0.15, actx.currentTime + 0.02);
    g.gain.exponentialRampToValueAtTime(0.0001, actx.currentTime + 0.25);
    o.connect(g); g.connect(actx.destination); o.start(); o.stop(actx.currentTime + 0.3);
  } catch (e) {}
}
function renderSound() { $('#soundBtn').textContent = 'TON: ' + (S.sound ? 'AN' : 'AUS'); }

// ---------- Live-Verbindung ----------
function setConn(ok) {
  $('#conn').className = 'conn ' + (ok ? 'ok' : 'bad');
  $('#connTxt').textContent = ok ? 'LIVE' : 'GETRENNT';
}

function connect() {
  const es = new EventSource('/events?cid=' + encodeURIComponent(CID));
  S.es = es;
  es.onopen = async () => {
    setConn(true);
    if (S.lost) { S.lost = false; await loadUsers().catch(() => {}); if (S.active) openChat(S.active, true); }
  };
  es.onerror = () => { setConn(false); S.lost = true; };
  es.onmessage = e => { try { handle(JSON.parse(e.data)); } catch (err) { console.error(err); } };
}

function handle(ev) {
  if (ev.type === 'hello') {
    const on = new Set(ev.online);
    let unknown = false;
    on.forEach(id => { if (id !== S.me.id && !S.users.has(id)) unknown = true; });
    S.users.forEach(u => u.online = on.has(u.id));
    if (unknown) loadUsers(); else { renderUsers(); renderChatHeader(); }
  } else if (ev.type === 'presence') {
    if (S.me && ev.id === S.me.id) return;
    const u = S.users.get(ev.id);
    if (!u) { loadUsers(); return; }
    u.online = ev.online; renderUsers(); renderChatHeader();
  } else if (ev.type === 'message') {
    const m = ev.msg, own = m.from === S.me.id, partner = own ? m.to : m.from;
    const u = S.users.get(partner);
    if (!u) { loadUsers(); }
    else u.last = m.ts;
    if (S.active === partner) {
      appendMessage(m);
      if (!own) { if (document.hidden) { if (u) u.unread++; } else api('/api/read', { with: partner }).catch(() => {}); }
    } else if (!own && u) u.unread++;
    if (!own && (document.hidden || S.active !== partner)) beep();
    renderUsers(); updateTitle();
    if (!own && needsAttention()) { startAttention(u ? u.name : partner); notify(m, u); }
  } else if (ev.type === 'read') {
    const u = S.users.get(ev.with); if (u) { u.unread = 0; renderUsers(); updateTitle(); }
  }
}

// ---------- Ereignisse ----------
$('#composer').addEventListener('submit', e => { e.preventDefault(); send(); });
$('#input').addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(); } });
$('#input').addEventListener('input', autosize);
$('#filter').addEventListener('input', renderUsers);
$('#back').addEventListener('click', () => { document.body.classList.remove('chat-open'); S.active = null; renderUsers(); renderChatHeader(); });
$('#soundBtn').addEventListener('click', () => { S.sound = !S.sound; try { localStorage.setItem('nchat_sound', S.sound ? '1' : '0'); } catch (e) {} renderSound(); if (S.sound) beep(); });
$('#noteBtn').addEventListener('click', async () => {
  if (!noteSupported()) { showNoteHelp('setup'); return; }
  const p = Notification.permission;
  if (p === 'default') { try { await Notification.requestPermission(); } catch (e) {} }
  else if (p === 'denied') showNoteHelp('denied');
  else { NOTE.enabled = !NOTE.enabled; try { localStorage.setItem('nchat_note', NOTE.enabled ? '1' : '0'); } catch (e) {} }
  renderNote();
});
$('#noteClose').addEventListener('click', () => $('#noteModal').classList.remove('show'));
$('#noteModal').addEventListener('click', e => { if (e.target.id === 'noteModal') $('#noteModal').classList.remove('show'); });
window.addEventListener('focus', () => { if (ATT.timer) stopAttention(); });
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && S.active) {
    const u = S.users.get(S.active);
    if (u && u.unread) { u.unread = 0; api('/api/read', { with: S.active }).catch(() => {}); renderUsers(); }
  }
  updateTitle();
});
window.addEventListener('pagehide', () => {
  try { navigator.sendBeacon('/api/bye', JSON.stringify({ cid: CID })); } catch (e) {}
  if (S.es) S.es.close();
});
setInterval(() => { renderUsers(); }, 60000);   // "zuletzt"-Zeiten / Tageswechsel

renderSound(); renderNote(); noteIcon(); setFavicon(0, false);
loadUsers().then(connect).catch(e => showErr(e.message));
})();
</script>
</body></html>
""").replace("__VERSION__", VERSION)


def login_html(error="", firefox=False):
    if CFG["manual_login"]:
        form = """
      <p>Die automatische Anmeldung über den Windows-Benutzer war in diesem Browser nicht möglich.
         Du kannst stattdessen einen Namen eingeben.</p>
      <form method="post" action="/anmelden">
        <input class="field" name="name" maxlength="40" placeholder="Windows-Benutzername" %s required>
        <button class="btn" type="submit">Betreten</button>
      </form>""" % ("" if firefox else "autofocus")
    else:
        form = """
      <p>Die automatische Anmeldung über den Windows-Benutzer war in diesem Browser nicht möglich.</p>"""
    ff = """
      <div class="ff">
        <div class="ff-h">FIREFOX · EINMALIG FREISCHALTEN</div>
        <p>Firefox sendet den Windows-Benutzer erst, wenn diese Adresse freigegeben ist.
           Einmal pro PC/Benutzer – danach meldet Firefox dich automatisch an.</p>
        <ol>
          <li><a class="btn dl" href="/einrichten.reg">Freigabe herunterladen</a></li>
          <li>Datei <code>netzwerk-chat-einrichten.reg</code> doppelklicken → <b>Ja</b> → <b>OK</b>
              <span class="small">(keine Adminrechte nötig)</span></li>
          <li>Firefox komplett schließen und neu starten.</li>
        </ol>
      </div>""" if firefox else ""
    err = '<div class="err">%s</div>' % error if error else ""
    hint = ("""<div class="hint">Erscheint ein Anmeldefenster: <b>Abbrechen</b> – dann kommt diese Seite.
Die Adresse immer über den <b>Rechnernamen</b> aufrufen (z.&nbsp;B. <code>http://SERVERNAME:%d</code>).</div>"""
            if firefox else
            """<div class="hint">Tipp für die automatische Anmeldung: Seite über den <b>Rechnernamen</b> aufrufen
(z.&nbsp;B. <code>http://SERVERNAME:%d</code>, nicht über die IP-Adresse) bzw. die Adresse in Windows
unter <i>Internetoptionen → Sicherheit → Lokales Intranet → Sites</i> eintragen.</div>""") % CFG["port"]
    return ("""<!doctype html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Netzwerk-Chat – Anmeldung</title><link rel="icon" href="/favicon.svg" type="image/svg+xml">
""" + WEBAPP_HEAD + """
<style>""" + BASE_CSS + """
body{display:flex;align-items:center;justify-content:center;padding:16px;min-height:100%}
.box{width:min(480px,100%)}
.box .in{padding:22px}
p{color:#a9b7bf;margin:0 0 16px}
form{display:flex;gap:10px}
.ff{border:1px solid var(--amber-g);background:var(--amber-d);padding:14px 16px 6px;margin-bottom:20px}
.ff-h{font:700 10px/1 var(--mono);letter-spacing:.18em;color:var(--amber);margin-bottom:10px}
.ff p{margin-bottom:10px}
.ff ol{margin:0 0 8px;padding-left:20px;color:#c5d0d6;font-size:13px}
.ff li{margin-bottom:9px}
.ff code{font-family:var(--mono);color:var(--amber);font-size:12px}
.dl{display:inline-block;text-decoration:none}
.small{color:var(--muted);font-size:12px}
.hint{margin-top:18px;padding-top:14px;border-top:1px solid var(--line);font-size:12px;color:var(--muted)}
.hint code{font-family:var(--mono);color:var(--amber)}
.err{color:var(--red);font:600 12px/1.3 var(--mono);margin-bottom:12px}
</style></head><body>
<div class="box panel"><div class="panel-h">Netzwerk-Chat · Anmeldung</div><div class="in">""" + err + ff + form + hint + """
</div></div></body></html>""")


# --------------------------------------------------------------------------
# Start
# --------------------------------------------------------------------------
def main():
    global STORE
    ap = argparse.ArgumentParser(description="Netzwerk-Chat v" + VERSION)
    ap.add_argument("--host", default=CFG["host"], help="Bind-Adresse (Standard 0.0.0.0)")
    ap.add_argument("--port", type=int, default=CFG["port"], help="Port (Standard 8090)")
    ap.add_argument("--db", default=CFG["db"], help="Pfad zur SQLite-Datenbank")
    ap.add_argument("--no-manual-login", action="store_true",
                    help="Ersatzanmeldung per Namenseingabe abschalten (nur Windows-Anmeldung)")
    args = ap.parse_args()
    CFG.update(host=args.host, port=args.port, db=args.db, manual_login=not args.no_manual_login)

    try:
        sys.stdout.reconfigure(errors="replace")
    except AttributeError:
        pass

    STORE = Store(CFG["db"])
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer.allow_reuse_address = True
    try:
        server = ThreadingHTTPServer((CFG["host"], CFG["port"]), Handler)
    except OSError as exc:
        print("FEHLER: Port %d ist bereits belegt oder nicht nutzbar (%s)." % (CFG["port"], exc))
        print("Anderen Port wählen, z. B.:  NetzwerkChat.exe --port 8091")
        if getattr(sys, "frozen", False):
            input("Enter zum Beenden ...")
        sys.exit(1)

    name = socket.gethostname().split(".")[0]
    print("=" * 60)
    print(" NETZWERK-CHAT  v%s" % VERSION)
    print("=" * 60)
    print(" Adresse für alle im Netzwerk:  http://%s:%d" % (name, CFG["port"]))
    print(" Datenbank:                     %s" % CFG["db"])
    print(" Chats:                         verschlüsselt, Schlüssel nur im RAM")
    print("                                (werden beim Neustart verworfen)")
    print(" Ersatzanmeldung per Name:      %s" % ("an" if CFG["manual_login"] else "aus"))
    print(" Beenden mit Strg+C")
    print("=" * 60, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBeendet.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
