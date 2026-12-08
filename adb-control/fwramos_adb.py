# -*- coding: utf-8 -*-
"""
FWRamos ADB Control 2  -  backend
Controle de vários celulares Android com telas ao vivo em vídeo (H.264), controle em grupo
e "ocultar tela" (apaga o display físico e o celular continua rodando e aparecendo aqui).

Só usa a biblioteca padrão do Python. A janela é o Edge em modo app (já vem no Windows).
Motor de vídeo/controle: scrcpy-server v5.0.1 (Apache 2.0, Genymobile) — arquivo "scrcpy-server" ao lado.
"""
import os
import sys
import re
import io
import json
import time
import math
import base64
import random
import shutil
import shlex
import socket
import struct
import hashlib
import threading
import subprocess
import webbrowser
import datetime
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP = "FWRamos ADB Control"
VERSION = "2.1.0"
BUILD = "0712-app12"
SCRCPY_VERSION = "5.0.1"

FROZEN = getattr(sys, "frozen", False)
BASE = os.path.dirname(os.path.abspath(sys.executable if FROZEN else __file__))
if os.path.basename(BASE).lower() == "sistema":          # rodando o .py de dentro de ADB Control\sistema
    BASE = os.path.dirname(BASE)
SYS = os.path.join(BASE, "sistema") if os.path.isdir(os.path.join(BASE, "sistema")) else BASE
RES = getattr(sys, "_MEIPASS", SYS)


def res(name):
    """Arquivo ao lado do programa tem prioridade (atualizar sem gerar o .exe de novo)."""
    for d in (SYS, BASE):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return p
    return os.path.join(RES, name)
IS_WIN = os.name == "nt"
NO_WINDOW = 0x08000000 if IS_WIN else 0
DATA = (os.path.join(os.environ.get("APPDATA", BASE), APP) if IS_WIN else os.path.join(BASE, "dados"))
OUT = (os.path.join(os.path.expanduser("~"), "Documents", "FWRamos ADB") if IS_WIN else os.path.join(BASE, "saida"))
CFG_FILE = os.path.join(DATA, "config.json")
UPLOADS = os.path.join(DATA, "envios")
LIBRARY = os.path.join(DATA, "biblioteca")
PANDA_ADB = r"C:\Program Files (x86)\panda_android\tools\adb.exe"
SERVER_REMOTE = "/data/local/tmp/fwr.jar"

QUALITY = {  # max_size, bitrate, fps
    "leve": (480, 1_000_000, 20),
    "normal": (720, 2_000_000, 30),
    "alta": (1080, 4_000_000, 60),
}

FARM = ("settings put global window_animation_scale 0; settings put global transition_animation_scale 0; "
        "settings put global animator_duration_scale 0; svc power stayon usb; "
        "settings put system screen_off_timeout 2147483647")
FARM_OFF = ("settings put global window_animation_scale 1; settings put global transition_animation_scale 1; "
            "settings put global animator_duration_scale 1; svc power stayon false; "
            "settings put system screen_off_timeout 60000")
TURBO = "am kill-all; pm trim-caches 999G"
LITE = ("settings put global window_animation_scale 0; settings put global transition_animation_scale 0; "
        "settings put global animator_duration_scale 0; settings put system screen_brightness_mode 0; "
        "settings put system screen_brightness 5; media volume --stream 3 --set 0 2>/dev/null; am kill-all")


# ---------------------------------------------------------------------------
# utilidades
# ---------------------------------------------------------------------------
def stamp():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def safe(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s or "") or "aparelho"


def sq(s):
    return "'" + str(s).replace("'", "'\\''") + "'"


def is_wifi(serial):
    return bool(re.match(r"^\d+\.\d+\.\d+\.\d+:\d+$", serial)) or "_adb-tls-connect" in serial


def parse_devices(out):
    states = {"device", "offline", "unauthorized", "recovery", "sideload", "bootloader",
              "authorizing", "connecting", "unknown", "no", "host"}
    res = []
    for line in out.splitlines():
        p = line.split()
        if len(p) < 2 or line.startswith(("List of", "*")) or p[1] not in states:
            continue
        d = {"serial": p[0], "state": p[1]}
        for kv in p[2:]:
            if ":" in kv:
                k, v = kv.split(":", 1)
                d[k] = v
        res.append(d)
    return res


def parse_info(out):
    i = {"brand": "", "model": "", "android": "", "battery": None, "size": None, "uid": "", "ip": ""}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("B="):
            i["brand"] = line[2:].strip()
        elif line.startswith("M="):
            i["model"] = line[2:].strip()
        elif line.startswith("A="):
            i["android"] = line[2:].strip()
        elif line.startswith("L="):
            m = re.search(r"(\d+)", line)
            i["battery"] = int(m.group(1)) if m else None
        elif line.startswith("U="):
            u = line[2:].strip()
            i["uid"] = "" if u.lower() in ("", "unknown", "0123456789abcdef", "null") else u
        elif line.startswith("I="):
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", line)
            i["ip"] = m.group(1) if m else ""
    m = re.search(r"Override size:\s*(\d+)x(\d+)", out) or re.search(r"Physical size:\s*(\d+)x(\d+)", out)
    if m:
        i["size"] = [int(m.group(1)), int(m.group(2))]
    return i


def emu_size16(size, want):
    """Tamanho máximo de vídeo para o codificador do emulador: largura e altura múltiplas de 16 e SEM arredondar
    (o codificador de software OMX recusa qualquer medida quebrada)."""
    try:
        W, H = int(size[0]), int(size[1])
    except (TypeError, ValueError, IndexError):
        return 0
    big, small = max(W, H), min(W, H)
    if big % 16 == 0 and small % 16 == 0 and big <= 1280:
        return big                                   # já serve do jeito que está: não reduz
    for ms in range(min(big, 1280), 255, -16):
        if (small * ms) % big == 0 and (small * ms // big) % 16 == 0:
            return ms
    return big

def apk_package(path):
    """Lê o nome do pacote direto do APK (AndroidManifest.xml binário), sem ferramentas externas."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if "manifest.json" in names:                       # XAPK
                try:
                    j = json.loads(z.read("manifest.json").decode("utf-8", "ignore"))
                    if j.get("package_name"):
                        return j["package_name"]
                except ValueError:
                    pass
            if "AndroidManifest.xml" not in names:
                for n in names:                                 # APKS/APKM: lê o base.apk de dentro
                    if n.lower().endswith("base.apk"):
                        import tempfile
                        t = os.path.join(tempfile.gettempdir(), "fwr_base_%d.apk" % random.randint(1, 1 << 30))
                        with open(t, "wb") as f:
                            f.write(z.read(n))
                        try:
                            return apk_package(t)
                        finally:
                            os.remove(t)
                return None
            data = z.read("AndroidManifest.xml")
    except (OSError, zipfile.BadZipFile, KeyError):
        return None
    try:
        u16 = lambda o: struct.unpack_from("<H", data, o)[0]
        u32 = lambda o: struct.unpack_from("<I", data, o)[0]
        pos = 8
        strings = []
        while pos < len(data):
            ctype, hsize, csize = u16(pos), u16(pos + 2), u32(pos + 4)
            if ctype == 0x0001:                                 # string pool
                count, flags, sstart = u32(pos + 8), u32(pos + 16), u32(pos + 20)
                utf8 = bool(flags & 0x100)
                for i in range(count):
                    off = pos + sstart + u32(pos + hsize + i * 4)
                    if utf8:
                        n = data[off + 1] & 0x7F if data[off] & 0x80 == 0 else data[off + 2]
                        o2 = off + (1 if data[off] & 0x80 == 0 else 2)
                        n2 = data[o2]
                        if n2 & 0x80:
                            n2 = ((n2 & 0x7F) << 8) | data[o2 + 1]
                            o2 += 2
                        else:
                            o2 += 1
                        strings.append(data[o2:o2 + n2].decode("utf-8", "replace"))
                    else:
                        n = u16(off)
                        if n & 0x8000:
                            n = ((n & 0x7FFF) << 16) | u16(off + 2)
                            off += 2
                        strings.append(data[off + 2:off + 2 + n * 2].decode("utf-16-le", "replace"))
            elif ctype == 0x0102:                               # start element
                name = strings[u32(pos + 20)] if u32(pos + 20) < len(strings) else ""
                if name == "manifest":
                    astart, asize, acount = u16(pos + 24), u16(pos + 26), u16(pos + 28)
                    for i in range(acount):
                        a = pos + 16 + astart + i * asize
                        an = u32(a + 4)
                        if an < len(strings) and strings[an] == "package":
                            raw = u32(a + 8)
                            return strings[raw] if raw < len(strings) else None
                    return None
            if csize <= 0:
                break
            pos += csize
    except (struct.error, IndexError):
        return None
    return None


# ---------------------------------------------------------------------------
# Leitura de APK (nome, versão, ícone) sem ferramentas externas
# ---------------------------------------------------------------------------
def _sp_read(data, pos):
    """Lê um string pool (chunk 0x0001) e devolve a lista de strings."""
    u16 = lambda o: struct.unpack_from("<H", data, o)[0]
    u32 = lambda o: struct.unpack_from("<I", data, o)[0]
    hsize = u16(pos + 2)
    count, flags, sstart = u32(pos + 8), u32(pos + 16), u32(pos + 20)
    utf8 = bool(flags & 0x100)
    out = []
    for i in range(count):
        off = pos + sstart + u32(pos + hsize + i * 4)
        try:
            if utf8:
                o = off + (2 if data[off] & 0x80 else 1)          # tamanho em caracteres
                n = data[o]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | data[o + 1]
                    o += 2
                else:
                    o += 1
                out.append(data[o:o + n].decode("utf-8", "replace"))
            else:
                n = u16(off)
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | u16(off + 2)
                    off += 2
                out.append(data[off + 2:off + 2 + n * 2].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def _axml_attrs(data, wanted):
    """Manifest binário: devolve {elemento: {atributo: (texto, tipo, valor)}} para os elementos pedidos."""
    u16 = lambda o: struct.unpack_from("<H", data, o)[0]
    u32 = lambda o: struct.unpack_from("<I", data, o)[0]
    ids = {0x01010001: "label", 0x01010002: "icon", 0x0101021C: "versionName", 0x0101021B: "versionCode"}
    strings, resmap, res = [], [], {}
    pos = 8
    while pos + 8 <= len(data):
        ctype, csize = u16(pos), u32(pos + 4)
        if ctype == 0x0001:
            strings = _sp_read(data, pos)
        elif ctype == 0x0180:
            resmap = [u32(pos + 8 + i * 4) for i in range((csize - 8) // 4)]
        elif ctype == 0x0102:
            name = strings[u32(pos + 20)] if u32(pos + 20) < len(strings) else ""
            if name in wanted and name not in res:
                astart, asize, acount = u16(pos + 24), u16(pos + 26), u16(pos + 28)
                attrs = {}
                for i in range(acount):
                    a = pos + 16 + astart + i * asize
                    ni = u32(a + 4)
                    an = ids.get(resmap[ni]) if ni < len(resmap) else None
                    an = an or (strings[ni] if ni < len(strings) else "")
                    raw = u32(a + 8)
                    dtype, dval = data[a + 15], u32(a + 16)
                    attrs[an] = (strings[raw] if raw < len(strings) else None, dtype, dval)
                res[name] = attrs
        if csize <= 0:
            break
        pos += csize
    return res


def _arsc_resolve(arsc, resid, want="string"):
    """Procura um recurso (0x7fTTEEEE) no resources.arsc. want='string' -> texto; 'file' -> caminho de maior densidade."""
    u16 = lambda o: struct.unpack_from("<H", arsc, o)[0]
    u32 = lambda o: struct.unpack_from("<I", arsc, o)[0]
    gstr, best = [], (-1, None)
    pkg_id, type_id, entry_id = resid >> 24, (resid >> 16) & 0xFF, resid & 0xFFFF
    pos = u16(2)
    while pos + 8 <= len(arsc):
        ctype, hsize, csize = u16(pos), u16(pos + 2), u32(pos + 4)
        if ctype == 0x0001:
            gstr = _sp_read(arsc, pos)
        elif ctype == 0x0200 and u32(pos + 8) == pkg_id:
            p = pos + hsize
            end = pos + csize
            while p + 8 <= end:
                t, th, ts = u16(p), u16(p + 2), u32(p + 4)
                if t == 0x0201 and arsc[p + 8] == type_id:
                    flags = arsc[p + 9]
                    count, estart = u32(p + 12), u32(p + 16)
                    cfg = p + 20
                    density = u16(cfg + 14) if u32(cfg) >= 16 else 0
                    eo = None
                    if flags & 0x01:                                   # sparse
                        for i in range(count):
                            idx, off = u16(p + th + i * 4), u16(p + th + i * 4 + 2)
                            if idx == entry_id:
                                eo = off * 4
                                break
                    elif entry_id < count:
                        if flags & 0x02:                               # offset16
                            o = u16(p + th + entry_id * 2)
                            eo = None if o == 0xFFFF else o * 4
                        else:
                            o = u32(p + th + entry_id * 4)
                            eo = None if o == 0xFFFFFFFF else o
                    if eo is not None:
                        e = p + estart + eo
                        eflags = u16(e + 2)
                        if not eflags & 0x0001:                        # entrada simples
                            v = e + u16(e)
                            dtype, dval = arsc[v + 3], u32(v + 4)
                            if dtype == 0x03 and dval < len(gstr):
                                val = gstr[dval]
                                if want == "string":
                                    return val
                                d = 0xFFFE if density in (0xFFFE, 0xFFFF) else density   # anydpi/nodpi
                                if val.endswith(".xml"):
                                    d = -1 if best[1] else 0
                                if d > best[0] or best[1] is None or best[1].endswith(".xml"):
                                    if not (val.endswith(".xml") and best[1] and not best[1].endswith(".xml")):
                                        best = (d, val)
                            elif dtype == 0x01 and dval != resid:      # referência
                                return _arsc_resolve(arsc, dval, want)
                p += ts if ts > 0 else end
        pos += csize if csize > 0 else len(arsc)
    return best[1]


def apk_info(path):
    """Nome do app, pacote, versão e ícone (bytes) de um APK/XAPK/APKS."""
    import zipfile
    info = {"pkg": None, "label": None, "version": None, "icon": None, "icon_ext": "png"}
    try:
        z = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile):
        return info
    with z:
        names = z.namelist()
        if "AndroidManifest.xml" not in names:                         # XAPK / APKS / APKM
            if "manifest.json" in names:
                try:
                    j = json.loads(z.read("manifest.json").decode("utf-8", "ignore"))
                    info.update(pkg=j.get("package_name"), label=j.get("name"), version=j.get("version_name"))
                except ValueError:
                    pass
            for n in names:
                if n.lower() == "icon.png" and not info["icon"]:
                    info["icon"] = z.read(n)
            base = next((n for n in names if n.lower().endswith("base.apk")), None) or \
                next((n for n in names if n.lower().endswith(".apk")), None)
            if base and (not info["pkg"] or not info["icon"]):
                import tempfile
                t = os.path.join(tempfile.gettempdir(), "fwr_info_%d.apk" % random.randint(1, 1 << 30))
                with open(t, "wb") as f:
                    f.write(z.read(base))
                try:
                    sub = apk_info(t)
                finally:
                    os.remove(t)
                for k in info:
                    if not info[k]:
                        info[k] = sub[k]
            return info
        try:
            man = z.read("AndroidManifest.xml")
            arsc = z.read("resources.arsc") if "resources.arsc" in names else b""
            at = _axml_attrs(man, ("manifest", "application"))
        except Exception:
            return info
        m, a = at.get("manifest", {}), at.get("application", {})
        info["pkg"] = (m.get("package") or (None,))[0]
        vn = m.get("versionName")
        if vn:
            info["version"] = vn[0] or (str(vn[2]) if vn[1] in (0x10, 0x11) else None)
            if not info["version"] and vn[1] == 0x01 and arsc:
                info["version"] = _arsc_resolve(arsc, vn[2], "string")
        lb = a.get("label")
        if lb:
            if lb[0]:
                info["label"] = lb[0]
            elif lb[1] == 0x01 and arsc:
                try:
                    info["label"] = _arsc_resolve(arsc, lb[2], "string")
                except Exception:
                    pass
        icon_path = None
        ic = a.get("icon")
        if ic and ic[1] == 0x01 and arsc:
            try:
                icon_path = _arsc_resolve(arsc, ic[2], "file")
            except Exception:
                icon_path = None
        if icon_path and icon_path.endswith(".xml"):                   # ícone adaptativo: procura o png do mesmo nome
            stem = os.path.splitext(os.path.basename(icon_path))[0]
            cands = [n for n in names if os.path.splitext(os.path.basename(n))[0] == stem
                     and n.lower().endswith((".png", ".webp"))]
            icon_path = max(cands, key=lambda n: z.getinfo(n).file_size) if cands else None
        if not icon_path:                                              # plano B: maior ic_launcher
            cands = [n for n in names if re.search(r"(ic_launcher|app_icon|icon)[^/]*\.(png|webp)$", n.lower())
                     and "round" not in n.lower()]
            if cands:
                icon_path = max(cands, key=lambda n: z.getinfo(n).file_size)
        if icon_path and icon_path in names and not icon_path.endswith(".xml"):
            info["icon"] = z.read(icon_path)
            info["icon_ext"] = "webp" if icon_path.lower().endswith(".webp") else "png"
    return info


# ---- ícones adaptativos / vetoriais -> SVG -------------------------------------------
def _axml_tree(data):
    u16 = lambda o: struct.unpack_from("<H", data, o)[0]
    u32 = lambda o: struct.unpack_from("<I", data, o)[0]
    strings, resmap = [], []
    root = {"tag": "#root", "attrs": {}, "kids": []}
    stack = [root]
    pos = 8
    while pos + 8 <= len(data):
        ct, cs = u16(pos), u32(pos + 4)
        if ct == 0x0001:
            strings = _sp_read(data, pos)
        elif ct == 0x0180:
            resmap = [u32(pos + 8 + i * 4) for i in range((cs - 8) // 4)]
        elif ct == 0x0102:
            ni = u32(pos + 20)
            el = {"tag": strings[ni] if ni < len(strings) else "", "attrs": {}, "kids": []}
            ast, asz, ac = u16(pos + 24), u16(pos + 26), u16(pos + 28)
            for i in range(ac):
                a = pos + 16 + ast + i * asz
                an = u32(a + 4)
                name = strings[an] if an < len(strings) else ""
                raw = u32(a + 8)
                el["attrs"][name] = (strings[raw] if raw < len(strings) else None, data[a + 15], u32(a + 16))
            stack[-1]["kids"].append(el)
            stack.append(el)
        elif ct == 0x0103 and len(stack) > 1:
            stack.pop()
        if cs <= 0:
            break
        pos += cs
    return root["kids"][0] if root["kids"] else None


def _arsc_values(arsc, resid):
    """Todas as variantes (densidade, tipo, valor) de um recurso."""
    u16 = lambda o: struct.unpack_from("<H", arsc, o)[0]
    u32 = lambda o: struct.unpack_from("<I", arsc, o)[0]
    gstr, out = [], []
    pkg_id, type_id, entry_id = resid >> 24, (resid >> 16) & 0xFF, resid & 0xFFFF
    pos = u16(2)
    while pos + 8 <= len(arsc):
        ctype, hsize, csize = u16(pos), u16(pos + 2), u32(pos + 4)
        if ctype == 0x0001 and not gstr:
            gstr = _sp_read(arsc, pos)
        elif ctype == 0x0200 and u32(pos + 8) == pkg_id:
            p, end = pos + hsize, pos + csize
            while p + 8 <= end:
                t, th, ts = u16(p), u16(p + 2), u32(p + 4)
                if t == 0x0201 and arsc[p + 8] == type_id:
                    flags, count, estart = arsc[p + 9], u32(p + 12), u32(p + 16)
                    cfg = p + 20
                    density = u16(cfg + 14) if u32(cfg) >= 16 else 0
                    night = (arsc[cfg + 31] & 0x30) == 0x20 if u32(cfg) >= 32 else False
                    eo = None
                    if flags & 0x01:
                        for i in range(count):
                            if u16(p + th + i * 4) == entry_id:
                                eo = u16(p + th + i * 4 + 2) * 4
                                break
                    elif entry_id < count:
                        if flags & 0x02:
                            o = u16(p + th + entry_id * 2)
                            eo = None if o == 0xFFFF else o * 4
                        else:
                            o = u32(p + th + entry_id * 4)
                            eo = None if o == 0xFFFFFFFF else o
                    if eo is not None and not night:
                        e = p + estart + eo
                        if not u16(e + 2) & 0x0001:
                            v = e + u16(e)
                            dtype, dval = arsc[v + 3], u32(v + 4)
                            sval = gstr[dval] if dtype == 0x03 and dval < len(gstr) else None
                            out.append((0xFFFE if density in (0xFFFE, 0xFFFF) else density, dtype, dval, sval))
                p += ts if ts > 0 else end
        pos += csize if csize > 0 else len(arsc)
    return out


def _color_css(dtype, val):
    if dtype in (0x1C, 0x1D, 0x1E, 0x1F):
        a, r, g, b = (val >> 24) & 255, (val >> 16) & 255, (val >> 8) & 255, val & 255
        if dtype in (0x1D, 0x1F):
            a = 255
        return "rgba(%d,%d,%d,%.3f)" % (r, g, b, a / 255)
    return None


def _cplx(v):
    v = v - (1 << 32) if v & 0x80000000 else v
    return (v & ~0xFF) * [1 / 256, 1 / 32768, 1 / 8388608, 1 / 2147483648][(v >> 4) & 3]


def _num(at, key, default=0.0):
    a = at.get(key)
    if not a:
        return default
    raw, dt, dv = a
    if dt == 0x04:
        return struct.unpack("<f", struct.pack("<I", dv))[0]
    if dt == 0x05:
        return _cplx(dv)
    if dt in (0x10, 0x11):
        return float(dv - (1 << 32) if dv & 0x80000000 else dv)
    try:
        return float(re.sub(r"[a-z]+$", "", raw or ""))
    except ValueError:
        return default


class _IconRender:
    def __init__(self, z, arsc):
        self.z, self.arsc, self.names, self.defs, self.n = z, arsc, set(z.namelist()), [], 0

    def color(self, a, depth=0):
        if not a:
            return None
        raw, dt, dv = a
        c = _color_css(dt, dv)
        if c:
            return c
        if raw and raw.startswith("#"):
            h = raw[1:]
            if len(h) in (3, 4):
                h = "".join(ch * 2 for ch in h)
            if len(h) == 6:
                h = "ff" + h
            try:
                v = int(h, 16)
                return _color_css(0x1C, v)
            except ValueError:
                return None
        if dt == 0x01 and depth < 5:
            for d, t2, v2, s2 in _arsc_values(self.arsc, dv):
                if s2 and s2.endswith(".xml") and s2 in self.names:          # color state list
                    tr = _axml_tree(self.z.read(s2))
                    for it in (tr or {}).get("kids", []):
                        c = self.color(it["attrs"].get("color"), depth + 1)
                        if c:
                            return c
                c = _color_css(t2, v2) or (self.color((None, t2, v2), depth + 1) if t2 == 0x01 else None)
                if c:
                    return c
        return None

    def ref_drawable(self, a, w, h, depth=0):
        """Desenha um recurso referenciado (cor, imagem ou xml) ocupando w x h."""
        if not a or depth > 6:
            return ""
        raw, dt, dv = a
        c = self.color(a)
        if c:
            return '<rect width="%g" height="%g" fill="%s"/>' % (w, h, c)
        if dt != 0x01:
            return ""
        vals = _arsc_values(self.arsc, dv)
        files = [x for x in vals if x[3]]
        if not files:
            return ""
        bitmaps = [x for x in files if x[3].lower().endswith((".png", ".webp", ".jpg"))]
        xmls = [x for x in files if x[3].endswith(".xml")]
        if xmls and (not bitmaps):
            return self.xml(xmls[0][3], w, h, depth + 1)
        if bitmaps:
            best = max(bitmaps, key=lambda x: x[0])[3]
            if best in self.names and not best.endswith(".9.png"):
                b64 = base64.b64encode(self.z.read(best)).decode()
                mime = "image/webp" if best.lower().endswith(".webp") else "image/png"
                return '<image width="%g" height="%g" preserveAspectRatio="xMidYMid slice" href="data:%s;base64,%s"/>' % (w, h, mime, b64)
        if xmls:
            return self.xml(xmls[0][3], w, h, depth + 1)
        return ""

    def xml(self, path, w, h, depth=0):
        if path not in self.names:
            return ""
        el = _axml_tree(self.z.read(path))
        return self.el(el, w, h, depth) if el else ""

    def el(self, el, w, h, depth=0):
        tag, at = el["tag"], el["attrs"]
        if tag == "adaptive-icon":
            out = ""
            for k in el["kids"]:
                if k["tag"] in ("background", "foreground"):
                    if k["attrs"].get("drawable"):
                        out += self.ref_drawable(k["attrs"]["drawable"], w, h, depth)
                    else:
                        out += "".join(self.el(kk, w, h, depth) for kk in k["kids"])
            return out
        if tag == "layer-list":
            out = ""
            for it in el["kids"]:
                ia = it["attrs"]
                l, t, r, b = (_num(ia, "left"), _num(ia, "top"), _num(ia, "right"), _num(ia, "bottom"))
                iw, ih = max(1, w - l - r), max(1, h - t - b)
                inner = self.ref_drawable(ia["drawable"], iw, ih, depth) if ia.get("drawable") else \
                    "".join(self.el(k, iw, ih, depth) for k in it["kids"])
                out += '<g transform="translate(%g %g)">%s</g>' % (l, t, inner) if (l or t) else inner
            return out
        if tag == "inset":
            ins = _num(at, "inset")
            l = _num(at, "insetLeft", ins)
            t = _num(at, "insetTop", ins)
            iw, ih = max(1, w - l - _num(at, "insetRight", ins)), max(1, h - t - _num(at, "insetBottom", ins))
            inner = self.ref_drawable(at["drawable"], iw, ih, depth) if at.get("drawable") else \
                "".join(self.el(k, iw, ih, depth) for k in el["kids"])
            return '<g transform="translate(%g %g)">%s</g>' % (l, t, inner)
        if tag in ("shape",):
            fill = None
            for k in el["kids"]:
                if k["tag"] == "solid":
                    fill = self.color(k["attrs"].get("color"))
            if not fill:
                return ""
            if (at.get("shape") or (None, 0, 0))[2] == 1:
                return '<ellipse cx="%g" cy="%g" rx="%g" ry="%g" fill="%s"/>' % (w / 2, h / 2, w / 2, h / 2, fill)
            return '<rect width="%g" height="%g" fill="%s"/>' % (w, h, fill)
        if tag == "bitmap" and at.get("src"):
            return self.ref_drawable(at["src"], w, h, depth)
        if tag == "vector":
            vw, vh = _num(at, "viewportWidth", 24) or 24, _num(at, "viewportHeight", 24) or 24
            body = "".join(self.vec(k) for k in el["kids"])
            return '<svg x="0" y="0" width="%g" height="%g" viewBox="0 0 %g %g" preserveAspectRatio="xMidYMid meet">%s</svg>' % (w, h, vw, vh, body)
        if tag == "selector":
            for k in el["kids"]:
                if k["attrs"].get("drawable"):
                    return self.ref_drawable(k["attrs"]["drawable"], w, h, depth)
        return ""

    def vec(self, el):
        tag, at = el["tag"], el["attrs"]
        if tag == "group":
            tx, ty = _num(at, "translateX"), _num(at, "translateY")
            sx, sy = _num(at, "scaleX", 1), _num(at, "scaleY", 1)
            rot, px, py = _num(at, "rotation"), _num(at, "pivotX"), _num(at, "pivotY")
            tr = "translate(%g %g) translate(%g %g) rotate(%g) scale(%g %g) translate(%g %g)" % (
                tx, ty, px, py, rot, sx, sy, -px, -py)
            inner = ""
            clip = None
            for k in el["kids"]:
                if k["tag"] == "clip-path" and k["attrs"].get("pathData"):
                    self.n += 1
                    clip = "c%d" % self.n
                    self.defs.append('<clipPath id="%s"><path d="%s"/></clipPath>' % (clip, k["attrs"]["pathData"][0]))
                else:
                    inner += self.vec(k)
            return '<g transform="%s"%s>%s</g>' % (tr, (' clip-path="url(#%s)"' % clip) if clip else "", inner)
        if tag == "path":
            d = (at.get("pathData") or (None,))[0]
            if not d:
                return ""
            fill = self.color(at.get("fillColor")) or "none"
            stroke = self.color(at.get("strokeColor"))
            s = '<path d="%s" fill="%s"' % (d, fill)
            if fill != "none" and at.get("fillAlpha"):
                s += ' fill-opacity="%g"' % _num(at, "fillAlpha", 1)
            if (at.get("fillType") or (None, 0, 0))[2] == 1:
                s += ' fill-rule="evenodd"'
            if stroke:
                s += ' stroke="%s" stroke-width="%g"' % (stroke, _num(at, "strokeWidth", 1))
            return s + "/>"
        return ""


def apk_icon_svg(path):
    """Gera um SVG do ícone (para ícones adaptativos/vetoriais). Devolve bytes ou None."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if "AndroidManifest.xml" not in names or "resources.arsc" not in names:
                return None
            arsc = z.read("resources.arsc")
            app = _axml_attrs(z.read("AndroidManifest.xml"), ("application",)).get("application", {})
            ic = app.get("icon") or app.get("roundIcon")
            if not ic or ic[1] != 0x01:
                return None
            r = _IconRender(z, arsc)
            vals = [x for x in _arsc_values(arsc, ic[2]) if x[3]]
            xmls = [x[3] for x in vals if x[3].endswith(".xml")]
            if not xmls:
                return None
            el = _axml_tree(z.read(xmls[0]))
            if not el:
                return None
            adaptive = el["tag"] == "adaptive-icon"
            body = r.el(el, 108 if adaptive else 96, 108 if adaptive else 96)
            if not body.strip():
                return None
            vb = "18 18 72 72" if adaptive else "0 0 96 96"
            svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="%s"><defs>%s</defs>%s</svg>'
                   % (vb, "".join(r.defs), body))
            return svg.encode("utf-8")
    except Exception:
        return None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ---------------------------------------------------------------------------
# protocolo de controle do scrcpy (v5)
# ---------------------------------------------------------------------------
class Msg:
    @staticmethod
    def key(action, code, meta=0):
        return struct.pack(">BBiii", 0, action, code, 0, meta)

    @staticmethod
    def touch(action, x, y, w, h, pid=-2):
        pressure = 0 if action == 1 else 0xFFFF
        return struct.pack(">BBqiiHHHii", 2, action, pid, int(x), int(y), w, h, pressure, 0, 0)

    @staticmethod
    def scroll(x, y, w, h, v, hz=0):
        enc = lambda f: max(-0x8000, min(0x7FFF, int(f / 16 * 0x7FFF)))
        return struct.pack(">BiiHHhhi", 3, int(x), int(y), w, h, enc(hz), enc(v), 0)

    @staticmethod
    def inject_text(text):
        b = text.encode("utf-8")[:300]
        return struct.pack(">Bi", 1, len(b)) + b

    @staticmethod
    def paste(text, do_paste=True):
        b = text.encode("utf-8")
        return struct.pack(">BqBi", 9, 0, 1 if do_paste else 0, len(b)) + b

    @staticmethod
    def power(on):
        return struct.pack(">BB", 10, 1 if on else 0)

    @staticmethod
    def simple(t):
        return struct.pack(">B", t)

    @staticmethod
    def start_app(name):
        b = name.encode("utf-8")[:255]
        return struct.pack(">BB", 16, len(b)) + b


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("conexão fechada")
        buf += chunk
    return bytes(buf)


# ---------------------------------------------------------------------------
# ADB
# ---------------------------------------------------------------------------
class Adb:
    def __init__(self, path, port=None):
        self.path = path
        self.port = port          # None = porta padrão 5037

    def base(self, serial=None):
        return [self.path] + (["-P", str(self.port)] if self.port else []) + (["-s", serial] if serial else [])

    def run(self, args, serial=None, timeout=30, binary=False):
        cmd = self.base(serial) + [str(a) for a in args]
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
        except subprocess.TimeoutExpired:
            return 124, b"" if binary else "tempo esgotado"
        except OSError as e:
            return 127, b"" if binary else "adb não encontrado (%s)" % e
        if binary:
            return p.returncode, p.stdout
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace").replace("\r\n", "\n").strip()

    def sh(self, serial, cmd, timeout=30):
        return self.run(["shell", cmd], serial, timeout)[1]

    def popen(self, args, serial):
        cmd = self.base(serial) + [str(a) for a in args]
        return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)


def find_adb(cfg=""):
    exe = "adb.exe" if IS_WIN else "adb"
    for c in (cfg, os.path.join(BASE, "platform-tools", exe), os.path.join(BASE, exe), PANDA_ADB,
              shutil.which("adb") or ""):
        if c and os.path.isfile(c):
            return c
    return cfg or "adb"


# ---------------------------------------------------------------------------
# Espelho (vídeo + controle) de um aparelho
# ---------------------------------------------------------------------------
class ProxyRun:
    """Proxy (SOCKS5 + HTTP na mesma porta) rodando dentro do celular, saindo pela internet do aparelho."""

    def __init__(self, app, serial, key, mode, pc_port, opts, delay=0):
        self.delay = delay
        self.app, self.serial, self.key, self.mode = app, serial, key, mode
        self.pc_port, self.opts = pc_port, opts
        self.dev_port = 8800 + (pc_port % 100)
        self.state, self.err = "starting", ""
        self.proc = self.relay = None
        self.fwd_port = None
        self.stats = [0, 0, 0]
        self.last_bytes = 0
        self.phone_ip = ""
        self.ip4 = self.ip6 = ""
        self.stop_ev = threading.Event()
        threading.Thread(target=self.run, daemon=True).start()

    def log(self, m):
        self.app.log("[%s] proxy: %s" % (self.app.name(self.serial), m))

    def run(self):
        adb, s = self.app.adb, self.serial
        try:
            if self.delay:
                time.sleep(self.delay)          # deixa o proxy antigo liberar a porta
            jar = res("fwproxy.jar")
            if not os.path.isfile(jar):
                raise RuntimeError("arquivo fwproxy.jar não encontrado na pasta do programa")
            if self.mode == "4g":
                if is_wifi(s):
                    raise RuntimeError("para 4G o celular precisa estar no cabo USB (o Wi-Fi do celular será desligado)")
                self.log("desligando o Wi-Fi do celular e usando os dados móveis…")
                adb.sh(s, "svc wifi disable; svc data enable", 15)
                ok = False
                for _ in range(12):
                    time.sleep(1)
                    if self.stop_ev.is_set():
                        return
                    out = adb.sh(s, "ip route get 8.8.8.8 2>/dev/null; dumpsys connectivity | grep -m1 'Active default network'", 10)
                    if re.search(r"dev (rmnet|ccmni|wwan|seth|radio|r_rmnet|v4-rmnet)", out):
                        ok = True
                        break
                if not ok:
                    self.log("aviso: não confirmei a conexão 4G (tem chip com dados ativo?)")
            elif self.opts.get("auth", True):
                mm = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", adb.sh(s, "ip -f inet addr show wlan0", 10))
                self.phone_ip = mm.group(1) if mm else ""
            rc, out = adb.run(["push", jar, "/data/local/tmp/fwp.jar"], s, 60)
            if rc != 0:
                raise RuntimeError("falha ao enviar o proxy: %s" % out[-150:])
            u = self.opts.get("user") or "-"
            pw = self.opts.get("pass") or "-"
            if not self.opts.get("auth", True):
                u = pw = "-"
            ready = threading.Event()

            def reader():
                for line in self.proc.stdout:
                    t = line.decode("utf-8", "replace").strip()
                    if t.startswith("READY"):
                        ready.set()
                    elif t.startswith("STAT"):
                        try:
                            st = [int(x) for x in t.split()[1:4]]
                        except ValueError:
                            continue
                        delta = st[2] - self.last_bytes if st[2] >= self.last_bytes else st[2]
                        self.last_bytes = st[2]
                        self.stats = st
                        if delta > 0:
                            self.app.add_usage(self.key, self.mode, delta)
                    elif t and ("Exception" in t or "rror" in t):
                        self.err = t[:200]
                        self.log(t[:200])
            for attempt in range(4):
                adb.sh(s, "pkill -f 'FwProxy %d' 2>/dev/null" % self.dev_port, 10)
                if attempt:
                    time.sleep(1.5)
                self.proc = adb.popen(["shell", "CLASSPATH=/data/local/tmp/fwp.jar app_process / FwProxy %d %s %s %d"
                                       % (self.dev_port, sq(u), sq(pw), 1 if self.opts.get("ipv6", True) else 0)], s)
                threading.Thread(target=reader, daemon=True).start()
                t0 = time.time()
                while time.time() - t0 < 20 and not ready.is_set() and self.proc.poll() is None:
                    time.sleep(0.2)
                if ready.is_set() or self.stop_ev.is_set():
                    break
            if not ready.is_set():
                raise RuntimeError(self.err or "o proxy não iniciou no celular")
            rc, out = adb.run(["forward", "tcp:0", "tcp:%d" % self.dev_port], s, 15)
            if not out.strip().isdigit():
                raise RuntimeError("adb forward falhou: %s" % out)
            self.fwd_port = int(out.strip())
            for attempt in range(10):
                try:
                    self.start_relay()
                    break
                except OSError:
                    if attempt == 9:
                        raise RuntimeError("a porta %d do PC está ocupada" % self.pc_port)
                    time.sleep(0.5)
            self.state = "on"
            self.log("ativo (%s) em %s:%d" % ("4G" if self.mode == "4g" else "Wi-Fi", self.app.pc_ip(), self.pc_port))
            self.app.changed()
            threading.Thread(target=self.test_ip, daemon=True).start()
            while not self.stop_ev.wait(2):
                if self.proc.poll() is not None:
                    raise RuntimeError("o proxy parou no celular (desconectou?)")
        except Exception as e:
            if not self.stop_ev.is_set():
                self.state, self.err = "error", str(e)[:200]
                self.log("erro: %s" % e)
        finally:
            self.close(restore=False)
            if self.state != "error":
                self.state = "off"
            self.t_end = time.time()
            self.app.changed()

    def start_relay(self):
        bind = "0.0.0.0" if self.opts.get("lan", True) else "127.0.0.1"
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((bind, self.pc_port))
        srv.listen(128)
        self.relay = srv

        def pipe(a, b):
            try:
                while True:
                    d = a.recv(65536)
                    if not d:
                        break
                    b.sendall(d)
            except OSError:
                pass
            finally:
                for x in (a, b):
                    try:
                        x.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        def serve():
            while not self.stop_ev.is_set():
                try:
                    c, addr = srv.accept()
                except OSError:
                    break
                if not self.opts.get("auth", True) and not self.app.ip_allowed(addr[0]):
                    self.log("conexão recusada de %s (IP não liberado)" % addr[0])
                    c.close()
                    continue
                try:
                    r = socket.create_connection(("127.0.0.1", self.fwd_port), timeout=10)
                    r.settimeout(None)
                    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    r.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    c.close()
                    continue
                threading.Thread(target=pipe, args=(c, r), daemon=True).start()
                threading.Thread(target=pipe, args=(r, c), daemon=True).start()
        threading.Thread(target=serve, daemon=True).start()

    def test_ip(self):
        import urllib.request
        auth = "%s:%s@" % (urllib.parse.quote(self.opts.get("user", ""), safe=""),
                           urllib.parse.quote(self.opts.get("pass", ""), safe="")) if self.opts.get("auth", True) else ""
        px = "http://%s127.0.0.1:%d" % (auth, self.pc_port)
        op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": px, "https": px}))
        for attr, url in (("ip4", "https://api.ipify.org?format=json"), ("ip6", "https://api6.ipify.org?format=json")):
            try:
                with op.open(url, timeout=15) as r:
                    setattr(self, attr, json.loads(r.read().decode()).get("ip", ""))
            except Exception:
                setattr(self, attr, "—")
        self.log("IP de saída: IPv4 %s • IPv6 %s" % (self.ip4, self.ip6))
        self.app.changed()

    def close(self, restore=True):
        self.stop_ev.set()
        if self.relay:
            for fn in (lambda: self.relay.shutdown(socket.SHUT_RDWR), self.relay.close):
                try:
                    fn()              # shutdown acorda o accept() e libera a porta na hora
                except OSError:
                    pass
            self.relay = None
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
            except OSError:
                pass
        if self.fwd_port:
            p, self.fwd_port = self.fwd_port, None
            self.app.adb.run(["forward", "--remove", "tcp:%d" % p], self.serial, 10)
        if restore and self.mode == "4g" and self.app.cfg.get("proxy", {}).get("restore_wifi", True):
            self.app.adb.sh(self.serial, "svc wifi enable", 10)

    def info(self):
        return {"user": self.opts.get("user", ""), "pass": self.opts.get("pass", ""), "auth": self.opts.get("auth", True),
                "serial": self.serial, "key": self.key, "mode": self.mode, "state": self.state, "err": self.err,
                "port": self.pc_port, "dev_port": self.dev_port, "phone_ip": self.phone_ip,
                "ip4": self.ip4, "ip6": self.ip6, "active": self.stats[0], "total": self.stats[1],
                "bytes": self.stats[2]}


class Mirror:
    def __init__(self, app, serial):
        self.app, self.serial = app, serial
        self.state = "starting"
        self.size = None          # tamanho do vídeo (w, h) — usado nos toques
        self.proc = None
        self.vsock = self.csock = None
        self.port = None
        self.lock = threading.Lock()
        self.stop_ev = threading.Event()
        self.config = None
        self.ended = 0
        self.packets = 0          # pacotes de vídeo recebidos
        self.started = 0
        self.err = ""
        self.lines = []           # últimas linhas do servidor (diagnóstico)
        self.level = app.vlevel(serial)
        threading.Thread(target=self.run, daemon=True).start()

    def log(self, m):
        self.app.log("[%s] %s" % (self.app.name(self.serial), m))

    def run(self):
        adb = self.app.adb
        try:
            server = res("scrcpy-server")
            if not os.path.isfile(server):
                raise RuntimeError("arquivo scrcpy-server não encontrado ao lado do programa")
            rc, out = adb.run(["push", server, SERVER_REMOTE], self.serial, 60)
            if rc != 0:
                raise RuntimeError("falha ao enviar o servidor: %s" % out[-200:])
            scid = random.randint(1, 0x7FFFFFFF)
            self.port = free_port()
            sock_name = "localabstract:scrcpy_%08x" % scid
            rc, out = adb.run(["forward", "tcp:%d" % self.port, sock_name], self.serial, 15)
            if rc != 0:
                raise RuntimeError("adb forward falhou: %s" % out)
            ms, br, fps = QUALITY.get(self.app.cfg.get("quality", "normal"), QUALITY["normal"])
            extra = []
            # modos de compatibilidade (o app sobe sozinho se o vídeo não aparecer)
            if self.level >= 1:
                fps = min(fps, 30)
                extra.append("video_codec_options=profile:int=1,i-frame-interval:int=2")
            if self.level >= 2:
                ms, br = min(ms, 720), min(br, 2_000_000)
                enc = self.app.sw_encoder(self.serial)
                if enc:
                    extra.append("video_encoder=" + enc)
            if self.level >= 3:
                ms, br, fps = 480, 1_000_000, 20
            if self.serial.startswith("emulator-"):
                # o codificador de software do emulador só aceita medidas múltiplas de 16
                ms, br, fps = emu_size16(self.app.devs.get(self.serial, {}).get("size"), min(ms, 720)), min(br, 2_000_000), min(fps, 24)
            if self.level:
                self.log("vídeo em modo compatível %d" % self.level)
            elif self.serial.startswith("emulator-"):
                self.log("abrindo vídeo do emulador")
            # IMPORTANTE: em vários Samsung o comando acima de ~254 caracteres derruba o servidor com
            # "stack corruption detected" (bug da Samsung). Só mandamos o necessário e cortamos se passar.
            base = ["app_process", "/", "com.genymobile.scrcpy.Server", SCRCPY_VERSION, "scid=%08x" % scid,
                    "audio=false", "tunnel_forward=true", "max_size=%d" % ms, "video_bit_rate=%d" % br,
                    "max_fps=%d" % fps] + extra
            optional = [("send_device_meta=false", "meta"),
                        ("stay_awake=true" if self.app.cfg.get("stay_awake", True) else "", "awake"),
                        ("clipboard_autosync=false", "clip")]
            self.device_meta = True
            for opt, key in optional:
                if opt and len(" ".join(base + [opt])) <= 240:
                    base.append(opt)
                    if key == "meta":
                        self.device_meta = False
            if len(" ".join(base)) > 250 and extra:
                base = [x for x in base if not x.startswith("video_codec_options=")]
            args = ["shell", "CLASSPATH=" + SERVER_REMOTE] + base
            self.proc = adb.popen(args, self.serial)
            threading.Thread(target=self.drain_proc, daemon=True).start()
            # conecta (o servidor demora um pouco para abrir o socket)
            deadline = time.time() + 12
            while True:
                if self.stop_ev.is_set():
                    return
                if self.proc.poll() is not None and time.time() > deadline - 9:
                    raise RuntimeError("o servidor fechou ao iniciar (Android muito antigo?)")
                try:
                    v = socket.create_connection(("127.0.0.1", self.port), timeout=3)
                    v.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    if v.recv(1) == b"\x00":
                        self.vsock = v
                        break
                    v.close()
                except OSError:
                    pass
                if time.time() > deadline:
                    raise RuntimeError("tempo esgotado conectando ao servidor")
                time.sleep(0.15)
            self.csock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
            self.csock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.csock.settimeout(None)
            self.vsock.settimeout(None)
            threading.Thread(target=self.drain_control, daemon=True).start()
            if self.device_meta:
                recv_exact(self.vsock, 64)
            codec = recv_exact(self.vsock, 4)
            if codec in (b"\x00\x00\x00\x00", b"\x00\x00\x00\x01"):
                raise RuntimeError("o aparelho recusou o vídeo (codec indisponível)")
            self.state = "on"
            self.started = time.time()
            self.app.changed()
            if self.app.hidden.get(self.serial) and not self.serial.startswith("emulator-"):
                threading.Timer(1.2, lambda: self.send(Msg.power(False))).start()
            self.video_loop()
        except Exception as e:
            if not self.stop_ev.is_set():
                self.state = "error"
                # espera o servidor terminar de escrever o motivo antes de fechar
                try:
                    if self.proc:
                        self.proc.wait(timeout=2)
                except Exception:
                    pass
                time.sleep(0.3)
                srv = [l for l in self.lines if "ERROR" in l or "Exception" in l or "Caused by" in l]
                self.err = (srv[-1] if srv else str(e))[:200]
                self.log("espelho: %s (pacotes recebidos: %d)" % (e, self.packets))
                for l in (srv or self.lines)[-8:]:
                    self.log("   servidor: %s" % l[:300])
                self.app.diagnose(self.serial)
        finally:
            self.close()
            if self.state != "error":
                self.state = "off"
            self.ended = time.time()
            self.app.changed()

    def video_loop(self):
        s = self.vsock
        sb = self.serial.encode()
        head = bytes([1, len(sb)]) + sb
        while not self.stop_ev.is_set():
            hdr = recv_exact(s, 12)
            if hdr[0] & 0x80:                      # meta de sessão (início ou rotação)
                _, w, h = struct.unpack(">iii", hdr)
                self.size = (w, h)
                self.app.send_json({"t": "size", "s": self.serial, "w": w, "h": h})
                self.app.changed()
                continue
            pts_flags, size = struct.unpack(">QI", hdr)
            data = recv_exact(s, size)
            self.packets += 1
            if self.packets == 10:
                self.app.fails.pop(self.serial, None)
            config = bool(pts_flags & (1 << 62))
            key = bool(pts_flags & (1 << 61))
            pts = pts_flags & ((1 << 61) - 1)
            flags = (1 if config else 0) | (2 if key else 0)
            if config:
                self.config = data
            self.app.send_video(head + bytes([flags]) + struct.pack(">Q", pts) + data)

    def drain_control(self):
        try:
            while not self.stop_ev.is_set():
                if not self.csock.recv(4096):
                    break
        except OSError:
            pass

    def drain_proc(self):
        try:
            for line in self.proc.stdout:
                t = line.decode("utf-8", "replace").strip()
                if not t:
                    continue
                self.lines = (self.lines + [t])[-40:]
                if "ERROR" in t or "Exception" in t or "WARN" in t:
                    self.log(t[:240])
        except Exception:
            pass

    def send(self, data):
        if not self.csock:
            return False
        with self.lock:
            try:
                self.csock.sendall(data)
                return True
            except OSError:
                return False

    def close(self):
        self.stop_ev.set()
        for s in (self.vsock, self.csock):
            try:
                if s:
                    s.close()
            except OSError:
                pass
        self.vsock = self.csock = None
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
            except OSError:
                pass
        if self.port:
            p, self.port = self.port, None
            threading.Thread(target=lambda: self.app.adb.run(["forward", "--remove", "tcp:%d" % p], self.serial, 10),
                             daemon=True).start()


# ---------------------------------------------------------------------------
# WebSocket mínimo (só biblioteca padrão)
# ---------------------------------------------------------------------------
class WSClient:
    def __init__(self, sock):
        self.sock = sock
        self.lock = threading.Lock()
        self.alive = True

    def _send(self, op, payload):
        n = len(payload)
        if n < 126:
            hdr = struct.pack(">BB", 0x80 | op, n)
        elif n < 65536:
            hdr = struct.pack(">BBH", 0x80 | op, 126, n)
        else:
            hdr = struct.pack(">BBQ", 0x80 | op, 127, n)
        with self.lock:
            try:
                self.sock.sendall(hdr + payload)
            except OSError:
                self.alive = False

    def text(self, s):
        self._send(1, s.encode("utf-8"))

    def binary(self, b):
        self._send(2, b)

    def recv(self):
        b0, b1 = recv_exact(self.sock, 2)
        op, n = b0 & 0x0F, b1 & 0x7F
        if n == 126:
            n = struct.unpack(">H", recv_exact(self.sock, 2))[0]
        elif n == 127:
            n = struct.unpack(">Q", recv_exact(self.sock, 8))[0]
        mask = recv_exact(self.sock, 4) if b1 & 0x80 else None
        data = bytearray(recv_exact(self.sock, n)) if n else bytearray()
        if mask:
            for i in range(n):
                data[i] ^= mask[i & 3]
        return op, bytes(data)


# ---------------------------------------------------------------------------
# Aplicativo
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------- FW Emulador (motor próprio)
class FwEmu:
    """Emulador próprio do FWRamos ADB Control.
    Motor: Android Emulator oficial (open source, QEMU) + imagens Android x86_64 do Google,
    baixados e gerenciados pelo programa. Os aparelhos rodam sem janela (só aparecem aqui dentro),
    cada um com suas configurações: modelo, tela, RAM, núcleos, armazenamento, Android, idioma,
    fuso, GPS, proxy, Android ID. VPN funciona normalmente dentro de cada aparelho."""

    REPO = "https://dl.google.com/android/repository/"
    SYS_REPO = REPO + "sys-img/google_apis/"
    ANDROIDS = {"35": "Android 15", "34": "Android 14", "33": "Android 13", "31": "Android 12", "30": "Android 11"}
    MAXN = 16                     # o adb enxerga emuladores nas portas 5554..5584

    def __init__(self, app):
        self.app = app
        self.lock = threading.Lock()
        self.procs = {}           # nome -> Popen
        self.ports = {}           # nome -> porta do console
        self.job = None           # {"what", "pct", "txt"}
        self.accel = None         # (ok, texto)
        self.paths()

    # ---- pastas
    def paths(self):
        base = self.app.cfg.get("fwemu_root") or (os.path.join(os.environ.get("LOCALAPPDATA", DATA), "FWRamos Emu")
                                                  if IS_WIN else os.path.join(BASE, "fwemu"))
        self.root = base
        self.sdk = os.path.join(base, "sdk")
        self.avd = os.path.join(base, "aparelhos")
        for d in (self.sdk, self.avd, os.path.join(self.sdk, "platforms"), os.path.join(self.sdk, "platform-tools")):
            os.makedirs(d, exist_ok=True)       # o emulador exige que essas pastas existam no "SDK"
        self.exe = os.path.join(self.sdk, "emulator", "emulator.exe" if IS_WIN else "emulator")

    def env(self):
        e = dict(os.environ)
        e["ANDROID_SDK_ROOT"] = e["ANDROID_HOME"] = self.sdk
        e["ANDROID_AVD_HOME"] = self.avd
        e["ANDROID_EMULATOR_HOME"] = os.path.join(self.root, "home")
        os.makedirs(e["ANDROID_EMULATOR_HOME"], exist_ok=True)
        return e

    @staticmethod
    def split_img(key):
        """'34' = Android 14 Google APIs • '34p' = Android 14 com Play Store."""
        key = str(key or "34")
        return (key[:-1], "google_apis_playstore") if key.endswith("p") else (key, "google_apis")

    def img_name(self, key):
        api, tag = self.split_img(key)
        return self.ANDROIDS.get(api, "Android " + api) + (" + Play Store" if tag.endswith("playstore") else "")

    def images(self):
        out = []
        base = os.path.join(self.sdk, "system-images")
        for api in self.ANDROIDS:
            for tag, suf in (("google_apis", ""), ("google_apis_playstore", "p")):
                if os.path.isfile(os.path.join(base, "android-" + api, tag, "x86_64", "system.img")):
                    out.append(api + suf)
        return out

    # ---- download do motor e das imagens
    def _progress(self, what, pct, txt):
        self.job = {"what": what, "pct": pct, "txt": txt}
        self.app.send_json({"t": "fwemu_job", "job": self.job})

    def _fetch(self, url, dest, what):
        import urllib.request
        tmp = dest + ".part"
        req = urllib.request.Request(url, headers={"User-Agent": "FWRamos-ADB"})
        with urllib.request.urlopen(req, timeout=60) as r, open(tmp, "wb") as f:
            total = int(r.headers.get("Content-Length") or 0)
            got, last = 0, 0
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                f.write(b)
                got += len(b)
                if time.time() - last > 0.7:
                    last = time.time()
                    self._progress(what, int(got * 100 / total) if total else 0,
                                   "%s: %d / %d MB" % (what, got >> 20, total >> 20))
        os.replace(tmp, dest)

    def _get(self, url):
        import urllib.request
        req = urllib.request.Request(url, headers={"User-Agent": "FWRamos-ADB"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read().decode("utf-8", "replace")

    @staticmethod
    def _pkgs(xml):
        """Lê a lista de pacotes do repositório do Google sem depender do módulo xml."""
        out = []
        for m in re.finditer(r'<remotePackage\s+path="([^"]+)"(.*?)</remotePackage>', xml, re.S):
            body = m.group(2)
            ch = re.search(r'channelRef\s+ref="([^"]+)"', body)
            archs = []
            for a in re.finditer(r"<archive>(.*?)</archive>", body, re.S):
                host = re.search(r"<host-os>\s*([^<]+?)\s*</host-os>", a.group(1))
                url = re.search(r"<url>\s*([^<]+?)\s*</url>", a.group(1))
                if url:
                    archs.append((host.group(1) if host else "", url.group(1)))
            out.append((m.group(1), ch.group(1) if ch else "channel-0", archs))
        return out

    def _unzip(self, zpath, dest, what):
        import zipfile
        self._progress(what, 100, "%s: extraindo…" % what)
        with zipfile.ZipFile(zpath) as z:
            z.extractall(dest)
        os.remove(zpath)

    def install_engine(self):
        what = "Motor do emulador"
        self._progress(what, 0, "%s: procurando a versão mais nova…" % what)
        want = "windows" if IS_WIN else "linux"
        url = None
        for path, ch, archs in self._pkgs(self._get(self.REPO + "repository2-3.xml")):
            if path != "emulator" or ch != "channel-0":
                continue
            for host, u in archs:
                if host == want:
                    url = u
        if not url:
            raise RuntimeError("não achei o pacote do emulador no servidor do Google")
        z = os.path.join(self.root, "emulator.zip")
        self._fetch(self.REPO + url, z, what)
        old = os.path.join(self.sdk, "emulator")
        if os.path.isdir(old):
            shutil.rmtree(old, ignore_errors=True)
        self._unzip(z, self.sdk, what)
        self.accel = None
        return url

    def install_image(self, key):
        api, tag = self.split_img(key)
        what = self.img_name(key)
        self._progress(what, 0, "%s: procurando…" % what)
        want = "system-images;android-%s;%s;x86_64" % (api, tag)
        repo = self.REPO + "sys-img/%s/" % tag
        url = None
        for path, ch, archs in self._pkgs(self._get(repo + "sys-img2-3.xml")):
            if path == want and ch == "channel-0" and archs:
                host = "windows" if IS_WIN else "linux"
                pick = [u for h, u in archs if h == host] or [u for h, u in archs if not h] or [archs[-1][1]]
                url = pick[-1]
        if not url:
            raise RuntimeError("imagem do %s não encontrada" % what)
        dest = os.path.join(self.sdk, "system-images", "android-" + api, tag)
        os.makedirs(dest, exist_ok=True)
        z = os.path.join(self.root, "img%s.zip" % key)
        self._fetch(repo + url, z, what)
        old = os.path.join(dest, "x86_64")
        if os.path.isdir(old):
            shutil.rmtree(old, ignore_errors=True)
        self._unzip(z, dest, what)

    def accel_check(self):
        if not os.path.isfile(self.exe):
            return False, "motor não instalado"
        try:
            p = subprocess.run([self.exe, "-accel-check"], capture_output=True, timeout=40,
                               creationflags=NO_WINDOW, env=self.env())
            out = (p.stdout + p.stderr).decode("utf-8", "replace")
            lines = [l.strip() for l in out.splitlines() if l.strip() and l.strip() not in ("accel:", "accel")]
            txt = " ".join(lines)[:220]
            ok = p.returncode == 0 and ("usable" in out.lower() or "installed and" in out.lower())
            self.accel = (ok, txt or "sem resposta")
        except Exception as e:
            self.accel = (False, str(e))
        return self.accel

    def install_aehd(self):
        """Baixa e instala o driver de aceleração oficial do Android Emulator (AEHD). Pede administrador."""
        if not IS_WIN:
            return
        what = "Driver de aceleração"
        url = None
        for path, ch, archs in self._pkgs(self._get(self.REPO + "addon2-1.xml")):
            if path == "extras;google;Android_Emulator_Hypervisor_Driver" and ch == "channel-0":
                for host, u in archs:
                    if "aehd" in u.lower():
                        url = u
        url = url or "aehd-windows_v2.2.zip"
        d = os.path.join(self.root, "aehd")
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d, exist_ok=True)
        z = os.path.join(self.root, "aehd.zip")
        self._fetch(self.REPO + url, z, what)
        self._unzip(z, d, what)
        bat = os.path.join(d, "silent_install.bat")
        subprocess.Popen(["powershell", "-NoProfile", "-Command",
                          "Start-Process -FilePath '%s' -WorkingDirectory '%s' -Verb RunAs -Wait" % (bat, d)],
                         creationflags=NO_WINDOW)

    @staticmethod
    def last_error(name_dir):
        try:
            with open(os.path.join(name_dir, "fw-emulador.log"), encoding="utf-8", errors="replace") as f:
                txt = f.read()
        except OSError:
            return ""
        if "requires hardware acceleration" in txt or "hypervisor driver is not installed" in txt.lower():
            return "ACCEL"
        errs = [l.split("|", 1)[-1].strip() for l in txt.splitlines() if l.startswith(("ERROR", "FATAL", "PANIC"))]
        return errs[-1][:200] if errs else ""

    def enable_accel(self):
        """Pede (com permissão de administrador) para ligar a Plataforma do Hipervisor do Windows."""
        if not IS_WIN:
            return
        cmd = ("Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -Command "
               "Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart; "
               "Write-Host Pronto. Reinicie o PC.; Start-Sleep 6'")
        subprocess.Popen(["powershell", "-NoProfile", "-Command", cmd], creationflags=NO_WINDOW)

    # ---- aparelhos
    def _dir(self, name):
        return os.path.join(self.avd, name + ".avd")

    def _meta_path(self, name):
        return os.path.join(self._dir(name), "fw.json")

    def meta(self, name):
        try:
            with open(self._meta_path(name), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_meta(self, name, m):
        with open(self._meta_path(name), "w", encoding="utf-8") as f:
            json.dump(m, f, ensure_ascii=False, indent=1)

    @staticmethod
    def safe_name(n):
        n = re.sub(r"[^A-Za-z0-9_.-]+", "_", (n or "").strip())[:40].strip("._")
        return n or "Aparelho"

    def names(self):
        try:
            return sorted(f[:-4] for f in os.listdir(self.avd) if f.endswith(".avd")
                          and os.path.isfile(os.path.join(self.avd, f, "config.ini")))
        except OSError:
            return []

    def _write_config(self, name, m):
        d = self._dir(name)
        os.makedirs(d, exist_ok=True)
        api, tag = self.split_img(m.get("api", "34"))
        play = tag.endswith("playstore")
        cfg = {
            "AvdId": name, "avd.ini.displayname": m.get("label") or name, "avd.ini.encoding": "UTF-8",
            "abi.type": "x86_64", "hw.cpu.arch": "x86_64", "tag.id": tag,
            "tag.display": "Google Play" if play else "Google APIs",
            "image.sysdir.1": "system-images\\android-%s\\%s\\x86_64\\" % (api, tag) if IS_WIN
            else "system-images/android-%s/%s/x86_64/" % (api, tag),
            "target": "android-" + api, "PlayStore.enabled": "true" if play else "false",
            "hw.ramSize": str(max(2048, int(m.get("ram", 2048)))), "vm.heapSize": "256",
            "hw.cpu.ncore": str(max(2, int(m.get("cores", 2)))),
            "disk.dataPartition.size": "%dG" % int(m.get("disk", 6)),
            "hw.lcd.width": str(int(m.get("w", 720))), "hw.lcd.height": str(int(m.get("h", 1280))),
            "hw.lcd.density": str(int(m.get("dpi", 320))),
            "hw.device.manufacturer": m.get("brand", "FWRamos"), "hw.device.name": m.get("model", "FW Phone"),
            "hw.gpu.enabled": "yes", "hw.gpu.mode": {"gpu": "host", "soft": "swiftshader_indirect"}.get(m.get("gpu"), "auto"),
            "hw.keyboard": "yes", "hw.mainKeys": "no", "hw.camera.back": "none", "hw.camera.front": "none",
            "hw.audioInput": "no", "hw.audioOutput": "no", "hw.gps": "yes", "hw.battery": "yes",
            "hw.sensors.orientation": "yes", "hw.sensors.proximity": "yes", "hw.accelerometer": "yes",
            "showDeviceFrame": "no", "fastboot.forceColdBoot": "no", "fastboot.forceFastBoot": "yes",
            "runtime.network.latency": "none", "runtime.network.speed": "full",
            "sdcard.size": "512M",
        }
        with open(os.path.join(d, "config.ini"), "w", encoding="utf-8") as f:
            f.write("".join("%s=%s\n" % kv for kv in cfg.items()))
        with open(os.path.join(self.avd, name + ".ini"), "w", encoding="utf-8") as f:
            f.write("avd.ini.encoding=UTF-8\npath=%s\npath.rel=%s.avd\ntarget=android-%s\n" % (d, name, api))
        self._save_meta(name, m)

    def create(self, m, count=1):
        m = dict(m)
        if not str(m.get("api", "34")).endswith("p"):
            m["api"] = str(m.get("api", "34")) + "p"          # todo aparelho novo vem com Play Store
        if str(m.get("api")) not in self.images():
            raise RuntimeError("baixe primeiro o %s" % self.img_name(m.get("api")))
        base = self.safe_name(m.get("label") or m.get("model") or "Aparelho")
        made = []
        for i in range(max(1, int(count))):
            n, k = base, 1
            while os.path.isdir(self._dir(n)) or n in made:
                k += 1
                n = "%s_%d" % (base, k)
            mm = dict(m, label=(m.get("label") or base) + ("" if k == 1 else " %d" % k),
                      android_id="%016x" % random.getrandbits(64), created=int(time.time()))
            self._write_config(n, mm)
            made.append(n)
        return made

    def edit(self, name, m):
        if self.running(name):
            raise RuntimeError("desligue o aparelho antes de editar")
        old = self.meta(name)
        old.update(m)
        self._write_config(name, old)

    def clone(self, name, count=1, mode=None):
        if self.running(name):
            raise RuntimeError("desligue o aparelho antes de clonar")
        src = self.meta(name)
        made = []
        for i in range(max(1, int(count))):
            k = 2
            while os.path.isdir(self._dir("%s_c%d" % (name, k))):
                k += 1
            n = "%s_c%d" % (name, k)
            shutil.copytree(self._dir(name), self._dir(n),
                            ignore=shutil.ignore_patterns("*.lock", "hardware-qemu.ini*", "snapshots", "*.pid",
                                                          "multiinstance.lock", "emu-launch-params.txt"))
            mm = dict(src, label="%s (cópia %d)" % (src.get("label", name), k),
                      android_id="%016x" % random.getrandbits(64), applied=False, fresh_vpn=True)
            if mode:
                mm["mode"] = mode
            self._write_config(n, mm)
            made.append(n)
        return made

    def delete(self, name):
        self.stop(name)
        time.sleep(1.5)
        shutil.rmtree(self._dir(name), ignore_errors=True)
        try:
            os.remove(os.path.join(self.avd, name + ".ini"))
        except OSError:
            pass

    def running(self, name):
        p = self.procs.get(name)
        if p and p.poll() is None:
            return True
        s = self.serial(name)                    # aparelho "adotado" (ligado por outra abertura do programa)
        return bool(s and s in self.app.devs and self.app.devs[s].get("state") in ("device", "offline", "unauthorized"))

    def adopt(self):
        """Reconhece emuladores que já estavam ligados (ex.: o programa foi fechado e aberto de novo)."""
        for s in list(self.app.devs):
            if not s.startswith("emulator-"):
                continue
            port = int(s.split("-")[1])
            if port in self.ports.values():
                continue
            code, out = self.app.adb.run(["emu", "avd", "name"], s, 6)
            nm = (out or "").splitlines()[0].strip() if out else ""
            if code == 0 and nm in self.names():
                self.ports[nm] = port

    def _kill_leftovers(self, name):
        """Fecha processos do emulador presos neste aparelho e solta as travas."""
        if IS_WIN:
            ps = ("Get-CimInstance Win32_Process | Where-Object { ($_.Name -like 'qemu-system*' -or $_.Name -eq 'emulator.exe')"
                  " -and $_.CommandLine -match '-avd\\s+\"?%s\"?(\\s|$)' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
                  % re.escape(name))
            try:
                subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=30,
                               creationflags=NO_WINDOW)
            except Exception:
                pass
            time.sleep(1.5)
        d = self._dir(name)
        for f in ("multiinstance.lock", "hardware-qemu.ini.lock", "userdata-qemu.img.lock", "cache.img.lock",
                  "sdcard.img.lock", "encryptionkey.img.lock", "snapshot.lock.lock"):
            for p in (os.path.join(d, f),):
                try:
                    if os.path.isdir(p):
                        shutil.rmtree(p, ignore_errors=True)
                    elif os.path.exists(p):
                        os.remove(p)
                except OSError:
                    pass
        try:
            for f in os.listdir(d):
                if f.endswith(".lock"):
                    p = os.path.join(d, f)
                    shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p)
        except OSError:
            pass

    def serial(self, name):
        return "emulator-%d" % self.ports[name] if name in self.ports else ""

    def _free_port(self):
        used = {v for k, v in self.ports.items() if self.running(k)}
        busy = {int(s.split("-")[1]) for s in self.app.devs if s.startswith("emulator-")}
        for i in range(self.MAXN):
            p = 5554 + 2 * i
            if p not in used and p not in busy:
                return p
        raise RuntimeError("limite de %d aparelhos ligados ao mesmo tempo" % self.MAXN)

    def start(self, name, window=False):
        if not os.path.isfile(self.exe):
            raise RuntimeError("instale o motor do emulador primeiro")
        self.adopt()
        if self.running(name):
            s = self.serial(name)
            if self.app.devs.get(s, {}).get("state") == "device":
                return s                          # já está ligado: só reaproveita
            self.stop(name)                       # ligado mas travado: desliga e liga de novo
        else:
            self._kill_leftovers(name)           # sobras de uma vez anterior seguram o aparelho
        m = self.meta(name)
        w, h = int(m.get("w", 720)), int(m.get("h", 1280))
        if w % 16 or h % 16:                       # vídeo do emulador só funciona com medidas múltiplas de 16
            m["w"], m["h"] = w - w % 16, h - h % 16
            self._write_config(name, m)
        port = self._free_port()
        args = [self.exe, "-avd", name, "-port", str(port), "-no-boot-anim", "-no-audio",
                "-netdelay", "none", "-netspeed", "full", "-no-metrics"]
        if not (window or m.get("window")):
            args.append("-no-window")
        if m.get("gpu") == "soft":
            args += ["-gpu", "swiftshader_indirect"]
        if m.get("tz"):
            args += ["-timezone", m["tz"]]
        if m.get("proxy"):
            args += ["-http-proxy", m["proxy"]]
        if m.get("dns"):
            args += ["-dns-server", m["dns"]]
        if m.get("wipe"):
            args.append("-wipe-data")
            m["wipe"] = False
            m["applied"] = False
            self._save_meta(name, m)
        if m.get("cold"):
            args.append("-no-snapshot-load")
        logf = open(os.path.join(self._dir(name), "fw-emulador.log"), "w", encoding="utf-8", errors="replace")
        self.procs[name] = subprocess.Popen(args, stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                            creationflags=NO_WINDOW, env=self.env(), cwd=os.path.dirname(self.exe))
        self.ports[name] = port
        return "emulator-%d" % port

    def wait_boot(self, name, timeout=240):
        s = self.serial(name)
        t0 = time.time()
        while time.time() - t0 < timeout and self.running(name):
            if self.app.adb.sh(s, "getprop sys.boot_completed", 8).strip() == "1":
                return True
            time.sleep(3)
        return False

    def apply(self, name):
        """Aplica as configurações que só dá para mudar com o Android ligado."""
        m = self.meta(name)
        s = self.serial(name)
        A = self.app.adb
        A.run(["root"], s, 20)
        time.sleep(2)
        sh = lambda c: A.sh(s, c, 20)
        if m.get("label"):
            nm = m["label"].replace("'", "")
            sh("settings put global device_name '%s'; settings put secure bluetooth_name '%s'" % (nm, nm))
        if m.get("android_id"):
            sh("settings put secure android_id %s" % m["android_id"])
        if m.get("lat") not in (None, "") and m.get("lon") not in (None, ""):
            A.run(["emu", "geo", "fix", str(m["lon"]), str(m["lat"])], s, 10)
        if m.get("tz"):
            sh("setprop persist.sys.timezone %s" % m["tz"])
        # deixa o Android do emulador mais leve: sem animações e sem buscas de rede/bluetooth em segundo plano
        sh("settings put global wifi_scan_always_enabled 0; settings put global ble_scan_always_enabled 0; "
           "settings put global network_recommendations_enabled 0; settings put global auto_time_zone 0")
        sh("settings put global window_animation_scale 0; settings put global transition_animation_scale 0; "
           "settings put global animator_duration_scale 0; settings put system screen_off_timeout 2147483647; "
           "svc power stayon true")
        A.run(["emu", "power", "capacity", str(random.randint(55, 96))], s, 10)
        A.run(["emu", "power", "ac", "off"], s, 10)
        try:
            self.app.emu_autoinstall(s, name)
        except Exception as e:
            self.app.log("[Emulador] apps automáticos: %s" % e)
        abis = (sh("getprop ro.product.cpu.abilist") or "").strip()
        if abis and "error" not in abis.lower():
            m["abis"] = abis
        if m.pop("fresh_vpn", False):             # cópia: zera a sessão do VPN herdada do original
            self.app.vpn_reset(s, quiet=True)
        if m.get("mode") in ("lite", "farm"):
            try:
                self.app.set_devmode(s, m["mode"], quiet=True)
            except Exception:
                pass
        if m.get("locale"):                       # vale a partir do próximo ligar (sem reiniciar a interface)
            sh("setprop persist.sys.locale %s" % m["locale"])
        m["applied"] = True
        self._save_meta(name, m)

    def stop(self, name):
        self.adopt()
        s = self.serial(name)
        if s:
            self.app.adb.run(["emu", "kill"], s, 10)
        p = self.procs.get(name)
        if p:
            for _ in range(20):
                if p.poll() is not None:
                    break
                time.sleep(0.5)
            if p.poll() is None:
                p.kill()
        self.procs.pop(name, None)
        self.ports.pop(name, None)
        self._kill_leftovers(name)

    def info(self):
        try:
            self.adopt()
        except Exception:
            pass
        lst = []
        for n in self.names():
            m = self.meta(n)
            s = self.serial(n) if self.running(n) else ""
            st = self.app.devs.get(s, {}).get("state") if s else None
            lst.append(dict(m, name=n, serial=s, state="on" if st == "device" else ("booting" if s else "off")))
        return {"t": "fwemu", "engine": os.path.isfile(self.exe), "images": self.images(),
                "androids": self.ANDROIDS, "list": lst, "root": self.root, "job": self.job,
                "accel": list(self.accel) if self.accel else None, "max": self.MAXN}


# =====================================================================
#  CREDENCIAIS: 2FA + bloco de notas (o antigo FW 2FA / IGestão dentro do ADB Control)
#  Guardado em DATA/credenciais.dat (protegido pelo Windows). Sincroniza com o app FW 2FA do celular
#  pela rede Wi-Fi de casa (porta 47630, pareamento por código de 6 dígitos).
# =====================================================================
CRED_FILE = os.path.join(DATA, "credenciais.dat")
CRED_SEGS = ["Ativos", "Em montagem", "Com erro"]
CRED_NSEGS = ["Ativo", "Análise", "Erros/Divergências"]
CRED_PORT, CRED_DISC = 47630, 47631

def _dpapi(data, protect):
    if not IS_WIN:
        return data
    try:
        import ctypes
        from ctypes import wintypes
        class BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
        buf = ctypes.create_string_buffer(data, len(data))
        i = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))); o = BLOB()
        f = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
        if not f(ctypes.byref(i), None, None, None, None, 0, ctypes.byref(o)):
            raise OSError("DPAPI")
        r = ctypes.string_at(o.pbData, o.cbData); ctypes.windll.kernel32.LocalFree(o.pbData)
        return r
    except OSError:
        raise
    except Exception:
        return data

def _nid():
    return os.urandom(5).hex()

def _same(a, b):
    a, b = str(a), str(b)
    r = len(a) ^ len(b)
    for x, y in zip(a, b):
        r |= ord(x) ^ ord(y)
    return r == 0

class CredStore:
    def __init__(self):
        self.cv = threading.Condition(); self.listeners = []
        self.d = self._load()

    def _read(self, path):
        try:
            with open(path, "rb") as f:
                return json.loads(_dpapi(f.read(), False).decode("utf-8"))
        except Exception:
            return None

    def _load(self):
        d = self._read(CRED_FILE)
        if not isinstance(d, dict):
            d = {}
            old = self._read(os.path.join(os.environ.get("APPDATA", ""), "FW 2FA", "chaves.dat")) if IS_WIN else None
            if isinstance(old, dict) and old.get("segs"):          # traz tudo do FW 2FA (programa separado)
                segs = old["segs"]
                if segs and isinstance(segs[0], list):
                    segs = [{"id": _nid(), "name": n, "text": t, "rev": 1} for n, t in segs]
                d = {"segs": segs, "nsegs": old.get("nsegs") or [], "tokens": old.get("tokens") or [], "rev": int(old.get("rev") or 1), "imported": "FW 2FA"}
        d.setdefault("rev", 1); d.setdefault("tokens", [])
        if not d.get("segs"):
            d["segs"] = [{"id": _nid(), "name": n, "text": "", "rev": 1} for n in CRED_SEGS]
        if not d.get("nsegs"):
            d["nsegs"] = [{"id": _nid(), "name": n, "text": "", "rev": 1} for n in CRED_NSEGS]
        return d

    def save(self):
        try:
            with open(CRED_FILE + ".tmp", "wb") as f:
                f.write(_dpapi(json.dumps(self.d, ensure_ascii=False).encode("utf-8"), True))
            os.replace(CRED_FILE + ".tmp", CRED_FILE)
        except Exception:
            pass

    @staticmethod
    def _k(sp):
        return "nsegs" if sp == "notas" else "segs"

    def segs(self, sp="2fa"):
        return self.d[self._k(sp)]

    def space_of(self, sid):
        return "notas" if any(x["id"] == sid for x in self.d["nsegs"]) else "2fa"

    def seg(self, sid):
        return next((x for x in self.d["segs"] + self.d["nsegs"] if x["id"] == sid), None)

    def snapshot(self):
        with self.cv:
            return {"rev": self.d["rev"], "segs": [dict(x) for x in self.d["segs"]], "nsegs": [dict(x) for x in self.d["nsegs"]]}

    def _bump(self, origin):
        self.d["rev"] += 1; self.save(); self.cv.notify_all()
        for f in list(self.listeners):
            try:
                f(origin)
            except Exception:
                pass

    def set_text(self, sid, text, base=None, origin="pc"):
        with self.cv:
            g = self.seg(sid)
            if g is None or g["text"] == text:
                return
            if base is not None and base != g["rev"]:      # mudou dos dois lados: guarda a versão do celular à parte
                self.segs(self.space_of(sid)).append({"id": _nid(), "name": g["name"] + " (celular)", "text": text, "rev": self.d["rev"] + 1})
            else:
                g["text"] = text; g["rev"] = self.d["rev"] + 1
            self._bump(origin)

    def add(self, name, origin="pc", text="", sp="2fa"):
        with self.cv:
            sid = _nid(); self.segs(sp).append({"id": sid, "name": name, "text": text, "rev": self.d["rev"] + 1}); self._bump(origin)
            return sid

    def rename(self, sid, name, origin="pc"):
        with self.cv:
            g = self.seg(sid)
            if g and name:
                g["name"] = name; g["rev"] = self.d["rev"] + 1; self._bump(origin)

    def delete(self, sid, origin="pc"):
        with self.cv:
            k = self._k(self.space_of(sid))
            if len(self.d[k]) > 1 and self.seg(sid):
                self.d[k] = [x for x in self.d[k] if x["id"] != sid]; self._bump(origin)

    def wait(self, since, timeout=25):
        with self.cv:
            self.cv.wait_for(lambda: self.d["rev"] > since, timeout)
        return self.snapshot()

def lan_ip():
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.connect(("10.255.255.255", 1)); ip = u.getsockname()[0]; u.close()
        return ip
    except Exception:
        return "127.0.0.1"

class CredSync:
    """Servidor só da rede local para o app FW 2FA do celular (mesmo protocolo do FW 2FA do PC)."""
    def __init__(self, store, on_event):
        self.st = store; self.on_event = on_event; self.code = None; self.code_until = 0; self.fails = 0; self.ok = False

    def new_code(self):
        self.code = "%06d" % (int.from_bytes(os.urandom(4), "big") % 10 ** 6); self.code_until = time.time() + 300; self.fails = 0
        return self.code

    def token_ok(self, t):
        return bool(t) and any(_same(t, x["token"]) for x in self.st.d["tokens"])

    def start(self):
        sync = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass
            def _send(self, code, obj):
                b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n).decode("utf-8") or "{}") if n else {}
            def do_GET(self):
                u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
                if u.path == "/hello":
                    return self._send(200, {"app": "FW2FA", "ver": "ADB Control " + BUILD, "pc": socket.gethostname()})
                if not sync.token_ok((q.get("token") or [""])[0]):
                    return self._send(401, {"erro": "pareie de novo"})
                since = int((q.get("since") or ["0"])[0])
                self._send(200, sync.st.wait(since) if since else sync.st.snapshot())
            def do_POST(self):
                path = urllib.parse.urlparse(self.path).path
                try:
                    b = self._body()
                except Exception:
                    return self._send(400, {"erro": "json"})
                if path == "/pair":
                    if sync.code and time.time() < sync.code_until and _same(str(b.get("code", "")), sync.code):
                        tok = base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip("=")
                        dev = str(b.get("device") or "celular")[:40]
                        sync.st.d["tokens"].append({"token": tok, "name": dev, "since": time.strftime("%d/%m %H:%M")}); sync.st.save()
                        sync.code = None; sync.on_event("pareado", dev)
                        return self._send(200, {"token": tok, "pc": socket.gethostname()})
                    sync.fails += 1
                    if sync.fails >= 5:
                        sync.code = None
                    return self._send(403, {"erro": "código errado ou vencido"})
                if not sync.token_ok(b.get("token")):
                    return self._send(401, {"erro": "pareie de novo"})
                op = b.get("op")
                if op == "text":
                    sync.st.set_text(b.get("id"), str(b.get("text", "")), b.get("base"), "cel")
                elif op == "add":
                    sync.st.add(str(b.get("name") or "Novo")[:40], "cel", str(b.get("text", "")), b.get("space") or "2fa")
                elif op == "rename":
                    sync.st.rename(b.get("id"), str(b.get("name") or "")[:40], "cel")
                elif op == "del":
                    sync.st.delete(b.get("id"), "cel")
                self._send(200, sync.st.snapshot())
        def serve():
            try:
                srv = ThreadingHTTPServer(("0.0.0.0", CRED_PORT), H); sync.ok = True; srv.serve_forever()
            except Exception as e:
                sync.on_event("erro", "porta %d ocupada (feche o FW 2FA separado): %s" % (CRED_PORT, e))
        def discover():
            try:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); u.bind(("", CRED_DISC))
                while True:
                    m, a = u.recvfrom(256)
                    if m.startswith(b"FW2FA?"):
                        u.sendto(json.dumps({"app": "FW2FA", "pc": socket.gethostname(), "port": CRED_PORT, "ip": lan_ip()}).encode(), a)
            except Exception:
                pass
        threading.Thread(target=serve, daemon=True).start(); threading.Thread(target=discover, daemon=True).start()


class App:
    def __init__(self):
        for d in (DATA, OUT, UPLOADS, LIBRARY):
            os.makedirs(d, exist_ok=True)
        self.cfg = self.load_cfg()
        if not self.cfg.get("vfix2"):          # modos antigos subiam sem motivo: recomeça do normal
            self.cfg["vlevel"] = {}
            self.cfg["vfix2"] = 1
        self.adb = Adb(find_adb(self.cfg.get("adb", "")), 5038 if self.cfg.get("adb_private") else None)
        self.devs = {}
        self.mirrors = {}
        self.hidden = {}          # serial -> bool (tela física apagada)
        self.clients = set()
        self.clients_lock = threading.Lock()
        self.last_client = time.time()
        self.had_client = False
        self.macro_stop = threading.Event()
        self.down = {}            # fallback de toque (serial -> (x, y, t))
        self.logs = []
        self._changed = threading.Event()
        self.running = True
        self.reconnecting = False
        self.diag_done = {}
        self.dups = set()
        self.proxies = {}         # chave do aparelho -> ProxyRun
        self.usage_lock = threading.Lock()
        self.emu = None           # criado sob demanda (Emu)
        self.usage_dirty = False
        self.plan_warned = {}
        self.alts = {}
        self.fails = {}
        self.reconn_lock = threading.Lock()
        self.last_try = {}        # endereço -> última tentativa automática
        self.last_auto = 0
        self.cred = CredStore()
        self.cred.listeners.append(lambda origin: self.cred_push(origin))
        self.cred_sync = CredSync(self.cred, self.cred_event)
        try:
            self.cred_sync.start()
        except Exception as e:
            self.log("Credenciais: sincronização com o celular não iniciou: %s" % e)

    # ---- credenciais (2FA + notas)
    def cred_state(self):
        snap = self.cred.snapshot()
        snap.update(t="cred", phones=[{"name": x["name"], "since": x.get("since", "")} for x in self.cred.d["tokens"]],
                    imported=self.cred.d.pop("imported", None) if self.cred.d.get("imported") else None)
        return snap

    def cred_push(self, origin):
        st = self.cred_state(); st["origin"] = origin
        self.send_json(st)

    def cred_event(self, kind, msg):
        if kind == "pareado":
            self.toast("Celular conectado às Credenciais: " + msg); self.log("Credenciais: celular conectado (%s)" % msg)
            self.cred_push("pc")
        else:
            self.log("Credenciais: " + msg); self.toast(msg, "warn")

    def cred_handle(self, t, m):
        c = self.cred
        if t == "cred_get":
            self.send_json(self.cred_state())
        elif t == "cred_text":
            c.set_text(m.get("id"), str(m.get("text", "")), origin="pc")
        elif t == "cred_add":
            sid = c.add(str(m.get("name") or "Novo")[:40], sp=m.get("space") or "2fa", text=str(m.get("text", "")))
            self.send_json({"t": "cred_added", "id": sid, "space": m.get("space") or "2fa"})
        elif t == "cred_rename":
            c.rename(m.get("id"), str(m.get("name") or "")[:40])
        elif t == "cred_del":
            c.delete(m.get("id"))
        elif t == "cred_pair":
            self.send_json({"t": "cred_code", "code": self.cred_sync.new_code(), "ip": lan_ip(), "port": CRED_PORT, "ok": self.cred_sync.ok})
        elif t == "cred_unpair":
            c.d["tokens"] = []; c.save(); self.toast("Celulares desconectados"); self.send_json(self.cred_state())

    # ---- config
    def load_cfg(self):
        try:
            with open(CFG_FILE, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def save_cfg(self):
        try:
            with open(CFG_FILE, "w", encoding="utf-8") as f:
                json.dump(self.cfg, f, ensure_ascii=False, indent=2)
        except OSError:
            pass

    def tag_emulator(self, s, d):
        """Emuladores têm o mesmo número de série por dentro: dá a cada um uma identidade própria."""
        if not (s.startswith("emulator-") or s.startswith("127.0.0.1:") or s.startswith("localhost:")):
            return
        nm = ""
        if s.startswith("emulator-"):
            code, out = self.adb.run(["emu", "avd", "name"], s, 6)
            nm = out.splitlines()[0].strip() if code == 0 and out else ""
        d["uid"] = "emu:" + (nm or s)
        if nm and self.emu is None:
            try:
                self.emu = FwEmu(self)
            except Exception:
                pass
        if nm and self.emu is not None and nm in self.emu.names():
            lbl = self.emu.meta(nm).get("label")
            mm = self.emu.meta(nm)
            if lbl:
                d["model"] = lbl
            if mm.get("brand"):
                d["brand"] = mm["brand"]

    def emu_ready(self, s):
        """Emulador: só começa a espelhar quando o Android terminou de ligar (máx. 3 min de espera)."""
        if not s.startswith("emulator-"):
            return True
        seen = self.__dict__.setdefault("_emu_seen", {})
        t0 = seen.setdefault(s, time.time())
        try:
            ok = self.adb.sh(s, "getprop sys.boot_completed", 5).strip() == "1"
        except Exception:
            ok = False
        if ok or time.time() - t0 > 180:
            seen.pop(s, None)
            self.log("[%s] Android pronto — abrindo a tela" % self.name(s))
            return True
        return False

    def vkey(self, s):
        u = self.devs.get(s, {}).get("uid") or s
        if s.startswith("emulator-") and not str(u).startswith("emu:"):
            u = "emu:" + s                         # emuladores têm o mesmo nº de série por dentro
        return u

    def vlevel(self, s):
        v = int(self.cfg.get("vlevel", {}).get(self.vkey(s), 0))
        return min(v, 2) if s.startswith("emulator-") else v

    def set_vlevel(self, s, lvl, why=""):
        lvl = max(0, min(2 if s.startswith("emulator-") else 3, lvl))
        self.cfg.setdefault("vlevel", {})[self.vkey(s)] = lvl
        self.save_cfg()
        if why:
            self.log("[%s] %s → tentando modo de vídeo compatível %d/3" % (self.name(s), why, lvl))
        self.restart_mirrors([s])

    def sw_encoder(self, s):
        cache = self.cfg.setdefault("swenc", {})
        k = self.vkey(s)
        if k in cache:
            return cache[k]
        out = self.adb.run(["shell", "CLASSPATH=" + SERVER_REMOTE, "app_process", "/", "com.genymobile.scrcpy.Server",
                            SCRCPY_VERSION, "list_encoders=true", "cleanup=false", "log_level=info"], s, 25)[1]
        names = re.findall(r"--video-codec=h264 --video-encoder=(\S+)\s*(\((?:sw|hw|hybrid)\))?", out)
        pick = ""
        for n, kind in names:
            if kind == "(sw)":
                pick = n
                break
        if not pick:
            for n in ("c2.android.avc.encoder", "OMX.google.h264.encoder"):
                if any(n == x for x, _ in names):
                    pick = n
                    break
        if names:
            self.log("[%s] codificadores H.264: %s" % (self.name(s), ", ".join(n for n, _ in names)))
        cache[k] = pick
        self.save_cfg()
        return pick

    def diagnose(self, s):
        """Nas primeiras falhas, grava no registro o que o próprio Android disse (logcat)."""
        n = self.diag_done.get(s, 0)
        if n >= 2:
            return
        self.diag_done[s] = n + 1

        def run():
            out = self.adb.run(["logcat", "-d", "-v", "brief", "-t", "400",
                                "scrcpy:V", "AndroidRuntime:E", "System.err:W", "*:S"], s, 20)[1]
            lines = [l for l in out.splitlines() if l.strip() and not l.startswith("-----")]
            self.log("[%s] diagnóstico do Android (%d linhas):" % (self.name(s), len(lines)))
            for l in lines[-25:]:
                self.log("   logcat: %s" % l[:300])
        threading.Thread(target=run, daemon=True).start()

    def video_watch(self):
        """Se o espelho conectou mas o vídeo não chega, sobe o modo de compatibilidade."""
        while self.running:
            time.sleep(2)
            for s, m in list(self.mirrors.items()):
                if m.state == "on" and m.started and time.time() - m.started > 7 and m.packets <= 1:
                    m.started = 0
                    lvl = self.vlevel(s)
                    if lvl < (2 if s.startswith("emulator-") else 3):
                        self.set_vlevel(s, lvl + 1, "o celular não enviou imagem")
                    else:
                        m.err = "o celular não enviou imagem nem no modo compatível"
                        self.log("[%s] %s" % (self.name(s), m.err))
                        self.changed()
                elif m.state == "error" and m.packets == 0 and not getattr(m, "bumped", False) and self.vlevel(s) < (2 if s.startswith("emulator-") else 3) \
                        and re.search(r"(?i)codec|encoder|encod", m.err or "") \
                        and self.devs.get(s, {}).get("state") == "device":
                    m.bumped = True
                    self.set_vlevel(s, self.vlevel(s) + 1, "erro no vídeo")

    def name(self, s):
        return self.cfg.get("aliases", {}).get(s) or self.devs.get(s, {}).get("model") or s

    # ---- comunicação com a interface
    def send_json(self, obj):
        txt = json.dumps(obj, ensure_ascii=False)
        with self.clients_lock:
            cl = list(self.clients)
        for c in cl:
            c.text(txt)

    def send_video(self, b):
        with self.clients_lock:
            cl = list(self.clients)
        for c in cl:
            c.binary(b)

    def log(self, m):
        line = "[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), m)
        try:
            with open(os.path.join(DATA, "registro.log"), "a", encoding="utf-8") as f:
                f.write(datetime.datetime.now().strftime("%Y-%m-%d ") + line + "\n")
        except OSError:
            pass
        self.logs = (self.logs + [line])[-500:]
        self.send_json({"t": "log", "m": line})

    def toast(self, m, kind="ok"):
        self.send_json({"t": "toast", "m": m, "k": kind})

    def update_status(self):
        """Compara a versão aberta com a mais nova disponível (zip em Downloads ou arquivos da pasta)."""
        now = time.time()
        c = self.__dict__.get("_upd")
        if c and now - c[0] < 15:
            return c[1]
        latest, src = BUILD, ""
        def build_of(txt):
            m = re.search(r'^BUILD = "([^"]+)"', txt, re.M)
            return m.group(1) if m else None
        try:
            here = os.path.join(SYS, "fwramos_adb.py")
            if FROZEN and os.path.isfile(here):
                with open(here, encoding="utf-8", errors="replace") as f:
                    b = build_of(f.read(4000))
                if b and b != BUILD:
                    latest, src = b, "pasta"
            import zipfile
            cands = []
            for d in (os.path.join(os.path.expanduser("~"), "Downloads"), os.path.dirname(BASE)):
                try:
                    cands += [os.path.join(d, f) for f in os.listdir(d)
                              if f.lower().startswith(("fwramos_adb_control", "adb_control")) and f.lower().endswith(".zip")]
                except OSError:
                    pass
            if cands:
                z = max(cands, key=os.path.getmtime)
                with zipfile.ZipFile(z) as zf:
                    n = next((x for x in zf.namelist() if x.endswith("fwramos_adb.py")), None)
                    if n:
                        b = build_of(zf.read(n)[:4000].decode("utf-8", "replace"))
                        if b and b != BUILD:
                            latest, src = b, os.path.basename(z)
        except Exception:
            pass
        # versão publicada na internet (GitHub fwramos/gridbots/adb-control) — conferida a cada 10 min em segundo plano
        gh = self.__dict__.get("_gh")
        if not gh or now - gh[0] > 600:
            self._gh = (now, gh[1] if gh else None)
            threading.Thread(target=self.gh_check, daemon=True).start()
        info = (self.__dict__.get("_gh") or (0, None))[1]
        if info and build_n(info.get("build", "")) > max(build_n(BUILD), build_n(latest) if src else 0):
            latest, src = info["build"], "internet"
        st = {"version": VERSION, "build": BUILD, "latest": latest, "ok": latest == BUILD, "src": src}
        if not st["ok"] and (not c or c[1].get("latest") != latest):
            self.log("Versão nova disponível: %s (aberta: %s) — clique em Atualizar agora" % (latest, BUILD))
            self.toast("Tem versão nova do ADB Control (%s) — clique em Atualizar agora, embaixo do menu" % latest, "warn")
        self._upd = (now, st)
        return st

    def gh_check(self):
        try:
            info = json.loads(gh_get("version.json").decode("utf-8"))
            self._gh = (time.time(), info)
        except Exception:
            pass

    def gh_update(self):
        """Atualiza pela internet: baixa os arquivos novos para a pasta sistema e reabre o programa."""
        try:
            info = json.loads(gh_get("version.json").decode("utf-8"))
            files = info.get("files") or ["fwramos_adb.py", "ui.html"]
            got = {}
            for i, f in enumerate(files):
                self.toast("Baixando atualização… %d/%d" % (i + 1, len(files)), "warn")
                got[f] = gh_get(f)
            compile(got["fwramos_adb.py"], "fwramos_adb.py", "exec")       # arquivo inteiro e sem erro
            if build_n(info.get("build", "")) <= build_n(BUILD):
                self.toast("Você já está na versão mais nova"); return
            for f, b in got.items():
                dst = os.path.join(SYS, os.path.basename(f))
                with open(dst + ".novo", "wb") as fh:
                    fh.write(b)
                os.replace(dst + ".novo", dst)
            self.log("Atualizado pela internet para %s — reabrindo" % info.get("build"))
            self.toast("Atualizado! Reabrindo o ADB Control…")
            exe = os.path.join(BASE, "ADB Control.exe")
            if IS_WIN:
                tgt = ("Start-Process -FilePath '%s' -WorkingDirectory '%s'" % (exe, BASE)) if os.path.isfile(exe) else \
                      ("Start-Process pythonw -ArgumentList '\"%s\"' -WorkingDirectory '%s'" % (os.path.join(SYS, "fwramos_adb.py"), BASE))
                subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", "Start-Sleep -Seconds 3; " + tgt],
                                 creationflags=NO_WINDOW)
            time.sleep(1.2)
            os._exit(0)
        except Exception as e:
            self.log("Atualização pela internet falhou: %s" % e)
            self.toast("Não consegui atualizar pela internet: %s" % e, "err")

    def changed(self):
        self._changed.set()

    def state(self):
        al = self.cfg.get("aliases", {})
        lst = []
        for s, d in self.devs.items():
            if s in self.dups:
                continue
            m = self.mirrors.get(s)
            conns = ["Wi-Fi" if is_wifi(x) else "USB" for x in [s] + self.alts.get(s, [])]
            lst.append({"conns": conns, "alts": self.alts.get(s, []), "ip": d.get("ip", ""),
                        "serial": s, "state": d["state"], "brand": d.get("brand", ""), "model": d.get("model", ""),
                        "android": d.get("android", ""), "battery": d.get("battery"), "alias": al.get(s, ""),
                        "wifi": is_wifi(s), "mirror": m.state if m else "off", "hidden": bool(self.hidden.get(s)),
                        "devmode": self.cfg.get("devmode", {}).get(self.vkey(s), "normal"),
                        "verr": m.err if m else "", "vlevel": self.vlevel(s) if d["state"] == "device" else 0,
                        "size": list(m.size) if m and m.size else d.get("size")})
        uids = {d.get("uid") for d in self.devs.values() if d.get("uid") and d["state"] == "device"}
        for s, k in self.cfg.get("known", {}).items():
            if s in self.devs or (k.get("uid") and k["uid"] in uids):
                continue
            lst.append({"serial": s, "state": "saved", "brand": k.get("brand", ""), "model": k.get("model", ""),
                        "android": k.get("android", ""), "battery": None, "alias": al.get(s, ""), "wifi": is_wifi(s),
                        "mirror": "off", "hidden": bool(self.hidden.get(s)), "size": None, "last": k.get("last", 0)})
        return {"t": "state", "devices": lst, "cfg": self.public_cfg(), "adb": self.adb.path, "build": BUILD,
                "ver": self.update_status(), "res": getattr(self, "res_emu", {}), "pc": getattr(self, "pc_stat", None),
                "proxies": [dict(p.info(), name=self.name(p.serial)) for p in self.proxies.values()],
                "usage": self.usage_list(),
                "pc_ip": self.pc_ip(),
                "culprits": getattr(self, "culprits", []), "kills": len([t for t in getattr(self, "kills", [])
                                                                          if time.time() - t < 600]),
                "panda": getattr(self, "panda_open", False), "reconnecting": self.reconnecting}

    def public_cfg(self):
        keys = ("accent", "acc1", "acc2", "quality", "effects", "autostream", "autohide", "stay_awake", "groups", "macro",
                "ips", "push_dest", "sync", "confirm", "tile", "auto_reconnect", "adb_private", "ignored", "snippets", "library", "emu_auto",
                "proxy")
        return {k: self.cfg.get(k) for k in keys if k in self.cfg}

    def broadcaster(self):
        while self.running:
            self._changed.wait(5)
            self._changed.clear()
            self.send_json(self.state())
            time.sleep(0.15)

    # ---- monitor de aparelhos
    def pc_ip(self):
        if not self.cfg.get("proxy", {}).get("lan", True):
            return "127.0.0.1"
        if getattr(self, "_pcip", None) and time.time() - self._pcip[1] < 60:
            return self._pcip[0]
        try:
            sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sk.connect(("8.8.8.8", 80))
            ip = sk.getsockname()[0]
            sk.close()
        except OSError:
            ip = "127.0.0.1"
        self._pcip = (ip, time.time())
        return ip

    def ip_allowed(self, ip):
        import ipaddress
        try:
            a = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return False
        if a.is_loopback:
            return True
        pc = self.cfg.get("proxy", {})
        if pc.get("allow_lan", True) and a.is_private:
            return True
        for item in re.split(r"[,;\s]+", pc.get("allow_ips", "") or ""):
            if not item:
                continue
            try:
                if a in ipaddress.ip_network(item, strict=False):
                    return True
            except ValueError:
                pass
        return False

    def proxy_restart_all(self, why=""):
        running = [(k, p.serial, p.mode) for k, p in self.proxies.items() if p.state in ("on", "starting")]
        for k, s, mode in running:
            self.proxy_start(s, mode)
        if running and why:
            self.log("Proxies reiniciados (%s)" % why)
            self.toast("Proxies reiniciados com o novo login/senha")

    # ---- consumo de internet dos proxies
    def add_usage(self, key, mode, n):
        with self.usage_lock:
            u = self.cfg.setdefault("usage", {}).setdefault(key, {"wifi": 0, "4g": 0, "days": {}})
            m = "4g" if mode == "4g" else "wifi"
            u[m] = u.get(m, 0) + n
            day = datetime.date.today().isoformat()
            d = u.setdefault("days", {}).setdefault(day, {"wifi": 0, "4g": 0})
            d[m] = d.get(m, 0) + n
            self.usage_dirty = True
        if m == "4g":
            self.check_plan(key)

    def usage_list(self):
        out = []
        names = {}
        for s, d in self.devs.items():
            names.setdefault(d.get("uid") or s, self.name(s))
        for s, k in self.cfg.get("known", {}).items():
            names.setdefault(k.get("uid") or s, self.cfg.get("aliases", {}).get(s) or k.get("model") or s)
        for key in set(self.cfg.get("usage", {})) | set(self.cfg.get("plans", {})):
            out.append(dict(self.usage_summary(key), key=key, name=names.get(key, key),
                            active=key in self.proxies and self.proxies[key].state == "on"))
        return sorted(out, key=lambda x: -x["cycle"])

    def cycle_start(self, day_of_month):
        t = datetime.date.today()
        dom = max(1, min(28, int(day_of_month or 1)))
        if t.day >= dom:
            return t.replace(day=dom)
        prev = (t.replace(day=1) - datetime.timedelta(days=1))
        return prev.replace(day=dom)

    def usage_summary(self, key):
        u = self.cfg.get("usage", {}).get(key, {})
        days = u.get("days", {})
        today = datetime.date.today()
        plan = self.cfg.get("plans", {}).get(key) or {}
        cyc = self.cycle_start(plan.get("day", 1)).isoformat()
        week = (today - datetime.timedelta(days=6)).isoformat()
        def total(pred, m=None):
            return sum((v.get(m, 0) if m else v.get("wifi", 0) + v.get("4g", 0)) for k, v in days.items() if pred(k))
        return {"today": total(lambda k: k == today.isoformat()), "week": total(lambda k: k >= week),
                "cycle4g": total(lambda k: k >= cyc, "4g"), "cycle": total(lambda k: k >= cyc),
                "wifi": u.get("wifi", 0), "4g": u.get("4g", 0), "cycle_from": cyc, "plan": plan,
                "chart": [(today - datetime.timedelta(days=i)).isoformat() for i in range(13, -1, -1)],
                "series": [[days.get((today - datetime.timedelta(days=i)).isoformat(), {}).get(m, 0)
                            for i in range(13, -1, -1)] for m in ("wifi", "4g")]}

    def check_plan(self, key):
        plan = self.cfg.get("plans", {}).get(key)
        if not plan or not plan.get("gb"):
            return
        used = self.usage_summary(key)["cycle4g"]
        limit = float(plan["gb"]) * 1024 ** 3
        pct = used / limit if limit else 0
        warned = self.plan_warned.setdefault(key, set())
        name = self.name(next((p.serial for k, p in self.proxies.items() if k == key), key))
        crossed = [lvl for lvl in (0.8, 0.95) if pct >= lvl and lvl not in warned]
        if crossed and pct < 1:
            warned.update(crossed)
            self.log("⚠ %s: %.0f%% do plano 4G usado (%.2f de %s GB)" % (name, pct * 100, used / 1024 ** 3, plan["gb"]))
            self.toast("%s já usou %.0f%% do plano 4G" % (name, pct * 100), "warn")
        elif crossed:
            warned.update(crossed)
        if pct >= 1 and 1 not in warned:
            warned.add(1)
            self.log("⛔ %s: plano 4G esgotado (%.2f GB)" % (name, used / 1024 ** 3))
            if plan.get("stop", True):
                self.toast("%s chegou ao limite do plano: proxy 4G parado" % name, "err")
                threading.Thread(target=self.proxy_stop, args=(key,), daemon=True).start()
            else:
                self.toast("%s chegou ao limite do plano 4G" % name, "err")

    def usage_saver(self):
        while self.running:
            time.sleep(20)
            if self.usage_dirty:
                with self.usage_lock:
                    self.usage_dirty = False
                    cut = (datetime.date.today() - datetime.timedelta(days=120)).isoformat()
                    for u in self.cfg.get("usage", {}).values():
                        for k in [k for k in u.get("days", {}) if k < cut]:
                            del u["days"][k]
                self.save_cfg()
                self.changed()

    def proxy_opts(self):
        pc = self.cfg.setdefault("proxy", {})
        if not pc.get("user"):
            pc["user"] = "fw" + "".join(random.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(5))
            pc["pass"] = "".join(random.choice("abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(12))
            self.save_cfg()
        return pc

    def proxy_start(self, s, mode):
        d = self.devs.get(s, {})
        key = d.get("uid") or s
        if mode == "4g":                       # 4G precisa do cabo: usa a conexão USB do mesmo celular
            usb = [x for x, dd in self.devs.items() if (dd.get("uid") or x) == key and not is_wifi(x)
                   and dd.get("state") == "device"]
            if usb:
                s = usb[0]
        old = self.proxies.pop(key, None)
        if old:
            old.close(restore=False)
        delay = 2 if old else 0
        opts = dict(self.proxy_opts())
        ports = self.cfg.setdefault("proxy_ports", {})
        if key not in ports:
            used = set(ports.values())
            p = int(opts.get("base", 21000))
            while p in used:
                p += 1
            ports[key] = p
        on = self.cfg.setdefault("proxy_on", {})
        on[key] = mode
        self.save_cfg()
        self.proxies[key] = ProxyRun(self, s, key, mode, ports[key], opts, delay)
        self.changed()

    def proxy_stop(self, key):
        p = self.proxies.pop(key, None)
        if p:
            threading.Thread(target=p.close, daemon=True).start()
        self.cfg.setdefault("proxy_on", {}).pop(key, None)
        self.save_cfg()
        self.changed()

    def proxy_watch(self):
        """Religa sozinho o proxy de quem caiu e voltou."""
        while self.running:
            time.sleep(8)
            for key, mode in list(self.cfg.get("proxy_on", {}).items()):
                p = self.proxies.get(key)
                if p and p.state in ("on", "starting"):
                    continue
                if p and time.time() - getattr(p, "t_end", time.time()) < 15:
                    continue
                s = next((x for x, d in self.devs.items() if (d.get("uid") or x) == key and d.get("state") == "device"
                          and x not in self.dups), None)
                if s:
                    self.proxy_start(s, mode)

    def compute_dups(self):
        """Mesmo celular conectado por USB e Wi-Fi: mostra um só (o preferido) e esconde o outro."""
        groups = {}
        for s, d in self.devs.items():
            if d.get("state") == "device" and d.get("uid"):
                groups.setdefault(d["uid"], []).append(s)
        dups, alts = set(), {}
        pref = self.cfg.get("prefer", {})
        for uid, ss in groups.items():
            if len(ss) < 2:
                continue
            want_wifi = pref.get(uid) == "wifi"
            ss.sort(key=lambda x: (is_wifi(x) != want_wifi, x))
            main = ss[0]
            alts[main] = ss[1:]
            dups.update(ss[1:])
        if dups != getattr(self, "dups", set()):
            self.dups = dups
            self.changed()
        self.alts = alts

    def adb_culprits(self):
        """Lista programas que usam outro adb (eles derrubam o nosso servidor)."""
        if not IS_WIN:
            return []
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.Name -match "
              "'^(adb|touping|bridge|dnplayer|LdVBoxHeadless|MuMuPlayer|MuMuVMMHeadless|NemuPlayer|HD-Player|Nox|NoxVMHandle|"
              "MEmu|scrcpy|studio64|qemu-system-x86_64|vysor)' } | ForEach-Object { "
              "$p = Get-CimInstance Win32_Process -Filter (\"ProcessId=\" + $_.ParentProcessId) -ErrorAction SilentlyContinue; "
              "$_.Name + '|' + $_.ExecutablePath + '|' + $(if($p){$p.Name}else{''}) }")
        try:
            out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=20,
                                 creationflags=NO_WINDOW).stdout.decode("utf-8", "ignore")
        except Exception:
            return []
        mine = os.path.normcase(os.path.abspath(self.adb.path))
        res = []
        for line in out.splitlines():
            parts = line.strip().split("|")
            if len(parts) < 2 or not parts[0]:
                continue
            name, path = parts[0], parts[1]
            parent = parts[2] if len(parts) > 2 else ""
            if name.lower() == "adb.exe" and path and os.path.normcase(os.path.abspath(path)) == mine:
                continue
            if name.lower() == "adb.exe":
                res.append("adb de outro programa: %s%s" % (path or "?", (" (aberto por %s)" % parent) if parent else ""))
            else:
                res.append(name)
        return sorted(set(res))

    def server_killed(self):
        now = time.time()
        self.kills = [t for t in getattr(self, "kills", []) if now - t < 600] + [now]
        self.log("⚠ O servidor ADB foi derrubado (todos caíram juntos). %d vez(es) nos últimos 10 min." % len(self.kills))
        cul = self.adb_culprits()
        self.culprits = cul
        for c in cul:
            self.log("   possível causa: %s" % c)
        if cul and not self.cfg.get("adb_private"):
            self.toast("Outro programa está derrubando o ADB: %s. Feche-o ou ative 'Porta exclusiva' em Ajustes." % cul[0], "warn")
        elif len(self.kills) >= 3 and not self.cfg.get("adb_private"):
            self.toast("O ADB caiu %d vezes. Ative 'Porta exclusiva do ADB' em Ajustes." % len(self.kills), "warn")
        self.changed()

    def monitor(self):
        last_bat = 0
        while self.running:
            try:
                rc, lst = self.adb.run(["devices", "-l"], timeout=10)
                ign = set(self.cfg.get("ignored", []))
                new = {d["serial"]: d for d in parse_devices(lst) if d["serial"] not in ign}
                was_on = [s for s, d in self.devs.items() if d["state"] == "device"]
                now_on = [s for s, d in new.items() if d["state"] == "device"]
                if ("daemon not running" in lst or "daemon started" in lst) and self.devs:
                    threading.Thread(target=self.server_killed, daemon=True).start()
                elif len(was_on) >= 2 and not now_on and not self.reconnecting:
                    threading.Thread(target=self.server_killed, daemon=True).start()
                refresh_bat = time.time() - last_bat > 30
                for s, d in new.items():
                    old = self.devs.get(s)
                    if d["state"] == "device":
                        if not old or not old.get("model") or old.get("state") != "device":
                            d.update(parse_info(self.adb.sh(s, 'echo "B=$(getprop ro.product.brand)"; '
                                                               'echo "M=$(getprop ro.product.model)"; '
                                                               'echo "A=$(getprop ro.build.version.release)"; '
                                                               'echo "L=$(dumpsys battery | grep level)"; '
                                                               'echo "U=$(getprop ro.serialno)"; '
                                                               'echo "I=$(ip -f inet addr show wlan0 2>/dev/null | grep -m1 inet)"; '
                                                               'wm size', 15)))
                            self.tag_emulator(s, d)
                            self.remember_dev(s, d)
                            self.log("Conectado: %s" % (self.cfg.get("aliases", {}).get(s) or d.get("model") or s))
                            threading.Thread(target=self.ensure_rot, args=(s,), daemon=True).start()
                            if self.cfg.get("autohide") and not s.startswith("emulator-"):
                                self.hidden[s] = True
                        else:
                            for k in ("brand", "model", "android", "battery", "size", "uid", "ip"):
                                d[k] = old.get(k)
                            if s.startswith("emulator-") and not str(d.get("uid") or "").startswith("emu:"):
                                self.tag_emulator(s, d)
                            if refresh_bat:
                                m = re.search(r"(\d+)", self.adb.sh(s, "dumpsys battery | grep level", 8))
                                if m:
                                    d["battery"] = int(m.group(1))
                for s in set(self.devs) - set(new):
                    self.log("Desconectado: %s" % self.name(s))
                if refresh_bat:
                    last_bat = time.time()
                prev = json.dumps(sorted((k, v.get("state"), v.get("battery")) for k, v in self.devs.items()))
                self.devs = new
                self.compute_dups()
                # espelhos
                for s, d in new.items():
                    m = self.mirrors.get(s)
                    if s in self.dups:
                        if m:
                            self.mirrors.pop(s).close()
                        continue
                    if d["state"] == "device" and self.cfg.get("autostream", True):
                        if not m and not self.emu_ready(s):
                            continue                      # emulador ainda ligando: espera o Android terminar
                        if m and m.state == "error" and m.ended and not getattr(m, "counted", False):
                            m.counted = True
                            self.fails[s] = self.fails.get(s, 0) + (0 if m.packets > 5 else 1)
                        wait = min(90, 6 * 2 ** max(0, self.fails.get(s, 0) - 3))
                        if not m or (m.state in ("off", "error") and m.ended and time.time() - m.ended > wait):
                            self.mirrors[s] = Mirror(self, s)
                for s in list(self.mirrors):
                    if s not in new or new[s]["state"] != "device":
                        self.mirrors.pop(s).close()
                now = json.dumps(sorted((k, v.get("state"), v.get("battery")) for k, v in self.devs.items()))
                if now != prev:
                    self.changed()
                if self.cfg.get("auto_reconnect", True) and time.time() - self.last_auto > 10 and not self.reconnecting:
                    self.last_auto = time.time()
                    threading.Thread(target=self.auto_reconnect, daemon=True).start()
            except Exception as e:
                self.log("monitor: %s" % e)
            time.sleep(2)

    # ---- aparelhos salvos e reconexão
    def remember_dev(self, s, d):
        known = self.cfg.setdefault("known", {})
        k = known.get(s, {})
        new = {"uid": d.get("uid", ""), "brand": d.get("brand", ""), "model": d.get("model", ""),
               "android": d.get("android", ""), "ip": d.get("ip") or k.get("ip", ""), "last": int(time.time())}
        if {x: k.get(x) for x in ("uid", "model", "ip")} != {x: new[x] for x in ("uid", "model", "ip")} \
                or time.time() - k.get("last", 0) > 3600:
            known[s] = new
            self.save_cfg()
        else:
            k["last"] = int(time.time())

    def missing(self):
        """Aparelhos salvos que não estão online agora."""
        online = {s for s, d in self.devs.items() if d["state"] == "device"}
        uids = {d.get("uid") for s, d in self.devs.items() if s in online and d.get("uid")}
        return {s: k for s, k in self.cfg.get("known", {}).items()
                if s not in online and not (k.get("uid") and k["uid"] in uids)}

    def wifi_targets(self, miss):
        addrs = set()
        for s, k in miss.items():
            if is_wifi(s) and re.match(r"^\d+\.\d+\.\d+\.\d+:\d+$", s):
                addrs.add(s)
            elif k.get("ip"):
                addrs.add(k["ip"] + ":5555")      # funciona se o Wi-Fi ADB já foi ativado nele
        online = {s for s, d in self.devs.items() if d["state"] == "device"}
        return sorted(a for a in addrs if a not in online)

    def connect_many(self, addrs, timeout=8):
        ok = []

        def c(a):
            o = self.adb.run(["connect", a], timeout=timeout)[1]
            if "connected" in o and "cannot" not in o and "failed" not in o:
                ok.append(a)
        ths = [threading.Thread(target=c, args=(a,), daemon=True) for a in addrs]
        for t in ths:
            t.start()
        for t in ths:
            t.join(timeout + 2)
        return ok

    def auto_reconnect(self):
        """Silencioso: a cada ~10 s tenta trazer de volta quem caiu (Wi-Fi e USB offline)."""
        if not self.reconn_lock.acquire(blocking=False):
            return
        try:
            if any(d["state"] == "offline" for d in self.devs.values()):
                self.adb.run(["reconnect", "offline"], timeout=10)
            now = time.time()
            addrs = []
            for a in self.wifi_targets(self.missing()):
                n = self.last_try.get(a, (0, 0))[1]
                if now - self.last_try.get(a, (0, 0))[0] > min(120, 15 * (n + 1)):   # espera cresce até 2 min
                    addrs.append(a)
                    self.last_try[a] = (now, n + 1)
            for a in self.connect_many(addrs, 5):
                self.last_try.pop(a, None)
                self.log("Reconectado automaticamente: %s" % a)
        finally:
            self.reconn_lock.release()

    def reconnect_all(self):
        with self.reconn_lock:
            self.reconnecting = True
            self.changed()
            try:
                before = len(self.missing())
                self.log("Reconectando… (%d aparelho(s) fora)" % before)
                # 1) servidor ADB vivo?
                rc, out = self.adb.run(["devices"], timeout=10)
                if rc != 0 or "daemon" in out.lower() and "started" not in out.lower():
                    self.log("Servidor ADB parado — iniciando")
                    self.adb.run(["start-server"], timeout=20)
                # 2) USB travado/offline
                self.adb.run(["reconnect", "offline"], timeout=15)
                # 3) Wi-Fi salvos
                self.last_try.clear()
                for a in self.connect_many(self.wifi_targets(self.missing())):
                    self.log("Wi-Fi reconectado: %s" % a)
                time.sleep(3)
                self.devs = {d["serial"]: dict(self.devs.get(d["serial"], {}), **d)
                             for d in parse_devices(self.adb.run(["devices", "-l"], timeout=10)[1])}
                # 4) só reinicia o servidor ADB se NENHUM aparelho estiver online (senão derrubaria todos)
                online_now = [d for d in self.devs.values() if d.get("state") == "device"]
                if any(not is_wifi(s) for s in self.missing()) and not online_now:
                    self.log("Reiniciando o servidor ADB para recuperar os aparelhos USB…")
                    for m in list(self.mirrors.values()):
                        m.close()
                    self.mirrors.clear()
                    self.adb.run(["kill-server"], timeout=10)
                    time.sleep(1)
                    self.adb.run(["start-server"], timeout=25)
                    time.sleep(2)
                    self.connect_many(self.wifi_targets(self.missing()))
                    time.sleep(3)
                    self.devs = {d["serial"]: dict(self.devs.get(d["serial"], {}), **d)
                                 for d in parse_devices(self.adb.run(["devices", "-l"], timeout=10)[1])}
                elif any(not is_wifi(s) for s in self.missing()):
                    for s in [x for x in self.missing() if not is_wifi(x)]:
                        self.adb.run(["reconnect"], s, 8)      # tenta só aquele aparelho
                    time.sleep(2)
                left = self.missing()
                back = max(0, before - len(left))
                if left:
                    names = ", ".join(self.cfg.get("aliases", {}).get(s) or k.get("model") or s
                                      for s, k in list(left.items())[:4])
                    self.log("Não voltaram: %s. Confira cabo/Wi-Fi e se o celular está ligado e desbloqueado." % names)
                    self.toast("%d reconectado(s) • %d ainda fora" % (back, len(left)), "warn")
                else:
                    self.toast("Todos os aparelhos reconectados ✓")
            finally:
                self.reconnecting = False
                self.changed()

    def restart_mirrors(self, serials=None):
        for s in list(serials or self.mirrors):
            m = self.mirrors.pop(s, None)
            if m:
                m.close()
            if self.devs.get(s, {}).get("state") == "device":
                self.mirrors[s] = Mirror(self, s)
        self.changed()

    def stop_all(self):
        self.running = False
        for p in list(self.proxies.values()):
            p.close()
        for m in list(self.mirrors.values()):
            m.close()

    def check_panda(self):
        if not IS_WIN:
            return
        try:
            out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq touping.exe"], capture_output=True, timeout=10,
                                 creationflags=NO_WINDOW).stdout.decode("latin-1", "ignore").lower()
            self.panda_open = "touping.exe" in out
            if self.panda_open:
                self.toast("O Panda está aberto: feche ele para não derrubar as conexões", "warn")
                self.changed()
        except Exception:
            pass

    # ---- execução em paralelo
    def each(self, serials, fn, label=None):
        serials = [s for s in serials if self.devs.get(s, {}).get("state") == "device" and s not in self.dups]
        if not serials:
            self.toast("Nenhum aparelho online selecionado", "warn")
            return

        def worker():
            ths = [threading.Thread(target=self._safe, args=(fn, s), daemon=True) for s in serials]
            for t in ths:
                t.start()
            for t in ths:
                t.join()
            if label:
                self.log("%s: concluído em %d aparelho(s)" % (label, len(serials)))
                self.toast("%s • %d aparelho(s)" % (label, len(serials)))
        threading.Thread(target=worker, daemon=True).start()

    def _safe(self, fn, s):
        try:
            fn(s)
        except Exception as e:
            self.log("[%s] erro: %s" % (self.name(s), e))

    # ---- ações básicas (com espelho quando possível, adb como reserva)
    def mirror_ok(self, s):
        m = self.mirrors.get(s)
        return m if m and m.state == "on" and m.csock else None

    def dev_size(self, s):
        m = self.mirrors.get(s)
        if m and m.size:
            return m.size
        sz = self.devs.get(s, {}).get("size") or [1080, 2400]
        return tuple(sz)

    def touch(self, s, action, xr, yr):
        xr, yr = min(max(xr, 0.0), 1.0), min(max(yr, 0.0), 1.0)
        m = self.mirror_ok(s)
        if m and m.size:
            w, h = m.size
            m.send(Msg.touch(action, xr * w, yr * h, w, h))
            return
        w, h = self.dev_size(s)
        x, y = int(xr * w), int(yr * h)
        if action == 0:
            self.down[s] = (x, y, time.time())
        elif action == 1 and s in self.down:
            x0, y0, t0 = self.down.pop(s)
            dur = int(max(60, (time.time() - t0) * 1000))
            if abs(x - x0) < 15 and abs(y - y0) < 15 and dur < 500:
                self.adb.sh(s, "input tap %d %d" % (x, y))
            else:
                self.adb.sh(s, "input swipe %d %d %d %d %d" % (x0, y0, x, y, dur))

    def tap(self, s, xr, yr, hold=0):
        m = self.mirror_ok(s)
        if m and m.size:
            self.touch(s, 0, xr, yr)
            time.sleep(max(0.03, hold / 1000.0))
            self.touch(s, 1, xr, yr)
        else:
            w, h = self.dev_size(s)
            x, y = int(xr * w), int(yr * h)
            self.adb.sh(s, ("input swipe %d %d %d %d %d" % (x, y, x, y, hold)) if hold else "input tap %d %d" % (x, y))

    def swipe(self, s, x1, y1, x2, y2, ms=300):
        m = self.mirror_ok(s)
        if m and m.size:
            steps = max(5, int(ms / 16))
            self.touch(s, 0, x1, y1)
            for i in range(1, steps + 1):
                t = i / steps
                time.sleep(ms / 1000.0 / steps)
                self.touch(s, 2, x1 + (x2 - x1) * t, y1 + (y2 - y1) * t)
            self.touch(s, 1, x2, y2)
        else:
            w, h = self.dev_size(s)
            self.adb.sh(s, "input swipe %d %d %d %d %d" % (x1 * w, y1 * h, x2 * w, y2 * h, ms))

    def key(self, s, code, meta=0):
        m = self.mirror_ok(s)
        if m:
            m.send(Msg.key(0, code, meta))
            m.send(Msg.key(1, code, meta))
        elif meta & 0x1000:
            self.adb.sh(s, "input keycombination 113 %d || input keyevent %d" % (code, code))
        else:
            self.adb.sh(s, "input keyevent %d" % code)

    def type_text(self, s, text):
        """digitação ao vivo pelo teclado do PC"""
        m = self.mirror_ok(s)
        if m:
            if all(32 <= ord(c) < 127 for c in text):
                m.send(Msg.inject_text(text))   # digita como teclado (não mexe na área de transferência)
            else:
                m.send(Msg.paste(text))         # acentos/emoji: cola
        else:
            self.adb.sh(s, "input text %s" % sq(text.replace(" ", "%s")))

    def text(self, s, text):
        m = self.mirror_ok(s)
        if m:
            m.send(Msg.paste(text))          # cola (aceita acentos e emoji)
        else:
            self.adb.sh(s, "input text %s" % sq(text.replace(" ", "%s")))

    def set_hidden(self, s, hide):
        if s.startswith("emulator-") and hide:
            return                                 # emulador não tem tela física: apagar só deixa o vídeo preto
        self.hidden[s] = hide
        m = self.mirror_ok(s)
        if m:
            m.send(Msg.power(not hide))
        elif hide:
            self.log("[%s] para ocultar a tela o espelho precisa estar ativo" % self.name(s))
        self.changed()

    def scroll(self, s, xr, yr, v):
        m = self.mirror_ok(s)
        if m and m.size:
            w, h = m.size
            m.send(Msg.scroll(xr * w, yr * h, w, h, v))
        else:
            self.swipe(s, 0.5, 0.6 if v < 0 else 0.4, 0.5, 0.4 if v < 0 else 0.6, 150)

    def screenshot(self, s):
        _, data = self.adb.run(["exec-out", "screencap", "-p"], s, 20, binary=True)
        if data[:4] != b"\x89PNG":
            self.log("[%s] falha no print" % self.name(s))
            return
        p = os.path.join(OUT, "prints", "%s_%s.png" % (safe(self.name(s)), stamp()))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        self.log("[%s] print salvo: %s" % (self.name(s), p))

    # ---- macros
    def macro(self, serials, script, loops, stagger):
        self.macro_stop.clear()
        lines = script.splitlines()
        keymap = {"HOME": 3, "VOLTAR": 4, "BACK": 4, "RECENTES": 187, "POWER": 26, "VOL+": 24, "VOL-": 25,
                  "ENTER": 66, "APAGAR": 67, "ACORDAR": 224, "DORMIR": 223, "MENU": 82, "PLAY": 85}

        def wait(sec):
            end = time.time() + sec
            while not self.macro_stop.is_set() and time.time() < end:
                time.sleep(min(0.1, max(0, end - time.time())))

        def xy(s, a, b):
            a, b = float(a), float(b)
            if a <= 1 and b <= 1:
                return a, b
            w, h = self.dev_size(s)
            return a / w, b / h

        def run(s):
            if stagger:
                wait(random.uniform(0, 1.5))
            for n in range(loops):
                for raw in lines:
                    if self.macro_stop.is_set():
                        return
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    cmd, _, rest = line.partition(" ")
                    cmd, rest = cmd.lower(), rest.strip()
                    a = rest.split()
                    try:
                        if cmd == "tap":
                            self.tap(s, *xy(s, a[0], a[1]))
                        elif cmd == "hold":
                            self.tap(s, *xy(s, a[0], a[1]), hold=int(a[2]) if len(a) > 2 else 800)
                        elif cmd == "swipe":
                            x1, y1 = xy(s, a[0], a[1])
                            x2, y2 = xy(s, a[2], a[3])
                            self.swipe(s, x1, y1, x2, y2, int(a[4]) if len(a) > 4 else 300)
                        elif cmd == "key":
                            k = a[0].upper()
                            self.key(s, keymap[k] if k in keymap else int(k))
                        elif cmd == "text":
                            self.text(s, rest)
                        elif cmd == "wait":
                            wait(float(a[0]))
                        elif cmd == "rand":
                            wait(random.uniform(float(a[0]), float(a[1])))
                        elif cmd == "open":
                            self.adb.sh(s, "am start -a android.intent.action.VIEW -d %s" % sq(rest))
                        elif cmd == "app":
                            self.adb.sh(s, "monkey -p %s -c android.intent.category.LAUNCHER 1" % a[0])
                        elif cmd == "stop":
                            self.adb.sh(s, "am force-stop %s" % a[0])
                        elif cmd == "shell":
                            o = self.adb.sh(s, rest, 60)
                            if o:
                                self.log("[%s] %s" % (self.name(s), o[:300]))
                        elif cmd == "print":
                            self.screenshot(s)
                        elif cmd == "hide":
                            self.set_hidden(s, True)
                        elif cmd == "show":
                            self.set_hidden(s, False)
                        else:
                            self.log("[%s] comando desconhecido: %s" % (self.name(s), line))
                    except (IndexError, ValueError, KeyError):
                        self.log("[%s] linha inválida: %s" % (self.name(s), line))
                if loops > 1:
                    self.send_json({"t": "macro", "s": s, "n": n + 1, "of": loops})
        self.each(serials, run, "Macro")

    # ---- comandos vindos da interface
    def handle(self, m):
        t = m.get("t")
        tg = m.get("targets") or []
        if t == "hello":
            self.send_json(self.state())
            for line in self.logs[-80:]:
                self.send_json({"t": "log", "m": line})
            for s, mi in list(self.mirrors.items()):
                if mi.state == "on":
                    if mi.size:
                        self.send_json({"t": "size", "s": s, "w": mi.size[0], "h": mi.size[1]})
                    if mi.config:                 # reenvia a configuração do vídeo para a interface nova
                        sb = s.encode()
                        self.send_video(bytes([1, len(sb)]) + sb + bytes([1]) + struct.pack(">Q", 0) + mi.config)
                    mi.send(Msg.simple(17))       # pede novo quadro-chave
            threading.Thread(target=self.check_panda, daemon=True).start()
        elif t == "touch":
            for s in tg:
                self.touch(s, m["a"], m["x"], m["y"])
        elif t == "scroll":
            for s in tg:
                self.scroll(s, m["x"], m["y"], m["v"])
        elif t == "key":
            self.each(tg, lambda s: self.key(s, int(m["code"]), int(m.get("meta") or 0)))
        elif t == "type":
            txt = m.get("text", "")
            for s in tg:
                if txt and self.devs.get(s, {}).get("state") == "device":
                    try:
                        self.type_text(s, txt)
                    except Exception as e:
                        self.log("[%s] digitar: %s" % (self.name(s), e))
        elif t == "text":
            txt = m.get("text", "")
            enter = m.get("enter")
            self.each(tg, lambda s: (self.text(s, txt), enter and (time.sleep(0.15), self.key(s, 66))), "Texto")
        elif t == "proxy_start":
            mode = m.get("mode", "wifi")
            if m.get("opts"):
                o = dict(m["opts"])
                for k in ("user", "pass"):
                    if not o.get(k):
                        o.pop(k, None)
                self.proxy_opts().update(o)
                self.save_cfg()
            ok = [s for s in tg if self.devs.get(s, {}).get("state") == "device"]
            if mode == "4g":
                bad = [s for s in ok if is_wifi(s) and not any(
                    (d.get("uid") or x) == (self.devs[s].get("uid") or s) and not is_wifi(x) for x, d in self.devs.items())]
                for s in bad:
                    self.toast("%s está só no Wi-Fi: para 4G conecte o cabo USB" % self.name(s), "warn")
                ok = [s for s in ok if s not in bad]
            for s in ok:
                self.proxy_start(s, mode)
            if ok:
                self.toast("Gerando proxy %s em %d aparelho(s)…" % ("4G" if mode == "4g" else "Wi-Fi", len(ok)))
        elif t == "proxy_stop":
            keys = m.get("keys")
            if keys is None:
                keys = [(self.devs.get(s, {}).get("uid") or s) for s in tg]
            for k in keys:
                self.proxy_stop(k)
            self.toast("Proxy parado")
        elif t == "plan":
            plans = self.cfg.setdefault("plans", {})
            if m.get("gb"):
                plans[m["key"]] = {"gb": float(m["gb"]), "day": int(m.get("day") or 1), "stop": bool(m.get("stop", True))}
            else:
                plans.pop(m["key"], None)
            self.plan_warned.pop(m["key"], None)
            self.save_cfg()
            self.toast("Plano salvo")
            self.changed()
        elif t == "usage_reset":
            with self.usage_lock:
                self.cfg.setdefault("usage", {}).pop(m["key"], None)
            self.plan_warned.pop(m["key"], None)
            self.save_cfg()
            self.toast("Contador zerado")
            self.changed()
        elif t == "proxy_test":
            p = self.proxies.get(m.get("key"))
            if p and p.state == "on":
                p.ip4 = p.ip6 = "testando…"
                self.changed()
                threading.Thread(target=p.test_ip, daemon=True).start()
        elif t == "proxy_newpass":
            pc = self.cfg.setdefault("proxy", {})
            pc["user"] = pc["pass"] = ""
            self.proxy_opts()
            self.save_cfg()
            self.proxy_restart_all("novo login/senha")
            self.changed()
        elif t == "clip":
            # textos salvos: {serial: texto} (cada aparelho pode receber um texto diferente)
            items = m.get("items") or {}
            only_copy = bool(m.get("copy_only"))
            enter = bool(m.get("enter"))
            gap = float(m.get("gap") or 0)
            order = list(items)

            def put(s):
                if gap:
                    time.sleep(gap * order.index(s))
                txt = items.get(s, "")
                mi = self.mirror_ok(s)
                if mi:
                    mi.send(Msg.paste(txt, not only_copy))
                elif only_copy:
                    self.log("[%s] para copiar sem colar o vídeo precisa estar ativo" % self.name(s))
                    return
                else:
                    if any(ord(c) > 127 for c in txt):
                        self.log("[%s] sem vídeo ativo: acentos/emoji podem não sair" % self.name(s))
                    self.adb.sh(s, "input text %s" % sq(txt.replace(" ", "%s").replace("\n", " ")))
                if enter and not only_copy:
                    time.sleep(0.25)
                    self.key(s, 66)
            self.each(order, put, "Copiado" if only_copy else "Colado")
        elif t == "hide":
            for s in tg:
                self.set_hidden(s, bool(m.get("on")))
            self.toast(("Telas ocultadas" if m.get("on") else "Telas visíveis") + " • %d aparelho(s)" % len(tg))
        elif t == "panel":
            for s in tg:
                mi = self.mirror_ok(s)
                if mi:
                    mi.send(Msg.simple({"notif": 5, "settings": 6, "close": 7, "rotate": 11}[m["p"]]))
        elif t == "reset_video":
            mi = self.mirror_ok(m.get("s"))
            if mi:
                mi.send(Msg.simple(17))
        elif t == "vfail":
            s = m.get("s")
            mi = self.mirrors.get(s)
            if mi and mi.state == "on" and not getattr(mi, "vfailed", False):
                mi.vfailed = True
                lvl = self.vlevel(s)
                if lvl < 3:
                    self.set_vlevel(s, lvl + 1, "a imagem não decodificou no PC")
        elif t == "vlevel":
            self.set_vlevel(m["s"], int(m.get("lvl", 0)), "")
            self.toast("Modo de vídeo %s" % ("normal" if not m.get("lvl") else "compatível %d" % m["lvl"]))
        elif t == "restream":
            self.restart_mirrors(tg or None)
        elif t == "url":
            u = m.get("url", "")
            self.each(tg, lambda s: self.adb.sh(s, "am start -a android.intent.action.VIEW -d %s" % sq(u)), "Abrir link")
        elif t == "shell":
            cmd = m.get("cmd", "")
            self.each(tg, lambda s: self.send_json({"t": "out", "s": s, "n": self.name(s),
                                                    "o": self.adb.sh(s, cmd, 90)}), "Comando")
        elif t == "adbraw":
            try:
                args = shlex.split(m.get("cmd", ""))
            except ValueError as e:
                self.toast("Comando inválido: %s" % e, "err")
                return
            if args and args[0].lower() in ("adb", "adb.exe"):
                args = args[1:]
            self.each(tg, lambda s: self.send_json({"t": "out", "s": s, "n": self.name(s),
                                                    "o": self.adb.run(args, s, 180)[1]}), "ADB")
        elif t == "preset":
            cmd = {"farm": FARM, "farm_off": FARM_OFF, "turbo": TURBO, "lite": LITE,
                   "bright_low": "settings put system screen_brightness_mode 0; settings put system screen_brightness 5",
                   "bright_auto": "settings put system screen_brightness_mode 1",
                   "mute": "media volume --stream 3 --set 0 2>/dev/null; cmd media_session volume --stream 3 --set 0",
                   "wifi_on": "svc wifi enable", "wifi_off": "svc wifi disable",
                   "data_on": "svc data enable", "data_off": "svc data disable"}[m["p"]]
            self.each(tg, lambda s: self.adb.sh(s, cmd, 60), m.get("label") or "Ajuste")
        elif t == "reboot":
            mode = m.get("mode", "")
            self.each(tg, lambda s: self.adb.run(["reboot"] + ([mode] if mode else []), s, 20), "Reiniciar")
        elif t == "screenshot":
            self.each(tg, self.screenshot, "Prints")
        elif t == "identify":
            def blink(s):
                for _ in range(3):
                    self.set_hidden(s, True)
                    time.sleep(0.35)
                    self.set_hidden(s, False)
                    time.sleep(0.35)
            self.each(tg, blink)
        elif t == "install":
            files = [f for f in m.get("files", []) if os.path.isfile(f)]
            if files and m.get("save", True):
                def save_then_install():
                    paths = []
                    for f in files:
                        try:
                            e = self.lib_add(f, os.path.basename(f))
                            e["used"] = int(time.time())
                            paths.append(os.path.join(LIBRARY, e["file"]))
                        except Exception as ex:
                            self.log("Biblioteca: não consegui salvar %s (%s)" % (os.path.basename(f), ex))
                            paths.append(f)
                    self.save_cfg()
                    if tg:
                        self.run_job("install", paths, tg)
                    for f in files:
                        if os.path.abspath(f).startswith(os.path.abspath(UPLOADS)):
                            shutil.rmtree(os.path.dirname(f), ignore_errors=True)
                threading.Thread(target=save_then_install, daemon=True).start()
            elif files:
                self.run_job("install", files, tg)
        elif t == "lib_install":
            x, path = self.lib_get(m.get("id"))
            if not path:
                self.toast("Esse APK não está mais na biblioteca", "err")
            else:
                x["used"] = int(time.time())
                self.save_cfg()
                self.changed()
                self.run_job("install", [path], tg)
        elif t == "lib_del":
            x, path = self.lib_get(m.get("id"))
            if x:
                for f in (x.get("file"), x.get("icon")):
                    if f:
                        try:
                            os.remove(os.path.join(LIBRARY, f))
                        except OSError:
                            pass
                self.cfg["library"] = [y for y in self.cfg.get("library", []) if y["id"] != x["id"]]
                self.save_cfg()
                self.toast("%s removido da biblioteca" % x["name"])
                self.changed()
        elif t == "lib_rename":
            x, _ = self.lib_get(m.get("id"))
            if x and m.get("name"):
                x["name"] = m["name"]
                self.save_cfg()
                self.changed()
        elif t == "push":
            files = [f for f in m.get("files", []) if os.path.isfile(f)]
            dest = m.get("dest") or "/sdcard/Download/"
            self.cfg["push_dest"] = dest
            if files:
                self.run_job("push", files, tg, dest)
        elif t == "pull":
            src = m.get("src", "")

            def pull(s):
                d = os.path.join(OUT, "copias", safe(self.name(s)))
                os.makedirs(d, exist_ok=True)
                o = self.adb.run(["pull", src, d], s, 3600)[1]
                self.log("[%s] %s" % (self.name(s), o.splitlines()[-1] if o else "ok"))
            self.each(tg, pull, "Cópia")
        elif t == "ls":
            s = tg[0] if tg else None
            if s:
                self.send_json({"t": "ls", "o": self.adb.sh(s, "ls -la %s" % sq(m.get("path", "/sdcard/")))})
        elif t == "pkgs":
            s = tg[0] if tg else None
            mode = m.get("mode", "mine")
            mine = self.cfg.get("my_apps", {})
            if s:
                o = self.adb.sh(s, "pm list packages -f", 40)
                allp = {}
                for l in o.splitlines():
                    if l.startswith("package:") and "=" in l:
                        path, pk = l[8:].strip().rsplit("=", 1)
                        allp[pk] = path
                if mode == "mine":
                    lst = sorted(p for p in mine if p in allp)
                    missing = sorted(p for p in mine if p not in allp)
                elif mode == "user":       # instalados pelo usuário = ficam em /data/app
                    lst = sorted(p for p, path in allp.items() if path.startswith("/data/app/"))
                    missing = []
                else:
                    lst, missing = sorted(allp), []
                self.send_json({"t": "pkgs", "list": lst, "missing": missing, "mode": mode,
                                "mine": sorted(mine)})
        elif t == "mine":
            mine = self.cfg.setdefault("my_apps", {})
            for p in m.get("pkgs", []):
                if m.get("add"):
                    mine.setdefault(p, {"ts": int(time.time())})
                else:
                    mine.pop(p, None)
            self.save_cfg()
            self.toast("Lista 'Instalados pelo programa' atualizada")
        elif t == "pkg":
            act, pkgs = m["a"], m.get("pkgs", [])

            def do(s):
                for p in pkgs:
                    if act == "open":
                        mi = self.mirror_ok(s)
                        if mi:
                            mi.send(Msg.start_app(p))
                        else:
                            self.adb.sh(s, "monkey -p %s -c android.intent.category.LAUNCHER 1" % p)
                    elif act == "stop":
                        self.adb.sh(s, "am force-stop %s" % p)
                    elif act == "clear":
                        self.adb.sh(s, "pm clear %s" % p)
                    elif act == "uninstall":
                        self.adb.run(["uninstall", p], s, 90)
                    elif act == "disable":
                        self.adb.sh(s, "pm disable-user --user 0 %s" % p)
                    elif act == "enable":
                        self.adb.sh(s, "pm enable %s" % p)
                    elif act == "pull":
                        paths = [l[8:].strip() for l in self.adb.sh(s, "pm path %s" % p).splitlines()
                                 if l.startswith("package:")]
                        d = os.path.join(OUT, "apks", safe(self.name(s)))
                        os.makedirs(d, exist_ok=True)
                        for i, rp in enumerate(paths):
                            self.adb.run(["pull", rp, os.path.join(d, p + (".apk" if i == 0 else "_%d.apk" % i))], s, 300)
            self.each(tg, do, {"open": "Abrir", "stop": "Parar", "clear": "Limpar dados", "uninstall": "Desinstalar",
                               "disable": "Desativar", "enable": "Reativar", "pull": "Exportar APK"}[act])
        elif t == "wifi_enable":
            def en(s):
                if is_wifi(s):
                    return
                mm = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", self.adb.sh(s, "ip -f inet addr show wlan0"))
                if not mm:
                    self.log("[%s] Wi-Fi desligado ou sem IP" % self.name(s))
                    return
                ip = mm.group(1) + ":5555"
                self.adb.run(["tcpip", "5555"], s, 15)
                time.sleep(2.5)
                self.log("[%s] %s" % (self.name(s), self.adb.run(["connect", ip], timeout=15)[1]))
                al = self.cfg.setdefault("aliases", {})
                if s in al:
                    al[ip] = al[s]
                self.remember_ip(ip)
            self.each(tg, en, "Wi-Fi")
        elif t == "use_conn":
            s, want = m.get("s"), m.get("to")
            d = self.devs.get(s, {})
            uid = d.get("uid") or s
            self.cfg.setdefault("prefer", {})[uid] = want
            self.save_cfg()
            others = [x for x, dd in self.devs.items() if dd.get("uid") == uid and dd.get("state") == "device"] or [s]
            has = [x for x in others if is_wifi(x) == (want == "wifi")]
            if has:
                self.compute_dups()
                self.restart_mirrors(has[:1])
                self.toast("%s agora usa %s" % (self.name(s), "Wi-Fi" if want == "wifi" else "USB"))
            elif want == "wifi":
                def go_wifi():
                    usb = next((x for x in others if not is_wifi(x)), s)
                    mm = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", self.adb.sh(usb, "ip -f inet addr show wlan0"))
                    if not mm:
                        self.toast("%s: ligue o Wi-Fi do celular (mesma rede do PC)" % self.name(s), "warn")
                        return
                    ip = mm.group(1) + ":5555"
                    self.log("[%s] ativando ADB por Wi-Fi em %s…" % (self.name(s), ip))
                    self.adb.run(["tcpip", "5555"], usb, 15)
                    time.sleep(2.5)
                    o = self.adb.run(["connect", ip], timeout=15)[1]
                    self.log("[%s] %s" % (self.name(s), o))
                    if "connected" in o:
                        al = self.cfg.setdefault("aliases", {})
                        if usb in al:
                            al[ip] = al[usb]
                        self.remember_ip(ip)
                        self.toast("%s conectado por Wi-Fi ✓ — pode tirar o cabo" % self.name(s))
                    else:
                        self.toast("%s: não conectou pelo Wi-Fi (%s)" % (self.name(s), o[:80]), "warn")
                threading.Thread(target=go_wifi, daemon=True).start()
            else:
                self.toast("Conecte o cabo USB no %s" % self.name(s), "warn")
            self.changed()
        elif t == "remove":
            s = m.get("s")
            which = m.get("which", "this")         # this = só esta conexão | all = esquecer o aparelho
            d = self.devs.get(s, {}) or self.cfg.get("known", {}).get(s, {})
            uid = d.get("uid")
            targets = [s]
            if which == "alt":
                targets = self.alts.get(s, [])
            elif which == "all" and uid:
                targets = [x for x, dd in self.devs.items() if dd.get("uid") == uid] + \
                          [x for x, k in self.cfg.get("known", {}).items() if k.get("uid") == uid]
            ign = self.cfg.setdefault("ignored", [])
            for x in set(targets):
                mi = self.mirrors.pop(x, None)
                if mi:
                    mi.close()
                if is_wifi(x):
                    self.adb.run(["disconnect", x], timeout=10)
                    if x in self.cfg.get("ips", []):
                        self.cfg["ips"].remove(x)
                elif x not in ign:
                    ign.append(x)                  # USB: some da lista até você restaurar em Ajustes
                self.cfg.get("known", {}).pop(x, None)
                self.devs.pop(x, None)
            self.save_cfg()
            self.compute_dups()
            self.toast("Conexão removida" if which != "all" else "Aparelho removido")
            self.changed()
        elif t == "unignore":
            self.cfg["ignored"] = []
            self.save_cfg()
            self.toast("Aparelhos removidos voltaram a aparecer")
        elif t == "connect":
            for a in m.get("addrs", []):
                a = a.strip()
                if not a:
                    continue
                if ":" not in a:
                    a += ":5555"

                def c(a=a):
                    o = self.adb.run(["connect", a], timeout=15)[1]
                    self.log(o)
                    if "connected" in o:
                        self.remember_ip(a)
                threading.Thread(target=c, daemon=True).start()
        elif t == "pair":
            threading.Thread(target=lambda: self.log(self.adb.run(["pair", m["addr"], m["code"]], timeout=30)[1]),
                             daemon=True).start()
        elif t == "disconnect":
            threading.Thread(target=lambda: self.log(self.adb.run(["disconnect"] + ([m["s"]] if m.get("s") else []),
                                                                   timeout=15)[1]), daemon=True).start()
        elif t == "reconnect":
            if self.reconnecting:
                self.toast("Já estou reconectando…", "warn")
            else:
                threading.Thread(target=self.reconnect_all, daemon=True).start()
        elif t == "forget":
            known = self.cfg.setdefault("known", {})
            gone = m.get("s")
            for s in ([gone] if gone else list(self.missing())):
                known.pop(s, None)
                ip = s if is_wifi(s) else None
                if ip and ip in self.cfg.get("ips", []):
                    self.cfg["ips"].remove(ip)
            self.save_cfg()
            self.toast("Aparelho esquecido" if gone else "Aparelhos desconectados esquecidos")
            self.changed()
        elif t == "scan":
            threading.Thread(target=self.scan, daemon=True).start()
        elif t == "macro":
            self.cfg["macro"] = m.get("script", "")
            self.save_cfg()
            self.macro(tg, m.get("script", ""), max(1, int(m.get("loops", 1))), bool(m.get("stagger", True)))
        elif t == "macro_stop":
            self.macro_stop.set()
            self.toast("Macro parada")
        elif t == "logcat":
            def lc(s):
                p = os.path.join(OUT, "logcat", "%s_%s.txt" % (safe(self.name(s)), stamp()))
                os.makedirs(os.path.dirname(p), exist_ok=True)
                # grava no aparelho e puxa o arquivo (mais confiável que ler pela conexão, que às vezes trava)
                rem = "/data/local/tmp/fw_logcat.txt"
                self.adb.sh(s, "logcat -d -t 6000 -v time -b main,system,crash,events > %s 2>&1" % rem, 45)
                code, out = self.adb.run(["pull", rem, p], s, 60)
                if code != 0 or not os.path.exists(p):
                    with open(p, "w", encoding="utf-8") as f:
                        f.write(self.adb.run(["shell", "logcat -d -t 3000 -v time"], s, 45)[1])
                extra = self.adb.sh(s, "echo; echo ===== REDE =====; ip addr; ip route; ip rule; getprop | grep -i -E 'dns|net\\.'; "
                                      "echo ===== VPN =====; dumpsys connectivity | head -120", 30)
                with open(p, "a", encoding="utf-8", errors="replace") as f:
                    f.write(extra)
                self.log("[%s] logcat salvo: %s" % (self.name(s), p))
                if m.get("copy") and IS_WIN:      # põe o arquivo na área de transferência (é só Ctrl+V no chat/pasta)
                    subprocess.run(["powershell", "-NoProfile", "-Command", "Set-Clipboard -LiteralPath '%s'" % p.replace("'", "''")],
                                   timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                    self.toast("Logcat de %s copiado — cole com Ctrl+V" % self.name(s))
                else:
                    self.toast("Logcat salvo: %s" % self.name(s))
            self.toast("Salvando logcat… (até 1 minuto)")
            self.each(tg, lc, "Logcat")
        elif t == "logcat_dir":
            d = os.path.join(OUT, "logcat")
            os.makedirs(d, exist_ok=True)
            if IS_WIN:
                os.startfile(d)
        elif t == "report":
            p = os.path.join(OUT, "relatorio_%s.csv" % stamp())
            with open(p, "w", encoding="utf-8-sig") as f:
                f.write("apelido;serial;estado;marca;modelo;android;bateria;conexao\n")
                for s, d in self.devs.items():
                    f.write(";".join(str(x) for x in (self.cfg.get("aliases", {}).get(s, ""), s, d["state"],
                                                      d.get("brand") or "", d.get("model") or "", d.get("android") or "",
                                                      d.get("battery") if d.get("battery") is not None else "",
                                                      "Wi-Fi" if is_wifi(s) else "USB")) + "\n")
            self.log("Relatório salvo: %s" % p)
            self.toast("Relatório salvo em Documentos\\FWRamos ADB")
        elif t == "alias":
            al = self.cfg.setdefault("aliases", {})
            if m.get("name"):
                al[m["s"]] = m["name"]
            else:
                al.pop(m["s"], None)
            self.save_cfg()
            self.changed()
        elif t == "usb_fix":
            if IS_WIN:
                cmds = [["powercfg", "/SETACVALUEINDEX", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3",
                         "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", "0"],
                        ["powercfg", "/SETDCVALUEINDEX", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3",
                         "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", "0"],
                        ["powercfg", "/SETACTIVE", "SCHEME_CURRENT"]]
                ok = all(subprocess.run(c, capture_output=True, creationflags=NO_WINDOW).returncode == 0 for c in cmds)
                self.log("Suspensão seletiva de USB do Windows %s" % ("desativada" if ok else "não pôde ser alterada"))
                self.toast("USB do Windows otimizado (sem suspensão)" if ok else "Não consegui mudar a energia do USB", "ok" if ok else "warn")
        elif t == "cfg":
            old_px = {k: self.cfg.get("proxy", {}).get(k) for k in ("user", "pass", "auth")}
            old_q = self.cfg.get("quality", "normal")
            old_priv = bool(self.cfg.get("adb_private"))
            self.cfg.update(m.get("cfg", {}))
            self.save_cfg()
            if "proxy" in m.get("cfg", {}):
                new_px = {k: self.cfg.get("proxy", {}).get(k) for k in ("user", "pass", "auth")}
                if new_px != old_px:
                    self.proxy_restart_all("login/senha alterados")
            if bool(self.cfg.get("adb_private")) != old_priv:
                def switch():
                    for mi in list(self.mirrors.values()):
                        mi.close()
                    self.mirrors.clear()
                    if self.cfg.get("adb_private"):
                        self.adb.run(["kill-server"], timeout=10)      # libera os USB do servidor comum
                        self.adb.port = 5038
                    else:
                        self.adb.run(["kill-server"], timeout=10)
                        self.adb.port = None
                    self.log(self.adb.run(["start-server"], timeout=25)[1] or "servidor iniciado")
                    for a in self.cfg.get("ips", []):
                        self.adb.run(["connect", a], timeout=6)
                    self.toast("ADB agora na porta %s" % (self.adb.port or 5037))
                threading.Thread(target=switch, daemon=True).start()
            if self.cfg.get("quality", "normal") != old_q:
                self.restart_mirrors()
            if "autostream" in m.get("cfg", {}) and not self.cfg["autostream"]:
                for s in list(self.mirrors):
                    self.mirrors.pop(s).close()
            self.changed()
        elif t == "set_adb":
            p = m.get("path", "")
            if p == "panda":
                p = PANDA_ADB
            if os.path.isfile(p) or shutil.which(p):
                self.adb.path = p
                self.cfg["adb"] = p
                self.save_cfg()
                self.toast("ADB atualizado")
                self.changed()
            else:
                self.toast("adb não encontrado nesse caminho", "err")
        elif t == "restart_server":
            def rs():
                for mi in list(self.mirrors.values()):
                    mi.close()
                self.mirrors.clear()
                self.adb.run(["kill-server"], timeout=10)
                self.log(self.adb.run(["start-server"], timeout=20)[1] or "Servidor ADB reiniciado")
            threading.Thread(target=rs, daemon=True).start()
        elif t == "open_folder":
            p = {"out": OUT, "data": DATA, "lib": LIBRARY}.get(m.get("w"), OUT)
            os.makedirs(p, exist_ok=True)
            if IS_WIN:
                os.startfile(p)
        elif t == "fwemu":
            threading.Thread(target=self.fwemu_job, args=(m,), daemon=True).start()
        elif str(t or "").startswith("cred_"):
            self.cred_handle(t, m)
        elif t == "vpnreset":
            self.each(m.get("targets") or [], lambda s: self.vpn_reset(s), "nova sessão VPN")
        elif t == "devmode":
            md = m.get("mode", "normal")
            self.each(tg, lambda s: self.set_devmode(s, md), {"normal": "Modo normal", "lite": "Modo Lite", "farm": "Modo Farm"}.get(md, md))
        elif t == "self_update" and self.update_status().get("src") == "internet":
            self.log("Atualizando pela internet…")
            threading.Thread(target=self.gh_update, daemon=True).start()
        elif t == "self_update":
            ps1 = os.path.join(SYS, "atualizar.ps1")
            bat = os.path.join(BASE, "atualizar.bat")
            if not IS_WIN or not (os.path.isfile(ps1) or os.path.isfile(bat)):
                self.toast("Não achei o atualizador na pasta do programa", "err")
            else:
                self.log("Atualizando pelo botão do programa…")
                self.toast("Atualizando… o programa vai fechar e abrir de novo sozinho", "warn")
                if os.path.isfile(ps1):
                    subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1],
                                     cwd=SYS, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x10))
                else:
                    subprocess.Popen(["cmd", "/c", "start", "", "/D", BASE, bat], cwd=BASE,
                                     creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x10))
        elif t == "quit":
            self.shutdown()

    WEBVIEW_PKGS = ("com.google.android.webview", "com.android.webview", "com.google.android.webview.beta",
                    "com.google.android.webview.dev", "com.google.android.webview.canary")

    FARM_APPS = ("com.alternador.apps", "ru.protonmod.next.privacy", "ch.protonvpn.android", "com.matrix")

    def ensure_rot(self, s):
        """Proxy 4G instalado? Liga no celular o ajudante que troca o IP do 4G (link de rotação do app)."""
        try:
            time.sleep(4)
            if "package:" not in (self.adb.sh(s, "pm path com.fwramos.proxy4g", 15) or ""):
                return
            if (self.adb.sh(s, "pidof fwrot", 10) or "").strip():
                return
            jar = res("fwrot.jar")
            if not os.path.isfile(jar):
                return
            self.adb.run(["push", jar, "/data/local/tmp/fwrot.jar"], s, 30)
            self.adb.sh(s, "S=; command -v setsid >/dev/null && S=setsid; CLASSPATH=/data/local/tmp/fwrot.jar $S nohup "
                           "app_process / --nice-name=fwrot FwRot >/dev/null 2>&1 </dev/null &", 15)
            time.sleep(1.5)
            ok = bool((self.adb.sh(s, "pidof fwrot", 10) or "").strip())
            self.log("[%s] Proxy 4G: troca de IP %s" % (self.name(s), "liberada" if ok else "não iniciou"))
        except Exception as e:
            self.log("[%s] Proxy 4G: ajudante de troca de IP falhou: %s" % (self.name(s), e))

    VPN_PKGS = ("ru.protonmod.next.privacy", "ch.protonvpn.android")

    def vpn_reset(self, s, quiet=False):
        """Apaga os dados dos apps de VPN (sessão/ID de convidado) para o aparelho ganhar identidade própria."""
        done = []
        for p in self.VPN_PKGS:
            if p in (self.adb.run(["shell", "pm", "list", "packages", p], s, 15)[1] or ""):
                self.adb.run(["shell", "am", "force-stop", p], s, 10)
                self.adb.run(["shell", "pm", "clear", p], s, 20)
                done.append("Proton Next" if p.endswith("privacy") else "Proton VPN")
        if not quiet or done:
            self.log("[%s] VPN: sessão zerada (%s) — entre de novo como convidado" % (s, ", ".join(done) or "nenhum app de VPN"))

    def set_devmode(self, s, mode, quiet=False):
        """Normal = padrão • Lite = sem animações e resolução menor • Farm = pronto para rodar bot 24h."""
        sh = lambda c: self.adb.sh(s, c, 25)
        emu = s.startswith("emulator-")
        anim = "1" if mode == "normal" else "0"
        sh("settings put global window_animation_scale %s; settings put global transition_animation_scale %s; "
           "settings put global animator_duration_scale %s" % (anim, anim, anim))
        if mode == "normal":
            if not emu:
                sh("wm size reset; wm density reset")
            sh("svc power stayon false; settings put system screen_off_timeout 120000; dumpsys deviceidle enable; "
               "settings put system screen_brightness_mode 1")
        if mode == "lite" and not emu:
            out = sh("wm size")
            mm = re.findall(r"(\d+)x(\d+)", out)
            if mm:
                w, h = map(int, mm[0])
                small, big = min(w, h), max(w, h)
                if small > 720:
                    k = 720 / small
                    nw, nh = (720, int(big * k) // 16 * 16) if w <= h else (int(big * k) // 16 * 16, 720)
                    dens = re.findall(r"(\d+)", sh("wm density"))
                    sh("wm size %dx%d" % (nw, nh))
                    if dens:
                        sh("wm density %d" % max(160, int(int(dens[0]) * k)))
        if mode == "farm":
            sh("svc power stayon true; settings put global stay_on_while_plugged_in 7; "
               "settings put system screen_off_timeout 2147483647; dumpsys deviceidle disable; "
               "settings put global wifi_sleep_policy 2; settings put system screen_brightness_mode 0; "
               "settings put system screen_brightness 15")
            sh("cmd media_session volume --stream 3 --set 0 >/dev/null 2>&1; cmd media_session volume --stream 2 --set 0 >/dev/null 2>&1")
            sh("; ".join("cmd deviceidle whitelist +%s >/dev/null 2>&1" % p for p in self.FARM_APPS))
        modes = self.cfg.setdefault("devmode", {})
        modes[self.vkey(s)] = mode
        self.save_cfg()
        if emu and self.emu is not None:
            for n, port in list(self.emu.ports.items()):
                if "emulator-%d" % port == s:
                    mt = self.emu.meta(n)
                    mt["mode"] = mode
                    self.emu._save_meta(n, mt)
        if not quiet:
            self.log("[%s] modo %s aplicado" % (self.name(s), {"normal": "normal", "lite": "Lite", "farm": "Farm"}.get(mode, mode)))
        self.changed()

    def webview_status(self, s):
        out = self.adb.sh(s, "dumpsys webviewupdate", 20)
        m = re.search(r"Current WebView package \(name, version\): \(([^,]+), ([^)]+)\)", out)
        return (m.group(1).strip(), m.group(2).strip()) if m else (None, None)

    def webview_fix(self, s, pkg):
        """Coloca o WebView instalado como navegador do sistema e reabre os apps para pegarem a versão nova."""
        self.adb.sh(s, "pm enable %s; cmd webviewupdate enable-redundant-packages" % pkg, 20)
        out = self.adb.sh(s, "cmd webviewupdate set-webview-implementation %s" % pkg, 20).strip()
        cur, ver = self.webview_status(s)
        major = int(re.match(r"\d+", ver).group()) if ver and re.match(r"\d+", ver) else 0
        self.log("[%s] WebView em uso: %s %s (%s)" % (self.name(s), cur or "?", ver or "?", out[:80] or "ok"))
        inst = self.adb.sh(s, "dumpsys package %s | grep versionName" % pkg, 20)
        vers = [int(v) for v in re.findall(r"versionName=(\d+)", inst)]
        if major and vers and max(vers) <= major:
            return                                 # o WebView instalado não é mais novo: não há o que trocar
        rb = self.__dict__.setdefault("_wv_reboot", set())
        if major and major < 100 and s not in rb:
            rb.add(s)
            self.log("[%s] WebView ainda antigo — reiniciando o Android para trocar" % self.name(s))
            self.toast("%s: reiniciando para ativar o WebView novo" % self.name(s), "warn")
            self.adb.run(["reboot"], s, 20)
            return
        if major and major < 100:
            self.toast("%s: o Android não aceitou o WebView novo (%s %s)" % (self.name(s), cur, ver), "err")
            return
        if major:
            self.toast("%s: WebView %s ativo" % (self.name(s), ver))
        # fecha apps de terceiros para reabrirem já com o WebView novo (ex.: tela de verificação do Proton)
        pk = self.adb.sh(s, "pm list packages -3", 20)
        for line in pk.splitlines():
            p = line.replace("package:", "").strip()
            if p and p != pkg and "webview" not in p:
                self.adb.sh(s, "am force-stop %s" % p, 8)

    def res_loop(self):
        """Consumo do PC e de cada emulador (CPU/RAM), atualizado a cada poucos segundos — leve."""
        time.sleep(4)
        try:
            import psutil
        except Exception:
            psutil = None
        ncpu = os.cpu_count() or 1
        procs = {}
        ps_script = (
            "$p=Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter \"Name like 'qemu-system%'\" | "
            "Select IDProcess,PercentProcessorTime,WorkingSetPrivate;"
            "$c=Get-CimInstance Win32_Process -Filter \"Name like 'qemu-system%'\" | Select ProcessId,CommandLine;"
            "$t=(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter \"Name='_Total'\").PercentProcessorTime;"
            "$o=Get-CimInstance Win32_OperatingSystem | Select FreePhysicalMemory,TotalVisibleMemorySize;"
            "@{p=@($p);c=@($c);t=$t;o=$o} | ConvertTo-Json -Depth 4 -Compress")
        while self.running:
            try:
                names = {}
                if self.emu is not None:
                    for n, port in list(self.emu.ports.items()):
                        names[n] = "emulator-%d" % port
                res = {}
                if psutil:
                    vm = psutil.virtual_memory()
                    pc = {"cpu": int(psutil.cpu_percent(None)), "ram": int(vm.percent), "ramtot": round(vm.total / 1073741824)}
                    for pr in psutil.process_iter(["name", "cmdline", "memory_info"]):
                        nm = (pr.info.get("name") or "").lower()
                        if not nm.startswith("qemu-system"):
                            continue
                        cl = pr.info.get("cmdline") or []
                        avd = cl[cl.index("-avd") + 1] if "-avd" in cl and cl.index("-avd") + 1 < len(cl) else None
                        if avd not in names:
                            continue
                        if pr.pid not in procs:
                            procs[pr.pid] = pr
                            pr.cpu_percent(None)
                            continue
                        cpu = procs[pr.pid].cpu_percent(None) / ncpu
                        res[names[avd]] = {"cpu": int(round(cpu)), "ram": int(pr.info["memory_info"].rss / 1048576)}
                    time.sleep(3)
                elif IS_WIN:
                    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], capture_output=True,
                                         timeout=30, creationflags=NO_WINDOW).stdout.decode("utf-8", "ignore")
                    j = json.loads(out or "{}")
                    o = j.get("o") or {}
                    tot, free = float(o.get("TotalVisibleMemorySize") or 1), float(o.get("FreePhysicalMemory") or 0)
                    pc = {"cpu": int(j.get("t") or 0), "ram": int(round((1 - free / tot) * 100)), "ramtot": round(tot / 1048576)}
                    cmd = {int(x["ProcessId"]): x.get("CommandLine") or "" for x in (j.get("c") or [])}
                    for x in j.get("p") or []:
                        m = re.search(r"-avd\s+\"?([^\s\"]+)", cmd.get(int(x["IDProcess"]), ""))
                        if m and m.group(1) in names:
                            res[names[m.group(1)]] = {"cpu": int(round(float(x["PercentProcessorTime"]) / ncpu)),
                                                      "ram": int(float(x["WorkingSetPrivate"]) / 1048576)}
                    time.sleep(6)
                else:
                    return
                self.res_emu, self.pc_stat = res, pc
            except Exception:
                time.sleep(10)

    def emu_import_loop(self):
        """Fica de olho na pasta apps_emulador (a cada 20 s), mesmo sem abrir a página Emulador."""
        time.sleep(5)
        self.log("[Emulador] vigiando a pasta: %s" % os.path.join(BASE, "apps_emulador"))
        while self.running:
            try:
                self.emu_import_folder(verbose=False)
            except Exception as e:
                self.log("[Emulador] pasta apps_emulador: %s" % e)
            time.sleep(20)

    def emu_import_folder(self, verbose=False):
        """APKs colocados na pasta 'apps_emulador' (ao lado do programa) entram sozinhos na biblioteca
        e ficam marcados como automáticos para os aparelhos virtuais."""
        d = os.path.join(BASE, "apps_emulador")
        os.makedirs(d, exist_ok=True)
        if verbose:
            self.log("[Emulador] pasta %s: %s" % (d, ", ".join(sorted(os.listdir(d))) or "vazia"))
        # arquivo grande mandado em pedaços (nome.apks.part1of2, part2of2…): junta quando chegarem todos
        groups = {}
        for f in os.listdir(d):
            mm = re.match(r"(.+)\.part(\d+)of(\d+)$", f)
            if mm:
                groups.setdefault((mm.group(1), int(mm.group(3))), {})[int(mm.group(2))] = os.path.join(d, f)
        for (base, total), parts in groups.items():
            if len(parts) != total or os.path.exists(os.path.join(d, base)):
                continue
            tmp = os.path.join(d, base + ".juntando")
            with open(tmp, "wb") as out:
                for i in range(1, total + 1):
                    with open(parts[i], "rb") as f:
                        shutil.copyfileobj(f, out, 1 << 20)
            os.replace(tmp, os.path.join(d, base))
            for p in parts.values():
                try:
                    os.remove(p)
                except OSError:
                    pass
            self.log("[Emulador] arquivo juntado: %s" % base)
        seen = self.cfg.setdefault("emu_imported", {})
        changed = False
        for f in sorted(os.listdir(d)):
            if not f.lower().endswith((".apk", ".apkm", ".xapk", ".apks")):
                continue
            path = os.path.join(d, f)
            try:
                sig = "%d-%d" % (os.path.getsize(path), int(os.path.getmtime(path)))
            except OSError:
                continue
            if seen.get(f) == sig:
                continue
            try:
                e = self.lib_add(path, f)
            except Exception as ex:
                self.log("[Emulador] não consegui importar %s: %s" % (f, ex))
                continue
            seen[f] = sig
            auto = self.cfg.setdefault("emu_auto", [])
            if e["id"] not in auto:
                auto.append(e["id"])
            self.log("[Emulador] app automático importado: %s %s" % (e["name"], e.get("version", "")))
            changed = True
        if changed:
            self.save_cfg()
            self.changed()

    def emu_autoinstall(self, s, name=None, force=False):
        lk = self.__dict__.setdefault("_ai_locks", {}).setdefault(s, threading.Lock())
        if not lk.acquire(blocking=False):
            self.log("[%s] apps automáticos já estão sendo instalados — aguarde" % self.name(s))
            return
        try:
            return self._emu_autoinstall(s, name, force)
        finally:
            lk.release()

    def _emu_autoinstall(self, s, name=None, force=False):
        """Instala no aparelho virtual os apps marcados como automáticos (WebView, VPN…) e ativa o WebView novo."""
        try:
            self.emu_import_folder()
        except Exception as e:
            self.log("[Emulador] pasta apps_emulador: %s" % e)
        ids = list(self.cfg.get("emu_auto", []))
        # WebView do Android 10+ precisa da "Trichrome Library" instalada ANTES; e de WebView só vale o mais novo
        def vt(v):
            return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])
        ents = [(lid, self.lib_get(lid)[0] or {}) for lid in ids]
        wvs = [(lid, x) for lid, x in ents if x.get("pkg") in self.WEBVIEW_PKGS]
        if len(wvs) > 1:
            best = max(wvs, key=lambda t: vt(t[1].get("version")))[0]
            ids = [lid for lid in ids if lid == best or lid not in dict(wvs)]
        # mesmo app mais de uma vez na lista (ex.: versão comum e versão para emulador): fica só o adicionado por último
        last = {}
        for lid in ids:
            x = self.lib_get(lid)[0] or {}
            k = x.get("pkg") or lid
            if k not in last or (x.get("added", 0) >= (self.lib_get(last[k])[0] or {}).get("added", 0)):
                last[k] = lid
        ids = [lid for lid in ids if last.get((self.lib_get(lid)[0] or {}).get("pkg") or lid) == lid]
        ids.sort(key=lambda lid: 0 if "trichrome" in ((self.lib_get(lid)[0] or {}).get("pkg") or "") else 1)
        E = self.emu
        m = E.meta(name) if (E and name) else {}
        done = set(m.get("auto_done", [])) if not force else set()
        webview = None                         # só mexe no WebView quando um WebView novo foi instalado agora
        for lid in ids:
            x, path = self.lib_get(lid)
            if not x or not path:
                continue
            key = "%s@%s@%s@%s" % (x.get("pkg") or lid, x.get("version", ""), lid, x.get("size", ""))
            if key in done:
                continue
            self.log("[%s] instalando automático: %s %s" % (self.name(s), x["name"], x.get("version", "")))
            apks, _ = self.expand_bundle(path)
            try:
                try:
                    self.install_on(s, apks, "auto%x" % random.getrandbits(24), x["name"], lambda *a: None)
                except Exception as e:
                    if not any(w in str(e) for w in ("UPDATE_INCOMPATIBLE", "SIGNATURES", "assinatura")) or not x.get("pkg"):
                        raise
                    # aparelho virtual: troca a versão instalada (assinatura diferente) pela da lista
                    self.log("[%s] %s: assinatura diferente — reinstalando" % (self.name(s), x["name"]))
                    self.adb.sh(s, "pm uninstall %s" % x["pkg"], 60)
                    self.install_on(s, apks, "auto%x" % random.getrandbits(24), x["name"], lambda *a: None)
                done.add(key)
                if x.get("pkg") in self.WEBVIEW_PKGS:
                    webview = x["pkg"]
                self.log("[%s] %s instalado" % (self.name(s), x["name"]))
            except Exception as e:
                self.log("[%s] %s: %s" % (self.name(s), x["name"], e))
        # WebView antigo demais (ex.: emulador com Play Store vem com o 83): instala sozinho o mais novo da biblioteca
        if not webview:
            try:
                cur, ver = self.webview_status(s)
                major = int(re.match(r"\d+", ver).group()) if ver and re.match(r"\d+", ver) else 999
                if major < 100:
                    def vt(v):
                        return tuple(int(t) for t in re.findall(r"\d+", v or "")[:4])
                    cands = sorted([x for x in self.cfg.get("library", []) if x.get("pkg") in self.WEBVIEW_PKGS],
                                   key=lambda x: vt(x.get("version")), reverse=True)
                    for x in cands:
                        _, path = self.lib_get(x["id"])
                        if not path:
                            continue
                        self.log("[%s] WebView %s é antigo — instalando o %s da biblioteca" % (self.name(s), ver, x.get("version")))
                        try:
                            apks, _ = self.expand_bundle(path)
                            self.install_on(s, apks, "wv%x" % random.getrandbits(24), x["name"], lambda *a: None)
                            webview = x["pkg"]
                            self.log("[%s] WebView %s instalado" % (self.name(s), x.get("version")))
                            break
                        except Exception as e:
                            self.log("[%s] WebView %s não serviu: %s" % (self.name(s), x.get("version"), str(e)[:120]))
            except Exception as e:
                self.log("[%s] WebView: %s" % (self.name(s), e))
        if E and name:                           # grava antes de qualquer reinício do aparelho
            m = E.meta(name)
            m["auto_done"] = sorted(done)
            E._save_meta(name, m)
        if webview:
            self.webview_fix(s, webview)

    # ---- emulação (FW Emulador)
    def fwemu_job(self, m):
        a = m.get("a", "list")
        try:
            if self.emu is None:
                self.emu = FwEmu(self)
            E = self.emu
            names = m.get("names") or ([m["name"]] if m.get("name") else [])
            if a == "list":
                if time.time() - getattr(self, "_imp_t", 0) > 15:
                    self._imp_t = time.time()
                    self.emu_import_folder()
            elif a in ("engine", "image"):
                if E.job and E.job.get("pct", 100) < 100:
                    self.toast("Já tem um download em andamento", "warn")
                else:
                    try:
                        if a == "engine":
                            E.install_engine()
                            self.log("[Emulador] motor instalado")
                            E.accel_check()
                        else:
                            E.install_image(str(m.get("api", "34")))
                            self.log("[Emulador] %s baixado" % E.img_name(m.get("api")))
                        self.toast("Download concluído")
                    finally:
                        E.job = None
            elif a == "accel":
                ok, txt = E.accel_check()
                self.log("[Emulador] aceleração: %s" % txt)
                self.toast("Aceleração OK" if ok else "Aceleração não disponível — clique em Ativar", "ok" if ok else "warn")
            elif a == "aehd":
                try:
                    E.install_aehd()
                finally:
                    E.job = None
                E.accel = None
                self.toast("Aceite o pedido de administrador do Windows; depois clique em Verificar", "warn")
            elif a == "accel_on":
                E.enable_accel()
                self.toast("Confirme o pedido de administrador do Windows e reinicie o PC depois", "warn")
            elif a == "create":
                made = E.create(m.get("cfg") or {}, m.get("n", 1))
                self.log("[Emulador] criado(s): %s" % ", ".join(made))
                self.toast("%d aparelho(s) criado(s)" % len(made))
            elif a == "edit":
                E.edit(m["name"], m.get("cfg") or {})
                self.toast("Configurações salvas")
            elif a == "clone":
                for n in names:
                    self.toast("Clonando %s… (pode levar um pouco)" % n)
                    made = E.clone(n, m.get("n", 1), m.get("mode"))
                    self.log("[Emulador] clone(s) de %s: %s" % (n, ", ".join(made)))
                self.toast("Clone pronto")
            elif a == "delete":
                for n in names:
                    E.delete(n)
                    self.log("[Emulador] apagado: %s" % n)
            elif a == "wipe":
                for n in names:
                    mm = E.meta(n)
                    mm["wipe"] = True
                    E._save_meta(n, mm)
                self.toast("Os dados serão apagados na próxima vez que ligar")
            elif a == "stop":
                for n in names:
                    E.stop(n)
                self.changed()
            elif a in ("start", "window", "restart"):
                gap = float(m.get("gap", 8))

                def one(n):
                    if a == "restart":
                        E.stop(n)
                        time.sleep(2)
                    s = E.start(n, window=a == "window")
                    self.log("[Emulador] ligando %s (%s)…" % (n, s))
                    self.send_json(E.info())
                    if E.wait_boot(n):
                        E.apply(n)
                        self.log("[Emulador] %s pronto" % n)
                        self.changed()
                    else:
                        err = E.last_error(E._dir(n))
                        E.procs.pop(n, None) if not E.running(n) else None
                        if err == "ACCEL":
                            self.log("[Emulador] %s: falta o driver de aceleração do PC" % n)
                            self.toast("Falta a aceleração: clique em \"Instalar driver\" no card Motor", "err")
                        else:
                            self.log("[Emulador] %s não ligou: %s" % (n, err or "veja fw-emulador.log na pasta do aparelho"))
                            self.toast("%s não ligou: %s" % (n, err or "veja o Registro"), "err")
                    self.send_json(E.info())
                for i, n in enumerate(names):
                    threading.Thread(target=self._safe, args=(one, n), daemon=True).start()
                    if i < len(names) - 1:
                        time.sleep(gap)
            elif a == "auto":
                ids = [str(i) for i in (m.get("ids") or [])]
                self.cfg["emu_auto"] = ids
                self.save_cfg()
                self.changed()
            elif a == "import":
                self.emu_import_folder(verbose=True)
                self.toast("Pasta apps_emulador verificada — veja o Registro")
            elif a == "auto_now":
                self.emu_import_folder()
                E.adopt()
                on = [n for n in E.names() if E.running(n) and self.devs.get(E.serial(n), {}).get("state") == "device"]
                if not on:
                    self.toast("Nenhum aparelho virtual ligado", "warn")
                for n in on:
                    threading.Thread(target=self._safe, args=(lambda nn: self.emu_autoinstall(E.serial(nn), nn), n),
                                     daemon=True).start()
                if on:
                    self.toast("Instalando os apps automáticos em %d aparelho(s)…" % len(on))
            elif a == "folder":
                if IS_WIN:
                    os.startfile(E._dir(m["name"]) if m.get("name") else E.root)
            elif a == "root":
                p = (m.get("p") or "").strip().strip('"')
                if p:
                    os.makedirs(p, exist_ok=True)
                self.cfg["fwemu_root"] = p
                self.save_cfg()
                E.paths()
                self.toast("Pasta do emulador: %s" % E.root)
            self.send_json(E.info())
        except Exception as e:
            self.log("[Emulador] erro: %s" % e)
            self.toast("Emulador: %s" % e, "err")
            if self.emu:
                self.send_json(self.emu.info())

    # ---- biblioteca de APKs
    def lib_add(self, path, orig_name=None):
        """Guarda o APK na biblioteca do programa (com nome, versão e ícone)."""
        info = apk_info(path)
        name = info.get("label") or os.path.splitext(orig_name or os.path.basename(path))[0]
        emu = "emulador" in (orig_name or os.path.basename(path)).lower()    # versão adaptada só p/ emulador
        if emu:
            name += " (emulador)"
        lib = self.cfg.setdefault("library", [])
        old = next((x for x in lib if info.get("pkg") and x.get("pkg") == info["pkg"]
                    and x.get("version") == info.get("version") and bool(x.get("emu")) == emu), None)
        lid = old["id"] if old else "%x" % int(time.time() * 1000)
        ext = os.path.splitext(orig_name or path)[1].lower() or ".apk"
        dest = os.path.join(LIBRARY, "%s_%s%s" % (safe(name)[:40], lid, ext))
        if os.path.abspath(path) != os.path.abspath(dest):
            shutil.copyfile(path, dest)
        if old and old.get("file") and old["file"] != os.path.basename(dest):
            try:
                os.remove(os.path.join(LIBRARY, old["file"]))
            except OSError:
                pass
        icon = None
        if info.get("icon"):
            icon = "%s.%s" % (lid, info.get("icon_ext") or "png")
            with open(os.path.join(LIBRARY, icon), "wb") as f:
                f.write(info["icon"])
        else:
            svg = apk_icon_svg(path) if ext == ".apk" else None
            if svg:
                icon = "%s.svg" % lid
                with open(os.path.join(LIBRARY, icon), "wb") as f:
                    f.write(svg)
        entry = {"id": lid, "name": name, "pkg": info.get("pkg") or "", "version": info.get("version") or "",
                 "size": os.path.getsize(dest), "file": os.path.basename(dest), "icon": icon,
                 "added": int(time.time()), "used": (old or {}).get("used", 0), "emu": emu}
        if old:
            lib[lib.index(old)] = entry
        else:
            lib.insert(0, entry)
        self.save_cfg()
        self.log("Biblioteca: %s %s salvo" % (name, entry["version"]))
        self.changed()
        return entry

    def lib_get(self, lid):
        x = next((x for x in self.cfg.get("library", []) if x["id"] == lid), None)
        if x and os.path.isfile(os.path.join(LIBRARY, x["file"])):
            return x, os.path.join(LIBRARY, x["file"])
        return x, None

    # ---- instalação / envio com progresso
    def job_msg(self, jid, s, fname, st, p=0, msg=""):
        self.send_json({"t": "job", "id": jid, "s": s, "n": self.name(s), "f": fname, "st": st, "p": round(p, 3), "m": msg})

    def stream_file(self, s, local, remote, cb):
        """Envia o arquivo pelo adb exec-in mostrando o progresso; se não der, usa adb push."""
        total = os.path.getsize(local)
        sent, last = 0, 0
        try:
            p = subprocess.Popen(self.adb.base(s) + ["exec-in", "cat > %s" % sq(remote)],
                                 stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                 creationflags=NO_WINDOW)
            with open(local, "rb") as f:
                while True:
                    chunk = f.read(512 * 1024)
                    if not chunk:
                        break
                    p.stdin.write(chunk)
                    sent += len(chunk)
                    if time.time() - last > 0.3:
                        last = time.time()
                        cb(sent / total)
            p.stdin.close()
            p.wait(timeout=120)
            size = self.adb.sh(s, "stat -c %%s %s" % sq(remote), 15).strip()
            if size == str(total):
                cb(1.0)
                return True
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
        # reserva: adb push, acompanhando o tamanho no celular
        done = threading.Event()

        def watch():
            while not done.wait(1):
                sz = self.adb.sh(s, "stat -c %%s %s 2>/dev/null" % sq(remote), 8).strip()
                if sz.isdigit():
                    cb(min(0.99, int(sz) / total))
        threading.Thread(target=watch, daemon=True).start()
        rc, out = self.adb.run(["push", local, remote], s, 3600)
        done.set()
        if rc == 0:
            cb(1.0)
            return True
        raise RuntimeError("falha ao enviar: " + (out.splitlines()[-1] if out else "erro"))

    @staticmethod
    def install_error(out):
        tips = {
            "INSUFFICIENT_STORAGE": "sem espaço no celular",
            "UPDATE_INCOMPATIBLE": "assinatura diferente da versão instalada: desinstale o app antigo",
            "SIGNATURES_DO_NOT_MATCH": "assinatura diferente da versão instalada: desinstale o app antigo",
            "VERSION_DOWNGRADE": "versão mais antiga que a instalada",
            "USER_RESTRICTED": "o celular bloqueou: confirme na tela ou ative 'Instalar via USB' (Xiaomi)",
            "VERIFICATION_FAILURE": "bloqueado pelo Play Protect: confirme na tela do celular",
            "MISSING_SHARED_LIBRARY": "falta a biblioteca Trichrome deste WebView — use o WebView variante Android 8.0+ (não precisa de biblioteca) ou adicione a Trichrome Library da mesma versão",
            "NO_MATCHING_ABIS": "o app é só para processador ARM e este aparelho não traduz ARM (no FW Emulador use um aparelho com Android 11)",
            "OLDER_SDK": "o app pede um Android mais novo",
            "INVALID_APK": "arquivo APK inválido ou corrompido",
            "PARSE_FAILED": "arquivo APK inválido ou corrompido",
            "TEST_ONLY": "APK de teste",
            "ABORTED": "instalação cancelada no celular",
        }
        for k, v in tips.items():
            if k in out:
                return v
        lines = [l for l in out.splitlines() if l.strip()]
        return (lines[-1] if lines else "erro desconhecido")[:160]

    def install_on(self, s, apks, jid, fname, cb):
        tmp = []
        try:
            total = sum(os.path.getsize(a) for a in apks) or 1
            done = 0
            for i, a in enumerate(apks):
                r = "/data/local/tmp/fwr_%d_%d.apk" % (random.randint(1000, 9999), i)
                tmp.append(r)
                sz = os.path.getsize(a)
                self.stream_file(s, a, r, lambda x, d=done, z=sz: cb("push", (d + x * z) / total * 0.85))
                done += sz
            cb("install", 0.9)
            flags = "-r -g -t"
            # Android recém-ligado (ex.: emulador com Play Store otimizando apps) às vezes derruba o serviço de
            # instalação ("Broken pipe" / "Failure calling service"): espera ficar pronto e tenta de novo
            for _ in range(20):
                if "package:" in self.adb.sh(s, "pm path android", 15):
                    break
                time.sleep(3)
            if len(apks) == 1:
                for tent in range(4):
                    out = self.adb.sh(s, "pm install %s %s" % (flags, tmp[0]), 600)
                    if "VERSION_DOWNGRADE" in out:
                        out = self.adb.sh(s, "pm install %s -d %s" % (flags, tmp[0]), 600)
                    if not any(w in out for w in ("Broken pipe", "Failure calling service", "Can't find service",
                                                  "DeadObject", "Error: closed")):
                        break
                    cb("install", 0.9)
                    time.sleep(6 + tent * 4)
            else:
                cr = self.adb.sh(s, "pm install-create %s" % flags, 60)
                mm = re.search(r"\[(\d+)\]", cr)
                if not mm:
                    raise RuntimeError(self.install_error(cr))
                sid = mm.group(1)
                for i, (a, r) in enumerate(zip(apks, tmp)):
                    w = self.adb.sh(s, "pm install-write -S %d %s %d_%s %s" % (os.path.getsize(a), sid, i,
                                                                               safe(os.path.basename(a)), r), 300)
                    if "Success" not in w:
                        self.adb.sh(s, "pm install-abandon %s" % sid, 30)
                        raise RuntimeError(self.install_error(w))
                out = self.adb.sh(s, "pm install-commit %s" % sid, 600)
            if "Success" not in out:
                raise RuntimeError(self.install_error(out))
        finally:
            if tmp:
                self.adb.sh(s, "rm -f " + " ".join(tmp), 30)

    def expand_bundle(self, f):
        """APK normal → [f]. XAPK/APKS/APKM/ZIP → lista de APKs (+ pasta obb)."""
        if not f.lower().endswith((".xapk", ".apks", ".apkm", ".zip")):
            return [f], None
        import zipfile
        d = f + "_x"
        os.makedirs(d, exist_ok=True)
        apks, obb = [], None
        with zipfile.ZipFile(f) as z:
            for n in z.namelist():
                low = n.lower()
                if low.endswith(".apk") or (low.endswith(".obb") and "android/obb/" in low):
                    out = os.path.join(d, n.replace("/", os.sep))
                    os.makedirs(os.path.dirname(out), exist_ok=True)
                    with z.open(n) as src, open(out, "wb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                    if low.endswith(".apk"):
                        apks.append(out)
                    else:
                        obb = d
        if not apks:
            raise RuntimeError("não achei nenhum APK dentro de " + os.path.basename(f))
        apks.sort(key=lambda x: (0 if os.path.basename(x).lower() in ("base.apk",) else 1, x))
        return apks, obb

    def run_job(self, kind, files, targets, dest=None):
        targets = [s for s in targets if self.devs.get(s, {}).get("state") == "device"]
        if not targets:
            self.toast("Nenhum aparelho online selecionado", "warn")
            return
        jid = "%s_%d" % (kind, int(time.time() * 1000))
        label = "Instalação" if kind == "install" else "Envio"
        self.log("%s iniciada: %s em %d aparelho(s)" % (label, ", ".join(os.path.basename(f) for f in files), len(targets)))

        def disp(f):
            if os.path.abspath(f).startswith(os.path.abspath(LIBRARY)):
                x = next((x for x in self.cfg.get("library", []) if x.get("file") == os.path.basename(f)), None)
                if x:
                    return "%s %s" % (x["name"], ("v" + x["version"]) if x.get("version") else "")
            return os.path.basename(f)

        def per_device(s):
            ok = 0
            for f in files:
                fname = disp(f).strip()
                last = [0.0]

                def cb(st, p, s=s, fname=fname):
                    if p - last[0] >= 0.01 or p >= 0.85:
                        last[0] = p
                        self.job_msg(jid, s, fname, st, p)
                try:
                    cb("push", 0)
                    if kind == "install":
                        pkg = apk_package(f)
                        apks, obb = self.expand_bundle(f)
                        if not pkg:
                            pkg = next((x for x in (apk_package(a) for a in apks) if x), None)
                        self.install_on(s, apks, jid, fname, cb)
                        if obb:
                            self.adb.run(["push", os.path.join(obb, "Android", "obb"), "/sdcard/Android/"], s, 3600)
                        msg = "instalado"
                        if pkg in self.WEBVIEW_PKGS:
                            self.webview_fix(s, pkg)
                        if pkg:
                            mine = self.cfg.setdefault("my_apps", {})
                            if pkg not in mine:
                                mine[pkg] = {"file": fname, "ts": int(time.time())}
                                self.save_cfg()
                    else:
                        remote = dest.rstrip("/") + "/" + fname
                        self.stream_file(s, f, remote, lambda x: cb("push", x))
                        self.adb.sh(s, "am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d %s"
                                    % sq("file://" + remote))
                        msg = "enviado"
                    ok += 1
                    self.job_msg(jid, s, fname, "ok", 1, msg)
                    self.log("[%s] %s: %s" % (self.name(s), fname, msg))
                except Exception as e:
                    self.job_msg(jid, s, fname, "err", 1, str(e))
                    self.log("[%s] %s: ERRO — %s" % (self.name(s), fname, e))
            return ok

        def worker():
            res_ok = {}
            ths = []
            for s in targets:
                t = threading.Thread(target=lambda s=s: res_ok.__setitem__(s, per_device(s)), daemon=True)
                ths.append(t)
                t.start()
            for t in ths:
                t.join()
            good = sum(1 for s in targets if res_ok.get(s) == len(files))
            self.toast("%s: %d de %d aparelho(s) ✓" % (label, good, len(targets)), "ok" if good == len(targets) else "warn")
            # apaga as cópias temporárias enviadas pela janela
            for f in files:
                if os.path.abspath(f).startswith(os.path.abspath(UPLOADS)):
                    shutil.rmtree(os.path.dirname(f), ignore_errors=True)
        threading.Thread(target=worker, daemon=True).start()

    def remember_ip(self, a):
        ips = self.cfg.setdefault("ips", [])
        if a not in ips:
            ips.append(a)
            self.save_cfg()
            self.changed()

    def scan(self):
        try:
            sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sk.connect(("8.8.8.8", 80))
            base = sk.getsockname()[0].rsplit(".", 1)[0]
            sk.close()
        except OSError:
            self.toast("Não consegui descobrir a rede do PC", "err")
            return
        self.log("Procurando celulares em %s.1-254 (porta 5555)…" % base)
        found = []

        def probe(i):
            try:
                with socket.create_connection(("%s.%d" % (base, i), 5555), timeout=0.5):
                    found.append("%s.%d:5555" % (base, i))
            except OSError:
                pass
        ths = [threading.Thread(target=probe, args=(i,), daemon=True) for i in range(1, 255)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        for a in found:
            self.log(self.adb.run(["connect", a], timeout=10)[1])
            self.remember_ip(a)
        self.toast("%d aparelho(s) encontrados na rede" % len(found))

    def shutdown(self):
        self.usage_dirty = False
        self.save_cfg()
        self.stop_all()
        os._exit(0)

    def watchdog(self):
        """Fecha o programa quando a janela é fechada."""
        while self.running:
            time.sleep(2)
            with self.clients_lock:
                n = len(self.clients)
            if n:
                self.last_client = time.time()
            elif self.had_client and time.time() - self.last_client > 6:
                self.shutdown()


# ---------------------------------------------------------------------------
# HTTP + WebSocket
# ---------------------------------------------------------------------------
def make_handler(app):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path == "/ws":
                return self.websocket()
            if path.startswith("/icon/"):
                lid = os.path.basename(path)
                x = next((x for x in app.cfg.get("library", []) if x["id"] == lid), None)
                f = os.path.join(LIBRARY, x["icon"]) if x and x.get("icon") else None
                if not f or not os.path.isfile(f):
                    return self.send_error(404)
                with open(f, "rb") as fh:
                    body = fh.read()
                mime = {"svg": "image/svg+xml", "webp": "image/webp"}.get(f.rsplit(".", 1)[-1], "image/png")
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Cache-Control", "max-age=86400")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path in ("/", "/index.html"):
                with open(res("ui.html"), "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_error(404)

        def do_POST(self):
            if urllib.parse.urlparse(self.path).path != "/upload":
                return self.send_error(404)
            name = os.path.basename(urllib.parse.unquote(self.headers.get("X-Name", "arquivo"))) or "arquivo"
            n = int(self.headers.get("Content-Length", "0"))
            d = os.path.join(UPLOADS, stamp() + "_" + str(random.randint(100, 999)))
            os.makedirs(d, exist_ok=True)
            p = os.path.join(d, name)
            with open(p, "wb") as f:
                left = n
                while left > 0:
                    chunk = self.rfile.read(min(1 << 20, left))
                    if not chunk:
                        break
                    f.write(chunk)
                    left -= len(chunk)
            body = json.dumps({"path": p}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def websocket(self):
            key = self.headers.get("Sec-WebSocket-Key")
            if not key:
                return self.send_error(400)
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", acc.decode())
            self.end_headers()
            self.wfile.flush()
            sock = self.connection
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(None)
            c = WSClient(sock)
            with app.clients_lock:
                app.clients.add(c)
            app.had_client = True
            try:
                while c.alive:
                    op, data = c.recv()
                    if op == 8:
                        break
                    if op == 9:
                        c._send(10, data)
                    elif op == 1:
                        try:
                            app.handle(json.loads(data.decode("utf-8")))
                        except Exception as e:
                            app.log("erro: %s" % e)
            except (ConnectionError, OSError):
                pass
            finally:
                with app.clients_lock:
                    app.clients.discard(c)
                app.last_client = time.time()
                self.close_connection = True
    return H


def find_browser():
    if not IS_WIN:
        for b in ("google-chrome", "chromium", "microsoft-edge"):
            if shutil.which(b):
                return shutil.which(b)
        return None
    cands = []
    for base in (os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                 os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("LOCALAPPDATA", "")):
        cands += [os.path.join(base, r"Microsoft\Edge\Application\msedge.exe"),
                  os.path.join(base, r"Google\Chrome\Application\chrome.exe")]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def migrate_layout(app):
    """Versão antiga (pasta FWRamos_ADB_Control bagunçada)? Passa sozinho para Downloads/ADB Control organizado,
    com .exe próprio e atalhos. Roda uma única vez."""
    if not IS_WIN or os.path.isdir(os.path.join(BASE, "sistema")):
        return
    mark = os.path.join(DATA, "migrado_adbcontrol.txt")
    if os.path.exists(mark):
        return
    dl = os.path.join(os.path.expanduser("~"), "Downloads")
    try:
        zs = [os.path.join(dl, f) for f in os.listdir(dl) if f.lower().startswith("adb_control") and f.lower().endswith(".zip")]
    except OSError:
        return
    if not zs:
        return
    time.sleep(6)
    try:
        import zipfile
        z = max(zs, key=os.path.getmtime)
        tmp = os.path.join(os.environ.get("TEMP", DATA), "adbc_boot")
        shutil.rmtree(tmp, ignore_errors=True)
        with zipfile.ZipFile(z) as zf:
            zf.extractall(tmp)
        ps1 = os.path.join(tmp, "ADB Control", "sistema", "instalar.ps1")
        if not os.path.isfile(ps1):
            return
        with open(mark, "w") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M"))
        app.log("Organizando o programa em Downloads\\ADB Control (janela própria, sem navegador)…")
        app.toast("Organizando o ADB Control: ele vai fechar e abrir de novo sozinho em 1–2 minutos", "warn")
        time.sleep(3)
        subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1],
                         creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x10))
    except Exception as e:
        app.log("Não consegui organizar a pasta: %s" % e)


def native_window(url, app):
    """Janela própria do programa (sem navegador). Usa o motor WebView2 que já vem no Windows."""
    try:
        import webview
    except Exception as e:
        app.log("Janela própria indisponível (%s) — abrindo pelo navegador" % e)
        return False
    geo = app.cfg.get("win", [1480, 900])
    try:
        win = webview.create_window("ADB Control", url, width=int(geo[0]), height=int(geo[1]), min_size=(1000, 640),
                                    background_color="#040706", text_select=False)

        def closing():
            try:
                app.cfg["win"] = [win.width, win.height]
                app.save_cfg()
            except Exception:
                pass
        try:
            win.events.closing += closing
        except Exception:
            pass
        os.makedirs(os.path.join(DATA, "janela_nativa"), exist_ok=True)
        webview.start(gui="edgechromium", private_mode=False, storage_path=os.path.join(DATA, "janela_nativa"))
        return True
    except Exception as e:
        app.log("Janela própria falhou (%s) — abrindo pelo navegador" % e)
        return False


def open_window(url, app):
    b = find_browser()
    if b:
        prof = os.path.join(DATA, "janela")
        geo = app.cfg.get("win", [1480, 900])
        try:
            subprocess.Popen([b, "--app=" + url, "--user-data-dir=" + prof, "--window-size=%d,%d" % tuple(geo),
                              "--no-first-run", "--no-default-browser-check", "--disable-extensions",
                              "--disable-features=Translate,msEdgeSidebarV2,msUndersideButton",
                              "--autoplay-policy=no-user-gesture-required"], creationflags=NO_WINDOW)
            return
        except OSError:
            pass
    webbrowser.open(url)


GH_API = "https://api.github.com/repos/fwramos/gridbots/contents/adb-control/"
GH_RAW = "https://raw.githubusercontent.com/fwramos/gridbots/main/adb-control/"

def build_n(b):
    m = re.search(r"(\d+)$", str(b or ""))
    return int(m.group(1)) if m else 0

def gh_get(name):
    import urllib.request
    last = None
    for url, hdr in ((GH_API + name, {"Accept": "application/vnd.github.raw"}), (GH_RAW + name + "?t=%d" % time.time(), {})):
        try:
            hdr["User-Agent"] = "ADBControl"
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=30) as r:
                return r.read()
        except Exception as e:
            last = e
    raise last or OSError("sem internet")

def kill_old_instances():
    """Fecha cópias antigas do programa que ficaram rodando escondidas (brigam pelos mesmos celulares)."""
    if not IS_WIN:
        return 0
    me = os.getpid()
    try:
        ps = ("$me=%d; $p=(Get-CimInstance Win32_Process -Filter \"ProcessId=$me\").ParentProcessId; "
              "Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq 'FWRamos ADB Control.exe' -or $_.Name -eq 'ADB Control.exe' -or "
              "$_.CommandLine -like '*fwramos_adb.py*' -or ($_.Name -match '^(msedge|chrome)\\.exe$' -and "
              "$_.CommandLine -like '*FWRamos ADB Control\\janela*')) -and $_.ProcessId -ne $me -and $_.ProcessId -ne $p -and "
              "$_.ParentProcessId -ne $me } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force "
              "-ErrorAction SilentlyContinue; $_.Name }") % me
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=25,
                             creationflags=NO_WINDOW).stdout.decode("utf-8", "ignore")
        names = [l.strip().lower() for l in out.splitlines() if l.strip()]
        n = len([x for x in names if x not in ("msedge.exe", "chrome.exe")])
        if names:
            time.sleep(1.5)
        return n
    except Exception:
        return 0


def main():
    if FROZEN and not os.environ.get("FWR_INNER"):
        src = os.path.join(SYS, "fwramos_adb.py")
        if os.path.isfile(src):
            # o .exe roda a versão do .py que estiver na pasta (atualizar = só trocar os arquivos)
            os.environ["FWR_INNER"] = "1"
            import runpy
            try:
                runpy.run_path(src, run_name="__main__")
            except ImportError as e:              # .exe sem algum módulo: abre pelo Python instalado no PC
                try:
                    subprocess.Popen(["pythonw", src], cwd=BASE, creationflags=NO_WINDOW)
                except Exception:
                    raise e
            return
    killed = kill_old_instances() if not os.environ.get("FWR_KEEP_OTHERS") else 0
    lock = socket.socket()
    try:
        lock.bind(("127.0.0.1", 47613))       # trava: impede duas cópias brigando pelos mesmos celulares
    except OSError:
        try:
            with open(os.path.join(DATA, "porta.txt")) as f:
                webbrowser_url = f.read().strip()
            b = find_browser()
            if b and webbrowser_url:
                subprocess.Popen([b, "--app=" + webbrowser_url, "--user-data-dir=" + os.path.join(DATA, "janela")],
                                 creationflags=NO_WINDOW)
        except Exception:
            pass
        return
    shutil.rmtree(UPLOADS, ignore_errors=True)
    app = App()
    port = int(os.environ.get("FWR_PORT", "0")) or free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
    srv.daemon_threads = True
    url = "http://127.0.0.1:%d/" % port
    try:
        with open(os.path.join(DATA, "porta.txt"), "w") as f:
            f.write(url)
    except OSError:
        pass
    for fn in (app.monitor, app.broadcaster, app.watchdog, app.video_watch, app.proxy_watch, app.usage_saver,
               app.emu_import_loop, app.res_loop):
        threading.Thread(target=fn, daemon=True).start()
    app.log("FWRamos ADB Control %s (build %s) • ADB: %s" % (VERSION, BUILD, app.adb.path))
    threading.Thread(target=migrate_layout, args=(app,), daemon=True).start()
    if killed:
        app.log("Fechei %d cópia(s) antiga(s) do programa que estavam rodando escondidas." % killed)
    if sys.stdout:
        print("Interface em", url, flush=True)
    if not os.environ.get("FWR_NO_WINDOW") and IS_WIN:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        if native_window(url, app):            # bloqueia até fechar a janela
            try:
                app.shutdown()
            finally:
                os._exit(0)
        open_window(url, app)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            app.shutdown()
        return
    if not os.environ.get("FWR_NO_WINDOW"):
        open_window(url, app)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        app.shutdown()


if __name__ == "__main__":
    # O .exe só serve de "casca": ele roda o código de sistema\fwramos_adb.py, assim o botão
    # Atualizar agora troca só os arquivos e a versão nova vale sem gerar o .exe de novo.
    if FROZEN and not globals().get("_ADBC_INNER"):
        _src = os.path.join(SYS, "fwramos_adb.py")
        if os.path.isfile(_src):
            import runpy
            try:
                runpy.run_path(_src, init_globals={"_ADBC_INNER": True}, run_name="__main__")
                sys.exit(0)
            except SystemExit:
                raise
            except Exception:
                import traceback
                try:
                    os.makedirs(DATA, exist_ok=True)
                    with open(os.path.join(DATA, "erro_inicio.txt"), "w", encoding="utf-8") as f:
                        f.write(traceback.format_exc())
                except Exception:
                    pass
    main()
