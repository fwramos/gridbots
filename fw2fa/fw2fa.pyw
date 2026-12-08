# FW 2FA — leitor de códigos 2FA (TOTP) tipo bloco de notas. Criador fwramos.
# Só biblioteca padrão do Python. Cole as chaves à esquerda (uma por linha); os códigos aparecem à direita e se atualizam sozinhos.
import base64, hmac, hashlib, struct, time, os, re, sys, json, threading, subprocess, ssl, urllib.request
import tkinter as tk
from urllib.parse import urlparse, parse_qs, unquote

APP = "FW 2FA"
VERSION = "3.1"
BUILD = 31
DATA = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), APP)
FILE = os.path.join(DATA, "chaves.dat")

# ---------- TOTP ----------
B32 = re.compile(r"^[A-Z2-7]+=*$")

def clean_secret(s):
    orig = re.sub(r"[\s-]", "", s)
    up = orig.upper(); core = up.rstrip("=")
    if len(core) < 16 or not B32.match(up) or len(core) % 8 in (1, 3, 6):
        return None
    # nome de usuário só com letras minúsculas (ex.: mariahernandesgomes) não é chave
    if not re.search(r"[2-7]", core) and not orig.rstrip("=").isupper():
        return None
    return up

def totp(secret, period=30, digits=6, algo="SHA1", t=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    c = int((time.time() if t is None else t) // period)
    h = hmac.new(key, struct.pack(">Q", c), getattr(hashlib, algo.lower(), hashlib.sha1)).digest()
    o = h[-1] & 15
    n = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(n).zfill(digits)

LBL_2FA = re.compile(r"^\s*(2\s*fa|2-?fa|chave|secret|segredo|totp|token|autenticador|authenticator|c[oó]digo\s*2fa|key)\b[^:=]*[:=\-]\s*", re.I)
LBL_PASS = re.compile(r"^\s*(senha|password|pass|pwd)\b", re.I)
LBL_NAME = re.compile(r"^\s*(conta|perfil|nome|name|user(name)?|usu[aá]rio|login|e-?mail)\s*[:=]\s*", re.I)

def _otpauth(raw):
    u = urlparse(raw); q = parse_qs(u.query)
    sec = clean_secret((q.get("secret") or [""])[0])
    label = unquote(u.path.lstrip("/")); iss = (q.get("issuer") or [""])[0]
    name = (iss + " • " if iss and iss not in label else "") + label
    return dict(name=name or "sem nome", secret=sec, period=int((q.get("period") or [30])[0]),
                digits=int((q.get("digits") or [6])[0]), algo=(q.get("algorithm") or ["SHA1"])[0])

def find_secret(line):
    """Acha a chave 2FA numa linha. Devolve (chave, resto_da_linha) ou (None, linha)."""
    raw = line.strip()
    if raw.lower().startswith("otpauth://"):
        return _otpauth(raw)["secret"], ""
    m = LBL_2FA.match(raw)
    if m:                                        # "2FA: XXXX XXXX XXXX XXXX"
        sec = clean_secret(raw[m.end():])
        if sec: return sec, ""
    if LBL_PASS.match(raw):
        return None, raw
    toks = raw.split()
    if len(toks) == 1 or all(len(t) <= 8 and (t.isupper() or t.islower() or t.isdigit()) for t in toks):
        sec = clean_secret(raw)                  # a linha inteira é a chave (pode vir em grupos: "JBSW Y3DP ...")
        if sec: return sec, ""
    parts = [p.strip() for p in re.split(r"[|;\t,]|:(?!//)|\s{2,}", raw) if p.strip()]
    if len(parts) == 1: parts = raw.rsplit(None, 1)
    for i in range(len(parts) - 1, -1, -1):
        sec = clean_secret(parts[i])
        if sec:
            return sec, "|".join(parts[:i] + parts[i + 1:])
    return None, raw

def _name_of(text):
    t = LBL_NAME.sub("", text.strip(), count=1).strip(" -:|") or text.strip()
    return re.split(r"[|;\t]|\s{2,}", t)[0].split(":")[0].strip()[:40] or "sem nome"

def parse_text(text):
    """Separa os perfis por linha em branco. Num bloco com várias linhas, acha a chave 2FA e usa a 1ª linha como nome da conta.
    Se cada linha do bloco tiver sua própria chave (lista uma-por-linha), cada linha vira uma conta."""
    out = []
    blocks, cur = [], []
    for l in text.splitlines():
        if l.strip().startswith("#"): continue
        if l.strip(): cur.append(l)
        elif cur: blocks.append(cur); cur = []
    if cur: blocks.append(cur)
    for b in blocks:
        found = [(i, *find_secret(l)) for i, l in enumerate(b)]
        hits = [f for f in found if f[1]]
        if len(hits) > 1 and len(hits) >= len(b) - 1:          # uma conta por linha
            for i, sec, rest in hits:
                if b[i].strip().lower().startswith("otpauth://"):
                    out.append(_otpauth(b[i].strip())); continue
                out.append(dict(name=_name_of(rest) if rest.strip() else "Chave " + sec[:4], secret=sec, period=30, digits=6, algo="SHA1"))
            continue
        if not hits:
            out.append(dict(name=_name_of(b[0]), secret=None)); continue
        i, sec, rest = next((f for f in hits if LBL_2FA.match(b[f[0]].strip())), hits[0])
        if b[i].strip().lower().startswith("otpauth://"):
            out.append(_otpauth(b[i].strip())); continue
        others = [l for j, l in enumerate(b) if j != i and l.strip() and not LBL_PASS.match(l)]
        name = _name_of(others[0]) if others else (_name_of(rest) if rest.strip() else "Chave " + sec[:4])
        out.append(dict(name=name, secret=sec, period=30, digits=6, algo="SHA1"))
    return out

def parse_line(line):
    r = parse_text(line); return r[0] if r else None

# ---------- salvar (protegido pelo Windows, só o seu usuário abre) ----------
def _dpapi(data, protect):
    if os.name != "nt":
        return data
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

SEG_DEFAULT = ["Ativos", "Em montagem", "Com erro"]
NSEG_DEFAULT = ["Ativo", "Análise", "Erros/Divergências"]
import socket
try:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
except Exception:                       # .exe antigo sem esse módulo: o resto funciona, só o celular fica desligado
    BaseHTTPRequestHandler = ThreadingHTTPServer = None

def _nid(): return os.urandom(5).hex()

def load_data():
    try:
        with open(FILE, "rb") as f:
            raw = _dpapi(f.read(), False).decode("utf-8")
    except Exception:
        raw = ""
    d = None
    try:
        d = json.loads(raw)
    except Exception:
        pass
    if not isinstance(d, dict) or "segs" not in d:
        d = {"segs": [[n, ""] for n in SEG_DEFAULT], "cur": 0}
        if raw.strip(): d["segs"][0][1] = raw                   # versão 1.0: tudo vai para "Ativos"
    if d["segs"] and isinstance(d["segs"][0], list):            # versão 2.x → segmentos com id
        d["segs"] = [{"id": _nid(), "name": n, "text": t, "rev": 1} for n, t in d["segs"]]
    d.setdefault("rev", 1); d.setdefault("tokens", [])
    if not d.get("nsegs"):                                       # bloco de notas (igual ao IGestão)
        d["nsegs"] = [{"id": _nid(), "name": n, "text": "", "rev": 1} for n in NSEG_DEFAULT]
    return d

def save_data(d):
    try:
        os.makedirs(DATA, exist_ok=True)
        with open(FILE + ".tmp", "wb") as f:
            f.write(_dpapi(json.dumps(d, ensure_ascii=False).encode("utf-8"), True))
        os.replace(FILE + ".tmp", FILE)
    except Exception:
        pass

class Store:
    """Dados compartilhados entre a janela do PC e o celular. Toda mudança aumenta a revisão e acorda quem está esperando."""
    def __init__(s):
        s.d = load_data(); s.cv = threading.Condition(); s.listeners = []
    @property
    def rev(s): return s.d["rev"]
    @staticmethod
    def _k(sp): return "nsegs" if sp == "notas" else "segs"
    def segs(s, sp="2fa"): return s.d[s._k(sp)]
    def space_of(s, sid): return "notas" if any(x["id"] == sid for x in s.d["nsegs"]) else "2fa"
    def seg(s, sid): return next((x for x in s.d["segs"] + s.d["nsegs"] if x["id"] == sid), None)
    def snapshot(s):
        with s.cv: return {"rev": s.d["rev"], "segs": [dict(x) for x in s.d["segs"]], "nsegs": [dict(x) for x in s.d["nsegs"]]}
    def _bump(s, origin):
        s.d["rev"] += 1; save_data(s.d); s.cv.notify_all()
        for f in list(s.listeners):
            try: f(origin)
            except Exception: pass
    def set_text(s, sid, text, base=None, origin="pc"):
        with s.cv:
            g = s.seg(sid)
            if g is None: return
            if g["text"] == text: return
            if base is not None and base != g["rev"]:             # mudou dos dois lados: guarda a versão do celular à parte
                s.segs(s.space_of(sid)).append({"id": _nid(), "name": g["name"] + " (celular)", "text": text, "rev": s.d["rev"] + 1})
            else:
                g["text"] = text; g["rev"] = s.d["rev"] + 1
            s._bump(origin)
    def add(s, name, origin="pc", text="", sp="2fa"):
        with s.cv:
            sid = _nid(); s.segs(sp).append({"id": sid, "name": name, "text": text, "rev": s.d["rev"] + 1}); s._bump(origin); return sid
    def rename(s, sid, name, origin="pc"):
        with s.cv:
            g = s.seg(sid)
            if g: g["name"] = name; g["rev"] = s.d["rev"] + 1; s._bump(origin)
    def delete(s, sid, origin="pc"):
        with s.cv:
            k = s._k(s.space_of(sid))
            if len(s.d[k]) > 1 and s.seg(sid):
                s.d[k] = [x for x in s.d[k] if x["id"] != sid]; s._bump(origin)
    def wait(s, since, timeout=25):
        with s.cv:
            s.cv.wait_for(lambda: s.d["rev"] > since, timeout)
        return s.snapshot()

# ---------- sincronização com o celular (só na rede Wi-Fi de casa) ----------
SYNC_PORT, DISC_PORT = 47630, 47631

def lan_ip():
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.connect(("10.255.255.255", 1)); ip = u.getsockname()[0]; u.close(); return ip
    except Exception:
        return "127.0.0.1"

class Sync:
    def __init__(s, store, on_event):
        s.st = store; s.on_event = on_event; s.code = None; s.code_until = 0
    def new_code(s):
        s.code = "%06d" % (int.from_bytes(os.urandom(4), "big") % 10 ** 6); s.code_until = time.time() + 300; return s.code
    def token_ok(s, t):
        return bool(t) and any(hmac.compare_digest(t, x["token"]) for x in s.st.d["tokens"])
    def start(s):
        sync = s
        if BaseHTTPRequestHandler is None:
            s.on_event("erro", "rode o \"Gerar EXE.bat\" de novo (uma vez) para ativar o celular"); return
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, obj):
                b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n).decode("utf-8") or "{}") if n else {}
            def do_GET(self):
                q = parse_qs(urlparse(self.path).query)
                if urlparse(self.path).path == "/hello": return self._send(200, {"app": "FW2FA", "ver": VERSION, "pc": socket.gethostname()})
                if not sync.token_ok((q.get("token") or [""])[0]): return self._send(401, {"erro": "pareie de novo"})
                since = int((q.get("since") or ["0"])[0])
                self._send(200, sync.st.wait(since) if since else sync.st.snapshot())
            def do_POST(self):
                path = urlparse(self.path).path
                try: b = self._body()
                except Exception: return self._send(400, {"erro": "json"})
                if path == "/pair":
                    if sync.code and time.time() < sync.code_until and hmac.compare_digest(str(b.get("code", "")), sync.code):
                        tok = base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip("="); dev = str(b.get("device") or "celular")[:40]
                        sync.st.d["tokens"].append({"token": tok, "name": dev, "since": time.strftime("%d/%m %H:%M")}); save_data(sync.st.d)
                        sync.code = None; sync.on_event("pareado", dev)
                        return self._send(200, {"token": tok, "pc": socket.gethostname()})
                    sync.fails = getattr(sync, "fails", 0) + 1
                    if sync.fails >= 5: sync.code = None; sync.fails = 0      # muitas tentativas erradas: código cancelado
                    return self._send(403, {"erro": "código errado ou vencido"})
                if not sync.token_ok(b.get("token")): return self._send(401, {"erro": "pareie de novo"})
                op = b.get("op")
                if op == "text": sync.st.set_text(b.get("id"), str(b.get("text", "")), b.get("base"), "cel")
                elif op == "add": sync.st.add(str(b.get("name") or "Novo")[:40], "cel", str(b.get("text", "")), b.get("space") or "2fa")
                elif op == "rename": sync.st.rename(b.get("id"), str(b.get("name") or "")[:40], "cel")
                elif op == "del": sync.st.delete(b.get("id"), "cel")
                self._send(200, sync.st.snapshot())
        def serve():
            try:
                ThreadingHTTPServer(("0.0.0.0", SYNC_PORT), H).serve_forever()
            except Exception as e:
                sync.on_event("erro", str(e))
        def discover():
            try:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); u.bind(("", DISC_PORT))
                while True:
                    m, a = u.recvfrom(256)
                    if m.startswith(b"FW2FA?"):
                        u.sendto(json.dumps({"app": "FW2FA", "pc": socket.gethostname(), "port": SYNC_PORT, "ip": lan_ip()}).encode(), a)
            except Exception:
                pass
        threading.Thread(target=serve, daemon=True).start(); threading.Thread(target=discover, daemon=True).start()

# ---------- atualização (mesmo esquema do Proxy 4G: GitHub fwramos/gridbots/fw2fa) ----------
UPD_API = "https://api.github.com/repos/fwramos/gridbots/contents/fw2fa/"
UPD_RAW = "https://raw.githubusercontent.com/fwramos/gridbots/main/fw2fa/"
HERE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
SRC = os.path.join(HERE, "fw2fa.pyw")

def _get(name):
    for url, hdr in ((UPD_API + name, {"Accept": "application/vnd.github.raw"}), (UPD_RAW + name + "?t=%d" % time.time(), {})):
        try:
            hdr["User-Agent"] = "FW2FA"
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=15) as r:
                return r.read()
        except Exception:
            continue
    return None

def check_update():
    d = _get("version.json")
    try:
        j = json.loads(d.decode("utf-8")); return j if int(j.get("build", 0)) > BUILD else False
    except Exception:
        return None

def apply_update():
    code = _get("fw2fa.pyw")
    if not code: return "não consegui baixar"
    try: compile(code, "fw2fa.pyw", "exec")
    except Exception as e: return "arquivo baixado com erro (%s)" % e
    with open(SRC + ".new", "wb") as f: f.write(code)
    os.replace(SRC + ".new", SRC)
    return None

def restart():
    if getattr(sys, "frozen", False): subprocess.Popen([sys.executable], cwd=HERE)
    else: subprocess.Popen([sys.executable, SRC], cwd=HERE)
    os._exit(0)

# ---------- tela ----------
BG, PANEL, PANEL2, LINE = "#040706", "#0b110e", "#101814", "#1b2620"
TEXT, MUTED, DIM, A1, A2, WARN, ERR = "#eaf2ec", "#93a39a", "#5f6f66", "#00ff6a", "#00e1a0", "#ffb020", "#ff4d6d"
SEGCOL = {"Ativos": A1, "Em montagem": WARN, "Com erro": ERR}
RAINBOW = ["#ff4d6d", "#ffb020", "#facc15", "#2ee87a", "#00c2ff", "#a855f7"]
HINT = ("# Cole os perfis aqui do jeito que estão (separe cada perfil com uma linha em branco).\n"
        "# O programa acha a chave 2FA de cada um e usa a 1ª linha como nome da conta. Exemplos:\n"
        "#\n# conta_insta_01\n# senha: abc123\n# 2fa: JBSW Y3DP EHPK 3PXP\n#\n"
        "# outra@email.com|senha|JBSWY3DPEHPK3PXP\n")

NHINT = ("# Bloco de notas. Cada nota é um bloco: separe com uma linha em branco.\n"
         "# A 1ª linha vira o título do balão. Clique no balão para copiar; botão direito para mover/apagar.\n")
SEGCOL.update({"Ativo": A1, "Análise": WARN, "Erros/Divergências": "#ff4d9a"})

def _norm(t): return re.sub(r"\s+", " ", t.strip().lower())

def note_blocks(text):
    """Separa as notas pelas linhas em branco: [{title, body, raw, dup}]."""
    out, cur, seen = [], [], {}
    for l in (text + "\n\n").splitlines():
        if l.strip().startswith("#") and not cur: continue
        if l.strip(): cur.append(l.rstrip()); continue
        if cur:
            raw = "\n".join(cur); k = _norm(raw)
            out.append({"title": cur[0].strip()[:80], "body": "\n".join(cur[1:]).strip(), "raw": raw, "dup": k in seen})
            seen[k] = 1; cur = []
    return out

def mask(sec):
    return sec[:4] + "…" + sec[-4:] if len(sec) > 10 else sec

class App:
    cur_id = property(lambda s: s.cur_ids[s.space], lambda s, v: s.cur_ids.__setitem__(s.space, v))

    def __init__(s, root):
        s.root = root; s.items = []; s.rows = []; s.dirty = 0; s.tick = 0; s.pending = 0
        s.st = Store(); s.data = s.st.d
        s.space = s.data.get("space", "2fa"); s.cur_ids = dict(s.data.get("cur_ids") or {})
        segs = s.st.segs(); s.cur_ids.setdefault("2fa", s.data.get("cur_id") or segs[min(s.data.get("cur", 0), len(segs) - 1)]["id"])
        s.cur_ids.setdefault("notas", s.st.segs("notas")[0]["id"])
        for sp in ("2fa", "notas"):
            g = s.st.seg(s.cur_ids[sp])
            if not g or s.st.space_of(g["id"]) != sp: s.cur_ids[sp] = s.st.segs(sp)[0]["id"]
        s.sync = Sync(s.st, lambda kind, msg: root.after(0, lambda: s.sync_event(kind, msg)))
        s.st.listeners.append(lambda origin: origin != "pc" and root.after(0, s.remote_changed))
        root.title(APP); root.configure(bg=BG); root.geometry("1080x660"); root.minsize(760, 440)
        try:
            root.iconbitmap(default=os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "icon.ico"))
        except Exception:
            pass
        s.big = ("Consolas", 18, "bold")
        # ---- cabeçalho ----
        top = tk.Frame(root, bg=BG); top.pack(fill="x", padx=16, pady=(14, 8))
        logo = tk.Canvas(top, width=40, height=40, bg=BG, highlightthickness=0); logo.pack(side="left")
        logo.create_rectangle(2, 2, 38, 38, fill=A1, outline=A1, width=0)
        logo.create_polygon(23, 8, 13, 22, 20, 22, 17, 33, 28, 18, 21, 18, fill="#04120a")
        nm = tk.Frame(top, bg=BG); nm.pack(side="left", padx=10)
        tk.Label(nm, text="FW 2FA", fg=TEXT, bg=BG, font=("Segoe UI", 16, "bold")).pack(anchor="w")
        by = tk.Frame(nm, bg=BG); by.pack(anchor="w")
        tk.Label(by, text="Criador ", fg=MUTED, bg=BG, font=("Segoe UI", 9)).pack(side="left")
        s.letters = []
        for ch in "fwramos":
            l = tk.Label(by, text=ch, bg=BG, font=("Segoe UI", 9, "bold")); l.pack(side="left"); s.letters.append(l)
        s.envbar = tk.Frame(top, bg=PANEL2, highlightbackground=LINE, highlightthickness=1); s.envbar.pack(side="left", padx=18)
        s.envbtns = {}
        for sp, lbl in (("2fa", "🔐  2FA"), ("notas", "📝  NOTAS")):
            b = tk.Label(s.envbar, text=lbl, font=("Segoe UI", 10, "bold"), padx=14, pady=5, cursor="hand2")
            b.pack(side="left", padx=2, pady=2); b.bind("<Button-1>", lambda e, sp=sp: s.set_space(sp)); s.envbtns[sp] = b
        s.ver = tk.Label(top, text="v" + VERSION, fg=A1, bg="#0b1a12", font=("Segoe UI", 9, "bold"), padx=8, pady=2, cursor="hand2")
        s.ver.pack(side="right"); s.ver.bind("<Button-1>", lambda e: s.check(True))
        s.phbtn = tk.Label(top, text="📱 Celular", fg=TEXT, bg="#16201b", font=("Segoe UI", 9, "bold"), padx=10, pady=3, cursor="hand2")
        s.phbtn.pack(side="right", padx=(0, 8)); s.phbtn.bind("<Button-1>", lambda e: s.phone_dialog())
        s.updbtn = tk.Label(top, text="", fg="#03140a", bg=A1, font=("Segoe UI", 9, "bold"), padx=10, pady=3, cursor="hand2")
        s.updbtn.bind("<Button-1>", lambda e: s.do_update()); s.upd = None
        s.search = tk.StringVar(); s.search.trace_add("write", lambda *a: s.rebuild())
        sf = tk.Frame(top, bg=PANEL2, highlightbackground=LINE, highlightthickness=1); sf.pack(side="right", padx=12)
        tk.Label(sf, text="🔎", bg=PANEL2, fg=MUTED).pack(side="left", padx=(8, 0))
        tk.Entry(sf, textvariable=s.search, bg=PANEL2, fg=TEXT, insertbackground=A1, relief="flat", width=22, font=("Segoe UI", 10)).pack(side="left", padx=6, pady=6)
        # ---- segmentos ----
        s.segbar = tk.Frame(root, bg=BG); s.segbar.pack(fill="x", padx=16, pady=(0, 8))
        # ---- corpo ----
        body = tk.PanedWindow(root, bg=BG, sashwidth=8, sashrelief="flat", bd=0); body.pack(fill="both", expand=True, padx=16, pady=(0, 14))
        left = tk.Frame(body, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        lh = tk.Frame(left, bg=PANEL); lh.pack(fill="x", padx=12, pady=(10, 0))
        s.ltitle = tk.Label(lh, text="", fg=TEXT, bg=PANEL, font=("Segoe UI", 11, "bold")); s.ltitle.pack(side="left")
        s.small_btn(lh, "Colar tudo", s.paste_all).pack(side="right")
        s.lhint = tk.Label(left, text="", fg=DIM, bg=PANEL, font=("Segoe UI", 8)); s.lhint.pack(anchor="w", padx=12)
        s.txt = tk.Text(left, bg=PANEL2, fg=TEXT, insertbackground=A1, relief="flat", font=("Consolas", 10), wrap="none", undo=True,
                        selectbackground="#164a2c", padx=10, pady=8)
        s.txt.pack(fill="both", expand=True, padx=10, pady=10)
        s.txt.bind("<<Modified>>", s.on_edit)
        body.add(left, minsize=280, width=400)
        right = tk.Frame(body, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        hd = tk.Frame(right, bg=PANEL); hd.pack(fill="x", padx=12, pady=(10, 2))
        s.rtitle = tk.Label(hd, text="Códigos", fg=TEXT, bg=PANEL, font=("Segoe UI", 11, "bold")); s.rtitle.pack(side="left")
        s.count = tk.Label(hd, text="", fg=MUTED, bg=PANEL, font=("Segoe UI", 9)); s.count.pack(side="left", padx=8)
        s.rbtn = s.small_btn(hd, "Copiar todos os códigos", lambda: s.copy_all() if s.space == "2fa" else s.dedupe()); s.rbtn.pack(side="right")
        s.toast = tk.Label(right, text="", fg=A1, bg=PANEL, font=("Segoe UI", 9, "bold")); s.toast.pack(anchor="e", padx=14)
        s.cols = cols = tk.Frame(right, bg=PANEL); cols.pack(fill="x", padx=18)
        for t, w in (("CONTA", 0), ("", 7), ("CÓDIGO", 8), ("CHAVE", 12)):
            tk.Label(cols, text=t, fg=DIM, bg=PANEL, font=("Segoe UI", 8, "bold"), width=w or None, anchor="w").pack(side="left" if t == "CONTA" else "right", fill="x", expand=(t == "CONTA"))
        wrap = tk.Frame(right, bg=PANEL); wrap.pack(fill="both", expand=True, padx=6, pady=(2, 8))
        s.cv = tk.Canvas(wrap, bg=PANEL, highlightthickness=0); sb = tk.Scrollbar(wrap, command=s.cv.yview)
        s.cv.configure(yscrollcommand=sb.set); sb.pack(side="right", fill="y"); s.cv.pack(side="left", fill="both", expand=True)
        s.list = tk.Frame(s.cv, bg=PANEL); s.win = s.cv.create_window(0, 0, window=s.list, anchor="nw")
        s.list.bind("<Configure>", lambda e: s.cv.configure(scrollregion=s.cv.bbox("all")))
        s.cv.bind("<Configure>", lambda e: s.cv.itemconfigure(s.win, width=e.width))
        s.cv.bind_all("<MouseWheel>", lambda e: s.cv.yview_scroll(int(-e.delta / 120), "units"))
        body.add(right, minsize=380)
        s.set_space(s.space, force=True); s.loop(); s.sync.start(); s.upd_phbtn()
        root.after(1500, s.check); root.after(30 * 60000, s.periodic)

    # ---------- atualização ----------
    def periodic(s):
        s.check(); s.root.after(30 * 60000, s.periodic)

    def check(s, manual=False):
        def run():
            r = check_update()
            s.root.after(0, lambda: s.show_upd(r, manual))
        threading.Thread(target=run, daemon=True).start()

    def show_upd(s, r, manual):
        if r:
            s.upd = r; s.ver.config(fg=ERR, bg="#2a0d14")
            s.updbtn.config(text="⬆ Atualizar agora (v%s)" % r.get("version", "?")); s.updbtn.pack(side="right", padx=8)
        else:
            s.upd = None; s.ver.config(fg=A1, bg="#0b1a12"); s.updbtn.pack_forget()
            if manual: s.flash("Sem internet para verificar" if r is None else "Você já está na versão mais nova", WARN if r is None else A1)

    def do_update(s):
        s.updbtn.config(text="Atualizando…"); s.store_cur()
        def run():
            err = apply_update()
            s.root.after(0, lambda: (s.flash("Falha na atualização: " + err, ERR), s.updbtn.config(text="⬆ Tentar de novo")) if err else restart())
        threading.Thread(target=run, daemon=True).start()

    def small_btn(s, parent, text, cmd, color=None):
        b = tk.Label(parent, text=text, fg=TEXT, bg="#16201b", font=("Segoe UI", 9, "bold"), padx=10, pady=3, cursor="hand2")
        b.bind("<Button-1>", lambda e: cmd()); return b

    # ---------- segmentos ----------
    def cur_seg(s): return s.st.seg(s.cur_id) or s.st.segs(s.space)[0]

    def set_space(s, sp, force=False):
        if sp == s.space and not force: return
        if not force: s.store_cur()
        s.space = sp; s.data["space"] = sp
        for k, b in s.envbtns.items():
            on = k == sp; b.config(bg=A1 if on else PANEL2, fg="#03140a" if on else MUTED)
        notes = sp == "notas"
        s.lhint.config(text="Uma nota por bloco (separe com linha em branco). A 1ª linha vira o título do balão." if notes
                       else "Cole os perfis do jeito que estão; separe cada perfil com uma linha em branco.")
        s.rtitle.config(text="Notas" if notes else "Códigos")
        s.rbtn.config(text="Remover duplicadas" if notes else "Copiar todos os códigos")
        if notes: s.cols.pack_forget()
        else: s.cols.pack(fill="x", padx=18, before=s.cv.master)
        s.load_seg()

    def draw_segs(s):
        for w in s.segbar.winfo_children(): w.destroy()
        for g in s.st.segs(s.space):
            name = g["name"]
            n = len(note_blocks(g["text"])) if s.space == "notas" else sum(1 for it in parse_text(g["text"]) if it.get("secret"))
            on = g["id"] == s.cur_id; col = SEGCOL.get(name, "#00c2ff")
            f = tk.Frame(s.segbar, bg=col if on else LINE, padx=1, pady=1); f.pack(side="left", padx=(0, 6))
            l = tk.Label(f, text="  ●  %s  %d  " % (name, n), fg="#03140a" if on else col, bg=col if on else PANEL2,
                         font=("Segoe UI", 10, "bold"), pady=5, cursor="hand2")
            l.pack()
            l.bind("<Button-1>", lambda e, i=g["id"]: s.switch(i)); l.bind("<Button-3>", lambda e, i=g["id"]: s.seg_menu(e, i))
        add = tk.Label(s.segbar, text="  + segmento  ", fg=MUTED, bg=BG, font=("Segoe UI", 10), cursor="hand2", pady=5)
        add.pack(side="left"); add.bind("<Button-1>", lambda e: s.new_seg())
        tk.Label(s.segbar, text="botão direito no segmento: renomear / apagar", fg=DIM, bg=BG, font=("Segoe UI", 8)).pack(side="right")

    def store_cur(s):
        t = s.txt.get("1.0", "end-1c")
        s.data["cur_ids"] = s.cur_ids
        s.st.set_text(s.cur_id, "" if t == s.hint() else t, origin="pc")

    def load_seg(s):
        g = s.cur_seg(); s.cur_id = g["id"]
        s.txt.delete("1.0", "end"); s.txt.insert("1.0", g["text"] or s.hint()); s.txt.edit_reset(); s.txt.edit_modified(False)
        s.ltitle.config(text=("Notas • " if s.space == "notas" else "Chaves • ") + g["name"])
        s.parse(); s.draw_segs()

    def switch(s, sid):
        if sid == s.cur_id: return
        s.store_cur(); s.cur_id = sid; s.load_seg()

    def remote_changed(s):
        """O celular mudou algo: atualiza a tela (sem perder o que está sendo digitado agora no PC)."""
        if not s.st.seg(s.cur_id): s.cur_id = s.st.segs(s.space)[0]["id"]; s.load_seg(); return
        g = s.cur_seg(); cur = s.txt.get("1.0", "end-1c"); cur = "" if cur == s.hint() else cur
        if g["text"] != cur and s.pending == 0:
            pos = s.txt.index("insert"); y = s.txt.yview()[0]
            s.txt.delete("1.0", "end"); s.txt.insert("1.0", g["text"] or s.hint()); s.txt.edit_modified(False)
            try: s.txt.mark_set("insert", pos); s.txt.yview_moveto(y)
            except Exception: pass
            s.parse(); s.flash("Atualizado pelo celular")
        s.ltitle.config(text=("Notas • " if s.space == "notas" else "Chaves • ") + g["name"]); s.draw_segs()

    def ask(s, title, init=""):
        d = tk.Toplevel(s.root); d.title(title); d.configure(bg=PANEL); d.transient(s.root); d.grab_set(); d.resizable(False, False)
        tk.Label(d, text=title, fg=TEXT, bg=PANEL, font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=16, pady=(14, 6))
        v = tk.StringVar(value=init); e = tk.Entry(d, textvariable=v, bg=PANEL2, fg=TEXT, insertbackground=A1, relief="flat", font=("Segoe UI", 11), width=30)
        e.pack(padx=16, ipady=6); e.focus_set(); e.select_range(0, "end"); res = []
        def ok(*_): res.append(v.get().strip()); d.destroy()
        e.bind("<Return>", ok); e.bind("<Escape>", lambda *_: d.destroy())
        bf = tk.Frame(d, bg=PANEL); bf.pack(fill="x", padx=16, pady=12)
        b = tk.Label(bf, text="OK", fg="#03140a", bg=A1, font=("Segoe UI", 10, "bold"), padx=16, pady=4, cursor="hand2"); b.pack(side="right")
        b.bind("<Button-1>", ok); s.root.wait_window(d)
        return res[0] if res and res[0] else None

    def new_seg(s):
        n = s.ask("Nome do novo segmento")
        if n: s.store_cur(); s.cur_id = s.st.add(n, sp=s.space); s.load_seg()

    def seg_menu(s, e, sid):
        m = tk.Menu(s.root, tearoff=0, bg=PANEL2, fg=TEXT, activebackground="#164a2c")
        def ren():
            n = s.ask("Renomear segmento", s.st.seg(sid)["name"])
            if n: s.st.rename(sid, n); s.load_seg() if sid == s.cur_id else s.draw_segs()
        def rm():
            if len(s.st.segs(s.space)) <= 1: return
            from tkinter import messagebox
            if not messagebox.askyesno(APP, "Apagar o segmento \"%s\" e as chaves dele?" % s.st.seg(sid)["name"]): return
            s.store_cur(); s.st.delete(sid)
            if sid == s.cur_id: s.cur_id = s.st.segs(s.space)[0]["id"]
            s.load_seg()
        m.add_command(label="Renomear", command=ren); m.add_command(label="Apagar", command=rm)
        m.tk_popup(e.x_root, e.y_root)

    # ---------- celular ----------
    def upd_phbtn(s):
        n = len(s.data["tokens"])
        s.phbtn.config(text="📱 Celular" + (" (%d)" % n if n else ""), fg=A1 if n else TEXT)

    def sync_event(s, kind, msg):
        if kind == "pareado":
            s.flash("Celular conectado: " + msg); s.upd_phbtn()
            if getattr(s, "phwin", None):
                try: s.phwin.destroy()
                except Exception: pass
        elif kind == "erro":
            s.flash("Sincronização com o celular desligada: " + msg, ERR)

    def phone_dialog(s):
        code = s.sync.new_code()
        d = tk.Toplevel(s.root); s.phwin = d; d.title("Conectar celular"); d.configure(bg=PANEL); d.transient(s.root); d.resizable(False, False)
        tk.Label(d, text="Conectar o celular", fg=TEXT, bg=PANEL, font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=18, pady=(16, 4))
        tk.Label(d, text="1. Celular no mesmo Wi-Fi deste PC.\n2. Abra o FW 2FA no celular e toque em \"Conectar ao PC\".\n3. Digite este código:",
                 fg=MUTED, bg=PANEL, font=("Segoe UI", 10), justify="left").pack(anchor="w", padx=18)
        tk.Label(d, text=code[:3] + " " + code[3:], fg=A1, bg=PANEL, font=("Consolas", 34, "bold")).pack(pady=(10, 0))
        tk.Label(d, text="vale por 5 minutos  •  PC: %s:%d" % (lan_ip(), SYNC_PORT), fg=DIM, bg=PANEL, font=("Segoe UI", 9)).pack()
        devs = s.data["tokens"]
        if devs:
            tk.Label(d, text="Celulares conectados:", fg=TEXT, bg=PANEL, font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=18, pady=(14, 2))
            for x in devs:
                tk.Label(d, text="•  %s  (desde %s)" % (x["name"], x.get("since", "")), fg=MUTED, bg=PANEL, font=("Segoe UI", 9)).pack(anchor="w", padx=24)
            def rm_all():
                s.data["tokens"] = []; save_data(s.data); s.upd_phbtn(); d.destroy(); s.flash("Celulares desconectados")
            b = tk.Label(d, text="Desconectar todos", fg=ERR, bg="#2a0d14", font=("Segoe UI", 9, "bold"), padx=10, pady=3, cursor="hand2")
            b.pack(anchor="w", padx=18, pady=6); b.bind("<Button-1>", lambda e: rm_all())
        tk.Label(d, text="Funciona só dentro da sua rede de casa. Se o Windows perguntar sobre o Firewall, permita em \"Redes privadas\".",
                 fg=DIM, bg=PANEL, font=("Segoe UI", 8), wraplength=360, justify="left").pack(anchor="w", padx=18, pady=(10, 16))

    # ---------- edição ----------
    def on_edit(s, e=None):
        if s.txt.edit_modified():
            s.txt.edit_modified(False); s.dirty += 1; d = s.dirty; s.pending = 1
            s.root.after(450, lambda: d == s.dirty and (s.parse(), s.store_cur(), s.draw_segs(), setattr(s, "pending", 0)))

    def paste_all(s):
        if s.space == "notas":
            try: clip = s.root.clipboard_get()
            except Exception: clip = ""
            if not clip.strip(): s.flash("Área de transferência vazia", WARN); return
            cur = s.txt.get("1.0", "end-1c"); cur = "" if cur == s.hint() else cur
            s.set_cur_text((cur.rstrip() + "\n\n" if cur.strip() else "") + clip.strip() + "\n"); s.flash("%d nota(s) colada(s)" % len(note_blocks(clip))); return
        try: clip = s.root.clipboard_get()
        except Exception: clip = ""
        if not clip.strip(): s.flash("Área de transferência vazia", WARN); return
        cur = s.txt.get("1.0", "end-1c")
        if cur == s.hint(): s.txt.delete("1.0", "end"); cur = ""
        s.txt.insert("end", ("\n\n" if cur.strip() else "") + clip.strip() + "\n")
        n = sum(1 for it in parse_text(clip) if it.get("secret")); s.flash("%d perfil(s) com 2FA colado(s)" % n)

    def hint(s): return NHINT if s.space == "notas" else HINT

    def parse(s):
        t = s.txt.get("1.0", "end-1c"); t = "" if t == s.hint() else t
        s.items = note_blocks(t) if s.space == "notas" else parse_text(t); s.rebuild()

    def flash(s, msg, col=A1):
        s.toast.config(text=msg, fg=col); s.root.after(2200, lambda: s.toast.config(text=""))

    def copy(s, txt, what):
        s.root.clipboard_clear(); s.root.clipboard_append(txt); s.flash("Copiado: " + what)

    def copy_all(s):
        now = time.time(); lines = []
        for it in (s.items if s.space == "2fa" else []):
            if it.get("secret"):
                try: lines.append("%s: %s" % (it["name"], totp(it["secret"], it.get("period", 30), it.get("digits", 6), it.get("algo", "SHA1"), now)))
                except Exception: pass
        if lines: s.copy("\n".join(lines), "%d códigos" % len(lines))

    # ---------- lista de códigos ----------
    # ---------- notas (balões) ----------
    def set_cur_text(s, text):
        s.txt.delete("1.0", "end"); s.txt.insert("1.0", text or s.hint()); s.txt.edit_modified(False)
        s.st.set_text(s.cur_id, text, origin="pc"); s.parse(); s.draw_segs()

    def dedupe(s):
        bl = note_blocks(s.cur_seg()["text"]); keep = [b["raw"] for b in bl if not b["dup"]]
        n = len(bl) - len(keep)
        if not n: s.flash("Nenhuma nota duplicada"); return
        s.set_cur_text("\n\n".join(keep) + "\n"); s.flash("%d duplicada(s) removida(s)" % n)

    def note_menu(s, e, idx):
        bl = note_blocks(s.cur_seg()["text"])
        if idx >= len(bl): return
        m = tk.Menu(s.root, tearoff=0, bg=PANEL2, fg=TEXT, activebackground="#164a2c")
        m.add_command(label="Copiar", command=lambda: s.copy(bl[idx]["raw"], "nota"))
        mv = tk.Menu(m, tearoff=0, bg=PANEL2, fg=TEXT, activebackground="#164a2c")
        for g in s.st.segs("notas"):
            if g["id"] == s.cur_id: continue
            def move(g=g):
                rest = [b["raw"] for j, b in enumerate(bl) if j != idx]
                s.st.set_text(g["id"], (g["text"].rstrip() + "\n\n" if g["text"].strip() else "") + bl[idx]["raw"] + "\n", origin="pc")
                s.set_cur_text("\n\n".join(rest) + ("\n" if rest else "")); s.flash("Movida para " + g["name"])
            mv.add_command(label=g["name"], command=move)
        m.add_cascade(label="Mover para", menu=mv)
        m.add_command(label="Apagar", command=lambda: s.set_cur_text("\n\n".join(b["raw"] for j, b in enumerate(bl) if j != idx) + "\n"))
        m.tk_popup(e.x_root, e.y_root)

    def rebuild_notes(s):
        q = s.search.get().strip().lower(); col = SEGCOL.get(s.cur_seg()["name"], "#00c2ff")
        dups = sum(1 for b in s.items if b["dup"])
        s.count.config(text="%d nota%s" % (len(s.items), "" if len(s.items) == 1 else "s") + (" • %d duplicada(s)" % dups if dups else ""))
        if not s.items:
            tk.Label(s.list, text="Escreva ou cole as notas à esquerda.", fg=DIM, bg=PANEL, font=("Segoe UI", 10)).pack(pady=30); return
        wl = max(s.cv.winfo_width() - 60, 300)
        for i, b in enumerate(s.items):
            if q and q not in b["raw"].lower(): continue
            outer = tk.Frame(s.list, bg=col if not b["dup"] else ERR); outer.pack(fill="x", padx=8, pady=4)
            card = tk.Frame(outer, bg=PANEL2, cursor="hand2"); card.pack(fill="x", padx=(4, 0))
            top = tk.Frame(card, bg=PANEL2); top.pack(fill="x", padx=12, pady=(8, 0))
            t = tk.Label(top, text=b["title"], fg=TEXT, bg=PANEL2, font=("Segoe UI", 10, "bold"), anchor="w", justify="left", wraplength=wl)
            t.pack(side="left", fill="x", expand=True)
            if b["dup"]: tk.Label(top, text="duplicada", fg="#03140a", bg=ERR, font=("Segoe UI", 8, "bold"), padx=6).pack(side="right")
            ws = [card, top, t]
            if b["body"]:
                bd = tk.Label(card, text=b["body"], fg=MUTED, bg=PANEL2, font=("Segoe UI", 9), anchor="w", justify="left", wraplength=wl)
                bd.pack(fill="x", padx=12); ws.append(bd)
            tk.Frame(card, bg=PANEL2, height=8).pack()
            for w in ws:
                w.bind("<Button-1>", lambda e, b=b: s.copy(b["raw"], "nota"))
                w.bind("<Button-3>", lambda e, i=i: s.note_menu(e, i))

    def rebuild(s):
        for w in s.list.winfo_children(): w.destroy()
        s.rows = []; q = s.search.get().strip().lower()
        if s.space == "notas": return s.rebuild_notes()
        shown = [it for it in s.items if not q or q in it["name"].lower()]
        ok = sum(1 for it in s.items if it.get("secret"))
        s.count.config(text="%d conta%s" % (ok, "" if ok == 1 else "s") + (" • %d sem 2FA" % (len(s.items) - ok) if len(s.items) > ok else ""))
        if not s.items:
            tk.Label(s.list, text="Cole os perfis à esquerda (ou use \"Colar tudo\").", fg=DIM, bg=PANEL, font=("Segoe UI", 10)).pack(pady=30)
        for n, it in enumerate(shown):
            bgc = PANEL2 if n % 2 == 0 else "#0d1411"
            row = tk.Frame(s.list, bg=bgc, cursor="hand2"); row.pack(fill="x", padx=6, pady=1)
            tk.Label(row, text="%d" % (s.items.index(it) + 1), fg=DIM, bg=bgc, font=("Segoe UI", 8), width=3).pack(side="left")
            name = tk.Label(row, text=it["name"], fg=TEXT, bg=bgc, font=("Segoe UI", 10, "bold"), anchor="w")
            name.pack(side="left", fill="x", expand=True, pady=6)
            if not it.get("secret"):
                tk.Label(row, text="sem chave 2FA neste perfil", fg=ERR, bg=bgc, font=("Segoe UI", 9)).pack(side="right", padx=10)
                continue
            bar = tk.Canvas(row, width=36, height=6, bg=bgc, highlightthickness=0); bar.pack(side="right", padx=(4, 10))
            sec = tk.Label(row, text="", fg=DIM, bg=bgc, font=("Consolas", 9), width=3); sec.pack(side="right")
            code = tk.Label(row, text="", fg=A1, bg=bgc, font=s.big, width=8); code.pack(side="right")
            key = tk.Label(row, text=mask(it["secret"]), fg=MUTED, bg=bgc, font=("Consolas", 9), width=12, cursor="hand2"); key.pack(side="right", padx=6)
            r = dict(it=it, code=code, sec=sec, bar=bar)
            for w in (row, name, code):
                w.bind("<Button-1>", lambda e, r=r: s.copy(r.get("cur", ""), "código de " + r["it"]["name"]))
            key.bind("<Button-1>", lambda e, it=it: s.copy(it["secret"], "chave de " + it["name"]))
            s.rows.append(r)
        s.update_codes()

    def update_codes(s):
        now = time.time()
        for r in s.rows:
            it = r["it"]; p = it.get("period", 30)
            try:
                c = totp(it["secret"], p, it.get("digits", 6), it.get("algo", "SHA1"), now)
            except Exception:
                r["code"].config(text="erro", fg=ERR); continue
            left = p - (now % p); r["cur"] = c; half = len(c) // 2
            col = WARN if left < 6 else A1
            r["code"].config(text=c[:half] + " " + c[half:], fg=col)
            r["sec"].config(text="%d" % int(left + 0.999))
            b = r["bar"]; b.delete("all")
            b.create_rectangle(0, 0, 36, 6, fill="#16201b", width=0)
            b.create_rectangle(0, 0, 36 * left / p, 6, fill=col, width=0)

    def loop(s):
        s.tick += 1
        for i, l in enumerate(s.letters):
            l.config(fg=RAINBOW[(i + s.tick // 2) % len(RAINBOW)])
        s.update_codes()
        s.root.after(250, s.loop)

    def close(s):
        s.store_cur(); s.root.destroy()

if __name__ == "__main__":
    # o .exe é só a casca: roda o fw2fa.pyw da pasta (assim o botão Atualizar troca só esse arquivo)
    if getattr(sys, "frozen", False) and not globals().get("_FW_INNER") and os.path.isfile(SRC):
        import runpy
        try:
            runpy.run_path(SRC, init_globals={"_FW_INNER": True}, run_name="__main__"); sys.exit(0)
        except SystemExit:
            raise
        except Exception:
            pass
    if os.name == "nt":
        try:
            import ctypes; ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk(); app = App(root); root.protocol("WM_DELETE_WINDOW", app.close); root.mainloop()
