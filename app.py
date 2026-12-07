import base64
import hashlib
import ipaddress
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone

import requests
from cryptography.fernet import Fernet
from markupsafe import Markup
from flask import Flask, Response, abort, g, redirect, render_template_string, request, session
from werkzeug.security import check_password_hash, generate_password_hash

DATA = os.environ.get("DATA_DIR", "/data")
DB = os.path.join(DATA, "dyndns.db")
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
app = Flask(__name__)
app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=12))
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
LOGO_MAX = 200 * 1024
PER_PAGE = 50
APP_TITLE = os.environ.get("APP_TITLE", "").strip() or "DynDNS"
LOG_DAYS = int(os.environ.get("LOG_RETENTION_DAYS", "30"))


def parse_zones(s):
    out = []
    for z in (s or "").split(","):
        z = z.strip().lower().strip(".")
        if z and z not in out:
            out.append(z)
    return out


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def fernet():
    master = os.environ.get("SECRET_KEY", "").strip() or app.secret_key
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"keyenc:" + master.encode()).digest()))


def new_key():
    k = secrets.token_urlsafe(18)
    return k, sha(k), fernet().encrypt(k.encode()).decode()


# ---------- base de données / configuration (tout est dans le volume /data) ----------
def init():
    os.makedirs(DATA, exist_ok=True)
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw TEXT, key_hash TEXT, key_enc TEXT,
        is_admin INTEGER DEFAULT 0, can_create INTEGER DEFAULT 0, active INTEGER DEFAULT 1);
    CREATE TABLE IF NOT EXISTS hosts(id INTEGER PRIMARY KEY, label TEXT, zone TEXT, user_id INTEGER,
        ipv4 TEXT, ipv6 TEXT, updated TEXT, UNIQUE(label, zone));
    CREATE TABLE IF NOT EXISTS user_zones(user_id INTEGER, zone TEXT, PRIMARY KEY(user_id, zone));
    CREATE TABLE IF NOT EXISTS dns_zones(zone TEXT PRIMARY KEY, url TEXT, token_enc TEXT,
        ttl INTEGER DEFAULT 60, position INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, ts TEXT, username TEXT, hostname TEXT, ip TEXT,
        src TEXT, result TEXT, type TEXT DEFAULT 'Mise à jour DNS', about TEXT);
    CREATE INDEX IF NOT EXISTS logs_ts ON logs(ts);
    CREATE TABLE IF NOT EXISTS assets(name TEXT PRIMARY KEY, mime TEXT, data BLOB, ver TEXT);
    """)
    lcols = [r[1] for r in c.execute("PRAGMA table_info(logs)")]
    if "type" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN type TEXT DEFAULT 'Mise à jour DNS'")
    if "about" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN about TEXT")
    cols = [r[1] for r in c.execute("PRAGMA table_info(users)")]
    if "key_enc" not in cols:
        c.execute("ALTER TABLE users ADD COLUMN key_enc TEXT")
    if "key_hash" not in cols:
        c.execute("ALTER TABLE users ADD COLUMN key_hash TEXT")
    if "api_key" in cols:
        for i, k in c.execute("SELECT id, api_key FROM users WHERE api_key IS NOT NULL AND api_key != ''").fetchall():
            c.execute("UPDATE users SET key_hash=?, api_key=NULL WHERE id=?", (sha(k), i))
    row = c.execute("SELECT v FROM settings WHERE k='zone'").fetchone()
    cz = parse_zones(os.environ.get("Zone_Dynamique", "") or (row[0] if row else ""))
    dz = cz[0] if cz else ""
    if "UNIQUE(label, zone)" not in c.execute("SELECT sql FROM sqlite_master WHERE name='hosts'").fetchone()[0]:
        c.execute("ALTER TABLE hosts RENAME TO hosts_old")
        c.execute("CREATE TABLE hosts(id INTEGER PRIMARY KEY, label TEXT, zone TEXT, user_id INTEGER, "
                  "ipv4 TEXT, ipv6 TEXT, updated TEXT, UNIQUE(label, zone))")
        c.execute("INSERT INTO hosts(id, label, zone, user_id, ipv4, ipv6, updated) "
                  "SELECT id, label, ?, user_id, ipv4, ipv6, updated FROM hosts_old", (dz,))
        c.execute("DROP TABLE hosts_old")
    if not c.execute("SELECT 1 FROM settings WHERE k='zones_v2'").fetchone():
        if dz:
            for (uid,) in c.execute("SELECT id FROM users").fetchall():
                c.execute("INSERT OR IGNORE INTO user_zones VALUES(?, ?)", (uid, dz))
        c.execute("INSERT INTO settings VALUES('zones_v2', '1')")
    if not c.execute("SELECT 1 FROM settings WHERE k='secret'").fetchone():
        c.execute("INSERT INTO settings VALUES('secret', ?)", (secrets.token_hex(32),))
    app.secret_key = c.execute("SELECT v FROM settings WHERE k='secret'").fetchone()[0]
    if not c.execute("SELECT 1 FROM settings WHERE k='zones_v3'").fetchone():
        g = dict(c.execute("SELECT k, v FROM settings").fetchall())
        url = os.environ.get("URL_API", "").strip() or g.get("tech_url", "")
        tok = os.environ.get("Token_API", "").strip() or g.get("tech_token", "")
        t = (os.environ.get("TTL", "").strip() or g.get("ttl", "60")).strip()
        if url and tok:
            for n, z in enumerate(cz):
                c.execute("INSERT OR IGNORE INTO dns_zones VALUES(?, ?, ?, ?, ?)",
                          (z, url, fernet().encrypt(tok.encode()).decode(), int(t) if t.isdigit() else 60, n))
        if c.execute("SELECT 1 FROM dns_zones").fetchone():
            c.execute("INSERT INTO settings VALUES('zones_v3', '1')")
    au, ap = os.environ.get("ADMIN_USER", "").strip(), os.environ.get("ADMIN_PASSWORD", "")
    if au and len(ap) >= 8 and not c.execute("SELECT 1 FROM users").fetchone():
        c.execute("INSERT INTO users(username, pw, key_hash, key_enc, is_admin, can_create) VALUES(?, ?, ?, ?, 1, 1)",
                  (au, generate_password_hash(ap), *new_key()[1:]))
    c.commit()
    app.secret_key = c.execute("SELECT v FROM settings WHERE k='secret'").fetchone()[0]
    c.close()


init()


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


ENV = {"trust_proxy": "TRUST_PROXY"}


def locked_keys():
    return [k for k, e in ENV.items() if os.environ.get(e, "").strip()]


def cfg():
    d = {"tech_url": "", "tech_token": "", "zone": "", "ttl": "60", "trust_proxy": "0"}
    d.update({r["k"]: r["v"] for r in db().execute("SELECT k, v FROM settings")})
    for k in locked_keys():
        d[k] = os.environ[ENV[k]].strip()
    return d


def setcfg(k, v):
    db().execute("INSERT OR REPLACE INTO settings VALUES(?, ?)", (k, v))
    db().commit()


def zone_rows():
    return db().execute("SELECT * FROM dns_zones ORDER BY position, zone").fetchall()


def zone_cfg(z):
    return db().execute("SELECT * FROM dns_zones WHERE zone=?", (z,)).fetchone()


def zones():
    return [r["zone"] for r in zone_rows()]


def user_zones(u):
    zs = zones()
    if u["is_admin"]:
        return zs
    ok = {r["zone"] for r in db().execute("SELECT zone FROM user_zones WHERE user_id=?", (u["id"],))}
    return [z for z in zs if z in ok]


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# ---------- API Technitium ----------
def tech(z, path, **p):
    r = zone_cfg(z)
    if not r or not r["url"] or not r["token_enc"]:
        raise RuntimeError(f"Zone {z} non configurée")
    try:
        p["token"] = fernet().decrypt(r["token_enc"].encode()).decode()
    except Exception:
        raise RuntimeError(f"Token illisible pour {z} : ressaisis-le dans l'onglet DNS")
    j = requests.get(r["url"].rstrip("/") + "/api/" + path, params=p, timeout=10).json()
    if j.get("status") != "ok":
        raise RuntimeError(j.get("errorMessage", "erreur API Technitium"))
    return j


def fqdn(label, zone):
    return f"{label}.{zone}"


_zones = set()


def ensure_zone(z):
    if z in _zones:
        return
    try:
        tech(z, "zones/create", zone=z, type="Primary")
    except RuntimeError as e:
        if "exist" not in str(e).lower():
            raise
    _zones.add(z)


def push(label, zone, rtype, ip):
    ensure_zone(zone)
    tech(zone, "zones/records/add", zone=zone, domain=fqdn(label, zone), type=rtype,
         ipAddress=ip, ttl=zone_cfg(zone)["ttl"], overwrite="true")


def drop(h):
    for t, ip in (("A", h["ipv4"]), ("AAAA", h["ipv6"])):
        if ip:
            tech(h["zone"], "zones/records/delete", zone=h["zone"], domain=fqdn(h["label"], h["zone"]),
                 type=t, ipAddress=ip)


# ---------- API DynDNS (dyndns2) ----------
def text(s):
    return Response(s, mimetype="text/plain")


def client_ip():
    if cfg()["trust_proxy"] == "1" and request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr


FAILS = {}
BLOCK_LOGGED = {}
LIMIT, WINDOW = 5, 900


def blocked(key):
    t = time.time()
    FAILS[key] = [x for x in FAILS.get(key, []) if t - x < WINDOW]
    return len(FAILS[key]) >= LIMIT


def fail(key):
    if len(FAILS) > 10000:
        FAILS.clear()
    FAILS.setdefault(key, []).append(time.time())


def log_blocked(key, user, src, typ):
    """Journalise un blocage une seule fois par fenêtre, pour ne pas inonder l'historique."""
    t = time.time()
    if t - BLOCK_LOGGED.get(key, 0) > WINDOW:
        if len(BLOCK_LOGGED) > 10000:
            BLOCK_LOGGED.clear()
        BLOCK_LOGGED[key] = t
        log(user, "", "", src, "bloqué", typ)


def audit(result, host="", typ="Compte", about=None, user=None):
    """Journalise une action du portail par l'utilisateur connecté."""
    u = me()
    log(user or (u["username"] if u else ""), host, "", client_ip(), result, typ, about)


def log(user, host, ip, src, result, typ="Mise à jour DNS", about=None):
    d = db()
    d.execute("INSERT INTO logs(ts, username, hostname, ip, src, result, type, about) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
              (now(), (user or "")[:64], host, ip, src, result, typ, about if about and about != user else None))
    cutoff = (datetime.now(timezone.utc) - timedelta(days=LOG_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
    d.execute("DELETE FROM logs WHERE ts < ?", (cutoff,))
    d.commit()


@app.route("/nic/update")
@app.route("/update")
def nic_update():
    a = request.authorization
    d = db()
    src = client_ip()
    if blocked("api:" + src):
        log_blocked("api:" + src, a.username if a else "", src, "Mise à jour DNS")
        return text("abuse")
    u = d.execute("SELECT * FROM users WHERE username=? AND active=1", (a.username,)).fetchone() if a else None
    if not u or not secrets.compare_digest(u["key_hash"] or "", sha(a.password or "")):
        fail("api:" + src)
        log(a.username if a else "", "", "", src, "badauth")
        return Response("badauth", 401, {"WWW-Authenticate": 'Basic realm="DynDNS"'}, mimetype="text/plain")
    names = [n.strip().lower() for n in request.args.get("hostname", "").split(",") if n.strip()]
    if not names:
        return text("notfqdn")
    if len(names) > 20:
        return text("numhost")

    given = [x.strip() for k in ("myip", "myipv6") for x in request.args.get(k, "").split(",") if x.strip()]
    v4 = v6 = None
    for s in given or [client_ip()]:
        try:
            ip = ipaddress.ip_address(s)
        except ValueError:
            return text("911")
        if ip.version == 4:
            v4 = str(ip)
        else:
            v6 = str(ip)

    allz, out = zones(), []
    zs = user_zones(u)
    for n in names:
        z = max((x for x in allz if n.endswith("." + x)), key=len, default=None)
        label = n[:-len(z) - 1] if z else n
        z = z or (zs[0] if zs else None)
        if not z or not LABEL.match(label) or z not in zs:
            out.append("nohost")
            continue
        h = d.execute("SELECT * FROM hosts WHERE label=? AND zone=?", (label, z)).fetchone()
        if h and h["user_id"] != u["id"]:
            out.append("nohost")
            continue
        if not h:
            if not u["can_create"]:
                out.append("nohost")
                continue
            d.execute("INSERT INTO hosts(label, zone, user_id) VALUES(?, ?, ?)", (label, z, u["id"]))
            d.commit()
            log(u["username"], fqdn(label, z), "", src, "créé", "Hôte")
            h = d.execute("SELECT * FROM hosts WHERE label=? AND zone=?", (label, z)).fetchone()
        try:
            changed = False
            for t, col, ip in (("A", "ipv4", v4), ("AAAA", "ipv6", v6)):
                if ip and ip != h[col]:
                    push(label, z, t, ip)
                    d.execute(f"UPDATE hosts SET {col}=?, updated=? WHERE id=?", (ip, now(), h["id"]))
                    d.commit()
                    changed = True
            shown = v4 or v6 or h["ipv4"] or h["ipv6"]
            out.append(f"{'good' if changed else 'nochg'} {shown}")
        except Exception:
            app.logger.exception("Erreur Technitium")
            out.append("dnserr")
    for n, r in zip(names, out):
        log(u["username"], n, v4 or v6 or "", src, r.split()[0])
    return text("\n".join(out))


# ---------- portail web ----------
MACROS = ('{% macro btn(url, label, ask="") %}<form class=i method=post action="{{ url }}"'
          '{% if ask %} onsubmit="return confirm(\'{{ ask }}\')"{% endif %}>'
          '<input type=hidden name=csrf value="{{ session.csrf }}"><button>{{ label }}</button></form>{% endmacro %}')

DEFAULT_CSS = """:root{color-scheme:light dark;--font:system-ui,sans-serif;--size:15px;--width:1200px;--accent:#2563eb;
--bg:Canvas;--fg:CanvasText;--link:LinkText;--border:#8884;--soft:#8882;--err:#d33;--ok:#2a8;--radius:3px}
body{font:var(--size) var(--font);max-width:var(--width);margin:2rem auto;padding:0 1rem;background:var(--bg);color:var(--fg)}
a{color:var(--link)}
table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid var(--border);padding:.4rem;text-align:left}
input,select,button{font:inherit;padding:.3rem}
form.i{display:inline}
nav{display:flex;align-items:center;gap:.2rem;flex-wrap:wrap;margin-bottom:1.5rem;padding-bottom:.6rem;border-bottom:1px solid var(--border)}
nav .brand{display:flex;align-items:center;gap:.5rem;font-weight:bold;margin-right:.8rem}
nav .brand img{height:28px;width:auto}
nav a{padding:.25rem .6rem;border-radius:var(--radius);text-decoration:none}
nav a.on{background:color-mix(in srgb,var(--accent) 18%,transparent);font-weight:600}
nav a.out{margin-left:auto}
body.auth{max-width:none;min-height:100vh;margin:0;padding:1rem;box-sizing:border-box;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at 20% 15%,color-mix(in srgb,var(--accent) 30%,var(--bg)),var(--bg) 65%)}
.card{width:100%;max-width:360px;box-sizing:border-box;padding:2rem 1.8rem;border:1px solid var(--border);border-top:4px solid var(--accent);border-radius:calc(var(--radius)*3);background:var(--bg);box-shadow:0 12px 40px #0004;animation:pop .35s ease-out}
.card .logo{display:block;max-width:180px;max-height:90px;margin:0 auto 1rem}
.card h2{margin:0 0 .3rem;text-align:center}
.card .welcome{margin:0 0 1.2rem;text-align:center;opacity:.7}
.card input{width:100%;box-sizing:border-box;padding:.55rem .7rem}
.card button.go{width:100%;padding:.6rem;border:0;border-radius:var(--radius);background:var(--accent);color:#fff;font-weight:600;cursor:pointer}
.card .pw{position:relative}
.card .pw input{padding-right:2.4rem}
.card .eye{position:absolute;right:.3rem;top:50%;transform:translateY(-50%);border:0;background:none;cursor:pointer;padding:.2rem .4rem}
.card .err{text-align:center;animation:shake .35s}
@keyframes pop{from{opacity:0;transform:translateY(12px) scale(.97)}to{opacity:1;transform:none}}
@keyframes shake{20%,60%{transform:translateX(-6px)}40%,80%{transform:translateX(6px)}}
@media (prefers-reduced-motion:reduce){.card,.card .err{animation:none}}
code{background:var(--soft);padding:0 .3rem}
.err{color:var(--err)}
.ok{color:var(--ok)}
fieldset{margin:1rem 0}
.row{display:flex;gap:.4rem;align-items:center;white-space:nowrap}
.dd{position:relative}
.dd summary{cursor:pointer;border:1px solid var(--border);border-radius:var(--radius);padding:.3rem .6rem;white-space:nowrap}
.ddm{position:absolute;z-index:5;margin-top:2px;background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:var(--radius);padding:.4rem .6rem;max-height:12rem;overflow:auto;min-width:100%}
.ddm label{display:block;white-space:nowrap}
.msgbox{width:100%;box-sizing:border-box;padding:.4rem;font:inherit;font-weight:bold}"""

BASE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>{{ title }}</title>
{% if brand.logo %}<link rel=icon href="/logo?v={{ brand.logo }}">{% endif %}
<style>""" + DEFAULT_CSS + """</style>
{% if brand.accent %}<style id=brand>:root{--accent:{{ brand.accent }}}</style>{% endif %}
{% if css %}<style id=custom>{{ css }}</style>{% endif %}
{% if auth %}<body class=auth>{% else %}<body>{% endif %}
{% if u %}<nav><span class=brand>{% if brand.logo %}<img src="/logo?v={{ brand.logo }}" alt="">{% endif %}{{ title }}</span>
<a href="/"{% if request.path == '/' %} class=on{% endif %}>Hôtes</a><a href="/logs"{% if request.path.startswith('/logs') %} class=on{% endif %}>Historique</a>{% if u.is_admin %}<a href="/admin"{% if request.path.startswith('/admin') %} class=on{% endif %}>Administration</a>{% endif %}
<a class=out href="/logout">Déconnexion ({{ u.username }})</a></nav>{% endif %}
{{ inner|safe }}"""


def custom_css():
    css = cfg().get("custom_css", "")
    return Markup(re.sub(r"</\s*style", "", css, flags=re.I)) if css else ""


CSRF = '<input type=hidden name=csrf value="{{ session.csrf }}">'

CARD_HEAD = ("""<div class=card>{% if logo %}<img class=logo src="/logo?v={{ logo }}" alt="">{% endif %}"""
             """<h2>{{ title }}</h2>""")
SETUP = CARD_HEAD + f"""<p class=welcome>Première installation : compte administrateur</p>
<form method=post>{CSRF}<p><input name=username placeholder="Identifiant" required autofocus>
<p><input name=password type=password placeholder="Mot de passe (8 car. min)" minlength=8 required>
<p><button class=go>Créer</button></form></div>"""

LOGIN = CARD_HEAD + f"""<p class=welcome>{{{{ welcome or 'Connexion' }}}}</p>{{% if err %}}<p class=err>{{{{ err }}}}</p>{{% endif %}}
<form method=post>{CSRF}<p><input name=username placeholder="Identifiant" required autofocus autocomplete=username>
<p class=pw><input id=pw name=password type=password placeholder="Mot de passe" required autocomplete=current-password><button type=button class=eye aria-label="Afficher le mot de passe" onclick="var i=document.getElementById('pw');i.type=i.type=='password'?'text':'password'">&#128065;</button>
<p><button class=go>Entrer</button></form></div>"""

HOME = f"""<h2>Hôtes DNS</h2>
{{% if msg %}}<p class=err>{{{{ msg }}}}</p>{{% endif %}}
<form method=get><input name=q value="{{{{ q }}}}" placeholder="Rechercher"> <button>OK</button></form>
<table><tr><th>Nom<th>Propriétaire<th>IPv4<th>IPv6<th>Dernière MAJ{{% if u.is_admin %}}<th>{{% endif %}}</tr>
{{% for h in hosts %}}<tr><td>{{{{ h.label }}}}.{{{{ h.zone }}}}<td>{{{{ h.owner or '' }}}}<td>{{{{ h.ipv4 or '—' }}}}
<td>{{{{ h.ipv6 or '—' }}}}<td>{{{{ h.updated or '—' }}}}
{{% if u.is_admin %}}<td>{{{{ btn('/host/%d/delete' % h.id, 'Supprimer', 'Supprimer cet hôte ?') }}}}{{% endif %}}</tr>
{{% else %}}<tr><td colspan=6>Aucun hôte</tr>{{% endfor %}}</table>
<p>{{{{ total }}}} hôte(s) · page {{{{ p }}}}/{{{{ pages }}}}
{{% if p > 1 %}}<a href="/?p={{{{ p - 1 }}}}&amp;q={{{{ q|urlencode }}}}">« Précédent</a>{{% endif %}}
{{% if p < pages %}}<a href="/?p={{{{ p + 1 }}}}&amp;q={{{{ q|urlencode }}}}">Suivant »</a>{{% endif %}}
{{% if (u.is_admin or u.can_create) and myzones %}}<h3>Nouvel hôte</h3>
<form method=post action=/host/create>{CSRF}<input name=label placeholder=nom required pattern="[A-Za-z0-9-]+">
<select name=zone>{{% for z in myzones %}}<option>{{{{ z }}}}{{% endfor %}}</select>
{{% if u.is_admin %}}<select name=user_id>{{% for x in users %}}<option value="{{{{ x.id }}}}">{{{{ x.username }}}}{{% endfor %}}</select>{{% endif %}}
<button>Créer</button></form>{{% endif %}}
<h3>Mon compte / client DynDNS</h3>
{{% if newkey %}}<p class=ok>Nouvelle clé DynDNS (affichée une seule fois) : <code>{{{{ newkey }}}}</code>{{% endif %}}
<p>Serveur : <code>{{{{ host }}}}</code> · utilisateur : <code>{{{{ u.username }}}}</code> · mot de passe du client : la clé DynDNS
<p>Test : <code>curl -u {{{{ u.username }}}}:CLE "http://{{{{ host }}}}/nic/update?hostname=nom.{{{{ myzones[0] if myzones else 'zone' }}}}&amp;myip=1.2.3.4"</code>
<p>{{{{ btn('/me/key', 'Régénérer ma clé DynDNS', 'La clé actuelle cessera de fonctionner. Continuer ?') }}}}
<form method=post action=/me/password>{CSRF}<input name=current type=password placeholder="Mot de passe actuel" required>
<input name=password type=password placeholder="Nouveau (8 car. min)" minlength=8 required><button>Changer mon mot de passe</button></form>"""

ADMIN_HEAD = """<h2>Administration</h2>
<p>{% if tab == 'users' %}<b>Utilisateurs</b>{% else %}<a href="/admin/users">Utilisateurs</a>{% endif %} ·
{% if tab == 'dns' %}<b>DNS (Technitium)</b>{% else %}<a href="/admin/dns">DNS (Technitium)</a>{% endif %} ·
{% if tab == 'css' %}<b>Apparence</b>{% else %}<a href="/admin/apparence">Apparence</a>{% endif %}</p>
<p><input id=msgbox class=msgbox readonly aria-label="Messages" value="{{ msg or '' }}"></p>"""

ADMIN_SCRIPT = """<script>
function csrf() { return document.querySelector('input[name=csrf]').value; }
function copyZone(b) {
  var d = b.dataset, f = document.getElementById('addzone');
  f.url.value = d.url; f.ttl.value = d.ttl; f.token.value = ''; f.reuse.value = d.zone;
  f.token.placeholder = 'Token (vide = réutiliser)';
  document.getElementById('reuseinfo').textContent = 'Token réutilisé depuis ' + d.zone;
  f.zone.focus();
}
function copyTok(b) {
  fetch('/admin/zone/' + encodeURIComponent(b.dataset.zone) + '/token',
        { method: 'POST', body: new URLSearchParams({ csrf: csrf() }) })
    .then(function (r) { if (!r.ok) { throw 0; } return r.text(); })
    .then(function (t) {
      function fb() {
        var a = document.createElement('textarea'); a.value = t; document.body.appendChild(a); a.select();
        var ok = false; try { ok = document.execCommand('copy'); } catch (e) { }
        document.body.removeChild(a);
        if (ok) { alert('Token copié'); } else { prompt('Copie le token :', t); }
      }
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(t).then(function () { alert('Token copié'); }, fb);
      } else { fb(); }
    })
    .catch(function () { alert('Impossible de récupérer le token'); });
}
</script>"""


ADMIN_DNS = ADMIN_HEAD + f"""
<h3>Zones et serveurs Technitium</h3>
<table><tr><th>Zone<th>URL API<th>Token<th>TTL<th></tr>
{{% for z in zrows %}}<tr><td>{{{{ z.zone }}}}
<td><input form="f{{{{ loop.index }}}}" name=url value="{{{{ z.url }}}}" size=28>
<td><input form="f{{{{ loop.index }}}}" name=token type=password placeholder="inchangé" size=16>
<td><input form="f{{{{ loop.index }}}}" name=ttl type=number min=1 value="{{{{ z.ttl }}}}" style="width:5em">
<td><form id="f{{{{ loop.index }}}}" class=i method=post action="/admin/zone/{{{{ z.zone }}}}/save">{CSRF}<button>Enregistrer</button></form>
{{{{ btn('/admin/zone/%s/show_token' % z.zone, 'Voir le token') }}}}
<button type=button data-zone="{{{{ z.zone }}}}" onclick="copyTok(this)">Copier le token</button>
<button type=button data-zone="{{{{ z.zone }}}}" data-url="{{{{ z.url }}}}" data-ttl="{{{{ z.ttl }}}}" onclick="copyZone(this)">Dupliquer</button>
{{{{ btn('/admin/zone/%s/delete' % z.zone, 'Supprimer', 'Supprimer cette zone ?') }}}}</tr>
{{% else %}}<tr><td colspan=5>Aucune zone</tr>{{% endfor %}}</table>
<h3>Ajouter une zone</h3>
<form id=addzone method=post action=/admin/zone>{CSRF}<input type=hidden name=reuse>
<input name=zone placeholder="dyn.domain.fr" required> <input name=url placeholder="http://technitium:5380" size=28 required>
<input name=token type=password placeholder="Token API" size=16>
<input name=ttl type=number min=1 value=60 style="width:5em"> <button>Ajouter</button> <span id=reuseinfo></span></form>
<h3>Général</h3>
<form method=post action=/admin/settings>{CSRF}
<label><input type=checkbox name=trust_proxy {{% if c.trust_proxy == '1' %}}checked{{% endif %}} {{% if 'trust_proxy' in locked %}}disabled{{% endif %}}>
Faire confiance à X-Forwarded-For (derrière BunkerWeb)</label> <button>Enregistrer</button></form>""" + ADMIN_SCRIPT


ADMIN_CSS = ADMIN_HEAD + f"""<h3>Identité visuelle</h3>
<form method=post action=/admin/apparence enctype=multipart/form-data>{CSRF}<input type=hidden name=form value=brand>
<p>Logo (PNG, JPG, WebP ou SVG, 200 Ko max) : {{% if logo %}}<img src="/logo?v={{{{ logo }}}}" alt="" style="height:28px;vertical-align:middle"> {{% endif %}}<input type=file name=logo accept="image/png,image/jpeg,image/webp,image/svg+xml">
{{% if logo %}}<label><input type=checkbox name=remove_logo value=1> Supprimer le logo</label>{{% endif %}}
<p><label>Couleur d'accent <input type=color name=accent value="{{{{ accent_val or '#2563eb' }}}}"></label>
<label><input type=checkbox name=accent_default value=1> Couleur par défaut</label>
<p><label>Texte d'accueil de la connexion <input name=welcome value="{{{{ welcome }}}}" maxlength=120 size=50 placeholder="Connexion"></label>
<p><button>Enregistrer</button></form>
<h3>CSS personnalisé</h3>
<p>Ce CSS est appliqué après le style par défaut, sur toutes les pages. Variables : <code>--accent</code> <code>--font</code> <code>--size</code> <code>--width</code> <code>--bg</code> <code>--fg</code> <code>--link</code> <code>--border</code> <code>--soft</code> <code>--err</code> <code>--ok</code> <code>--radius</code>
<form method=post action=/admin/apparence>{CSRF}
<p><textarea id=cssbox name=css rows=18 style="width:100%;box-sizing:border-box;font-family:monospace">{{{{ css }}}}</textarea>
<div class=row><button>Enregistrer</button>
<button type=button onclick="loadDefaultCss()">Charger le CSS par défaut</button>
<button name=reset value=1 onclick="return confirm('Supprimer le CSS personnalisé ?')">Réinitialiser</button></div></form>
<script>
var DEFAULT_CSS = {{{{ default_css|tojson }}}};
function loadDefaultCss() {{ document.getElementById('cssbox').value = DEFAULT_CSS; }}
</script>"""


ADMIN_USERS_SCRIPT = """<script>
function fetchKey(b) {
  var c = document.querySelector('input[name=csrf]').value;
  return fetch('/admin/user/' + b.dataset.id + '/key', { method: 'POST', body: new URLSearchParams({ csrf: c }) })
    .then(function (r) { if (!r.ok) { throw 0; } return r.text(); });
}
function showKey(b) {
  var m = document.getElementById('msgbox');
  fetchKey(b).then(function (t) { m.value = 'Clé DynDNS de ' + b.dataset.user + ' : ' + t; })
    .catch(function () { m.value = 'Clé non récupérable : utilise « Régénérer »'; });
}
function copyKey(b) {
  fetchKey(b).then(function (t) {
    function fb() {
      var a = document.createElement('textarea'); a.value = t; document.body.appendChild(a); a.select();
      var ok = false; try { ok = document.execCommand('copy'); } catch (e) { }
      document.body.removeChild(a);
      if (ok) { alert('Clé copiée'); } else { prompt('Copie la clé :', t); }
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(t).then(function () { alert('Clé copiée'); }, fb);
    } else { fb(); }
  }).catch(function () { alert('Clé non récupérable : utilise « Régénérer »'); });
}
document.addEventListener('click', function (e) {
  document.querySelectorAll('details.dd[open]').forEach(function (d) {
    if (!d.contains(e.target)) { d.removeAttribute('open'); }
  });
});
document.addEventListener('change', function (e) {
  var d = e.target.closest('details.dd');
  if (!d) { return; }
  var n = d.querySelectorAll('input:checked').length, t = d.querySelectorAll('input[type=checkbox]').length;
  d.querySelector('summary').textContent = n + '/' + t + ' zone(s)';
});
</script>"""

ADMIN_USERS = ADMIN_HEAD + f"""<h3>Utilisateurs</h3>
<table><tr><th>Utilisateur<th>Création d'hôtes<th>Actif<th>Zones<th>Clé DynDNS<th></tr>
{{% for x in users %}}<tr><td>{{{{ x.username }}}}{{% if x.is_admin %}} (admin){{% endif %}}
<td>{{{{ btn('/admin/user/%d/toggle_create' % x.id, 'Oui' if x.can_create else 'Non') }}}}
<td>{{{{ btn('/admin/user/%d/toggle_active' % x.id, 'Oui' if x.active else 'Non') }}}}
<td>{{% if x.is_admin %}}toutes{{% else %}}<form class=row method=post action="/admin/user/{{{{ x.id }}}}/zones">{CSRF}
<details class=dd><summary>{{{{ uz.get(x.id, [])|length }}}}/{{{{ zones|length }}}} zone(s)</summary><div class=ddm>
{{% for z in zones %}}<label><input type=checkbox name=zones value="{{{{ z }}}}" {{% if z in uz.get(x.id, []) %}}checked{{% endif %}}> {{{{ z }}}}</label>{{% endfor %}}
</div></details><button>OK</button></form>{{% endif %}}
<td><div class=row>{{% if x.key_enc %}}<button type=button data-id="{{{{ x.id }}}}" data-user="{{{{ x.username }}}}" onclick="showKey(this)">Voir</button>
<button type=button data-id="{{{{ x.id }}}}" onclick="copyKey(this)">Copier</button>{{% else %}}{{{{ 'définie' if x.key_hash else '—' }}}}{{% endif %}}
{{{{ btn('/admin/user/%d/regen_key' % x.id, 'Régénérer') }}}}</div>
<td><div class=row><form class=row method=post action="/admin/user/{{{{ x.id }}}}/password">{CSRF}
<input name=password type=password placeholder="nouveau mot de passe" minlength=8 required><button>OK</button></form>
{{{{ btn('/admin/user/%d/delete' % x.id, 'Supprimer', 'Supprimer cet utilisateur ?') }}}}</div></tr>{{% endfor %}}</table>
<h3>Nouvel utilisateur</h3><form class=row method=post action=/admin/user>{CSRF}
<input name=username placeholder=Identifiant required><input name=password type=password placeholder="Mot de passe" minlength=8 required>
<label><input type=checkbox name=can_create> peut créer des hôtes</label>
<details class=dd><summary>0/{{{{ zones|length }}}} zone(s)</summary><div class=ddm>
{{% for z in zones %}}<label><input type=checkbox name=zones value="{{{{ z }}}}"> {{{{ z }}}}</label>{{% endfor %}}
</div></details><button>Créer</button></form>""" + ADMIN_USERS_SCRIPT


def me():
    uid = session.get("uid")
    if not uid:
        return None
    return db().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()


def brand():
    c = cfg()
    r = db().execute("SELECT ver FROM assets WHERE name='logo'").fetchone()
    acc = c.get("accent", "")
    return {"logo": r["ver"] if r else "", "welcome": c.get("welcome", ""),
            "accent": acc if re.fullmatch(r"#[0-9a-fA-F]{6}", acc or "") else ""}


def page(body, **ctx):
    b = brand()
    inner = render_template_string(MACROS + body, u=me(), title=APP_TITLE, logo=b["logo"], welcome=b["welcome"],
                                   accent_val=b["accent"], **ctx)
    return render_template_string(BASE, inner=inner, u=me(), title=APP_TITLE, css=custom_css(), brand=b,
                                  auth=ctx.get("auth"))


def admin_only():
    if not me()["is_admin"]:
        abort(403)


@app.before_request
def guard():
    if request.path in ("/nic/update", "/update"):
        return None
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST" and not secrets.compare_digest(request.form.get("csrf", ""), session["csrf"]):
        abort(400)
    if not db().execute("SELECT 1 FROM users").fetchone() and request.path != "/setup":
        return redirect("/setup")
    if request.path not in ("/login", "/setup", "/logo") and not me():
        return redirect("/login")
    return None


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if db().execute("SELECT 1 FROM users").fetchone():
        abort(404)
    if request.method == "POST":
        u, p = request.form["username"].strip(), request.form["password"]
        if u and len(p) >= 8:
            db().execute("INSERT INTO users(username, pw, key_hash, key_enc, is_admin, can_create) VALUES(?, ?, ?, ?, 1, 1)",
                         (u, generate_password_hash(p), *new_key()[1:]))
            db().commit()
            log(u, u, "", client_ip(), "administrateur créé", "Utilisateur")
            return redirect("/login")
    return page(SETUP, auth=True)


@app.route("/login", methods=["GET", "POST"])
def login():
    err = ""
    if request.method == "POST":
        key = "web:" + client_ip()
        if blocked(key):
            log_blocked(key, request.form.get("username", ""), client_ip(), "Connexion")
            err = "Trop de tentatives, réessaie dans 15 minutes"
        else:
            r = db().execute("SELECT * FROM users WHERE username=? AND active=1",
                             (request.form["username"],)).fetchone()
            if r and check_password_hash(r["pw"], request.form["password"]):
                FAILS.pop(key, None)
                session["uid"] = r["id"]
                session.permanent = True
                log(r["username"], "", "", client_ip(), "ok", "Connexion")
                return redirect("/")
            fail(key)
            log(request.form.get("username", ""), "", "", client_ip(), "échec", "Connexion")
            err = "Identifiants invalides"
    return page(LOGIN, err=err, auth=True)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/")
def home():
    u = me()
    q = request.args.get("q", "").strip().lower()
    p = max(request.args.get("p", 1, type=int), 1)
    like = f"%{q}%"
    zs = user_zones(u)
    scope, sargs = ("", []) if u["is_admin"] else (f" AND h.zone IN ({','.join('?' * len(zs))})", zs)
    base = ("FROM hosts h LEFT JOIN users u ON u.id=h.user_id "
            "WHERE (h.label LIKE ? OR u.username LIKE ? OR h.zone LIKE ?)" + scope)
    args = [like, like, like] + sargs
    total = db().execute("SELECT COUNT(*) " + base, args).fetchone()[0]
    hosts = db().execute("SELECT h.*, u.username AS owner " + base + " ORDER BY h.zone, h.label LIMIT ? OFFSET ?",
                         args + [PER_PAGE, (p - 1) * PER_PAGE]).fetchall()
    users = db().execute("SELECT id, username FROM users WHERE active=1").fetchall() if u["is_admin"] else []
    return page(HOME, hosts=hosts, users=users, myzones=zs, host=request.host,
                msg=session.pop("msg", ""), newkey=session.pop("newkey", ""), q=q, p=p, total=total,
                pages=max((total + PER_PAGE - 1) // PER_PAGE, 1))


@app.route("/host/create", methods=["POST"])
def host_create():
    u = me()
    if not (u["is_admin"] or u["can_create"]):
        abort(403)
    label = request.form["label"].strip().lower()
    z = request.form.get("zone", "")
    uid = int(request.form.get("user_id") or u["id"]) if u["is_admin"] else u["id"]
    if not LABEL.match(label):
        session["msg"] = "Nom invalide"
        audit("refusé : nom invalide", label[:80], "Hôte")
        return redirect("/")
    owner = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not owner or z not in user_zones(owner):
        session["msg"] = "Zone non autorisée pour cet utilisateur"
        audit("refusé : zone non autorisée", fqdn(label, z)[:120], "Hôte", owner["username"] if owner else None)
        return redirect("/")
    try:
        db().execute("INSERT INTO hosts(label, zone, user_id) VALUES(?, ?, ?)", (label, z, uid))
        db().commit()
        audit("créé", fqdn(label, z), "Hôte", owner["username"])
    except sqlite3.IntegrityError:
        session["msg"] = "Nom déjà utilisé dans cette zone"
        audit("refusé : nom déjà utilisé", fqdn(label, z), "Hôte", owner["username"])
    return redirect("/")


@app.route("/host/<int:i>/delete", methods=["POST"])
def host_delete(i):
    admin_only()
    h = db().execute("SELECT * FROM hosts WHERE id=?", (i,)).fetchone()
    if h:
        res = "supprimé"
        try:
            drop(h)
        except Exception as e:
            session["msg"] = f"Technitium : {e}"
            res = "supprimé (erreur Technitium)"
        db().execute("DELETE FROM hosts WHERE id=?", (i,))
        db().commit()
        ow = db().execute("SELECT username FROM users WHERE id=?", (h["user_id"],)).fetchone() if h["user_id"] else None
        audit(res, fqdn(h["label"], h["zone"]), "Hôte", ow["username"] if ow else None)
    return redirect("/")


def users_ctx():
    uz = {}
    for r in db().execute("SELECT user_id, zone FROM user_zones"):
        uz.setdefault(r["user_id"], []).append(r["zone"])
    return dict(users=db().execute("SELECT * FROM users ORDER BY username").fetchall(), zones=zones(), uz=uz)


@app.route("/admin")
def admin():
    admin_only()
    return redirect("/admin/users")


@app.route("/admin/users")
def admin_users():
    admin_only()
    return page(ADMIN_USERS, tab="users", msg=session.pop("msg", ""), **users_ctx())


@app.route("/admin/dns")
def admin_dns():
    admin_only()
    return page(ADMIN_DNS, zrows=zone_rows(), c=cfg(), locked=locked_keys(), tab="dns", msg=session.pop("msg", ""))


@app.route("/admin/settings", methods=["POST"])
def admin_settings():
    admin_only()
    if "trust_proxy" not in locked_keys():
        setcfg("trust_proxy", "1" if request.form.get("trust_proxy") else "0")
        audit("activé" if request.form.get("trust_proxy") else "désactivé", "trust_proxy", "Réglages")
    session["msg"] = "Enregistré"
    return redirect("/admin/dns")


def check_zone(z):
    _zones.discard(z)
    try:
        ensure_zone(z)
        return f"Zone {z} enregistrée et prête"
    except Exception as e:
        return f"Zone {z} enregistrée, mais Technitium répond : {e}"


@app.route("/admin/zone", methods=["POST"])
def admin_zone_add():
    admin_only()
    f = request.form
    zs = parse_zones(f["zone"])
    url, token = f["url"].strip(), f["token"].strip()
    src = zone_cfg(f.get("reuse", ""))
    if len(zs) != 1 or not url.startswith(("http://", "https://")) or not (token or src):
        session["msg"] = "Zone, URL (http://…) et token obligatoires"
        audit("refusé : champs invalides", f["zone"].strip()[:120], "Zone")
        return redirect("/admin/dns")
    z = zs[0]
    try:
        pos = (db().execute("SELECT MAX(position) FROM dns_zones").fetchone()[0] or 0) + 1
        db().execute("INSERT INTO dns_zones VALUES(?, ?, ?, ?, ?)",
                     (z, url, fernet().encrypt(token.encode()).decode() if token else src["token_enc"],
                      f.get("ttl", type=int) or 60, pos))
        db().commit()
    except sqlite3.IntegrityError:
        session["msg"] = "Zone déjà existante"
        audit("refusé : zone déjà existante", z, "Zone")
        return redirect("/admin/dns")
    audit("ajoutée", z, "Zone")
    session["msg"] = check_zone(z)
    return redirect("/admin/dns")


@app.route("/admin/zone/<zone>/<a>", methods=["POST"])
def admin_zone(zone, a):
    admin_only()
    if not zone_cfg(zone):
        abort(404)
    d, f = db(), request.form
    if a == "save":
        url = f["url"].strip()
        if not url.startswith(("http://", "https://")):
            session["msg"] = "URL invalide"
            audit("refusé : URL invalide", zone, "Zone")
            return redirect("/admin/dns")
        d.execute("UPDATE dns_zones SET url=?, ttl=? WHERE zone=?", (url, f.get("ttl", type=int) or 60, zone))
        if f.get("token", "").strip():
            d.execute("UPDATE dns_zones SET token_enc=? WHERE zone=?",
                      (fernet().encrypt(f["token"].strip().encode()).decode(), zone))
        d.commit()
        audit("modifiée (URL, TTL" + (", token" if f.get("token", "").strip() else "") + ")", zone, "Zone")
        session["msg"] = check_zone(zone)
    elif a in ("show_token", "token"):
        try:
            tok = fernet().decrypt(zone_cfg(zone)["token_enc"].encode()).decode()
        except Exception:
            tok = None
        audit("token copié" if a == "token" else "token affiché", zone, "Zone")
        if a == "token":
            return text(tok) if tok else ("", 404)
        msg = f"Token de {zone} : {tok}" if tok else "Token illisible : ressaisis-le"
        return page(ADMIN_DNS, zrows=zone_rows(), c=cfg(), locked=locked_keys(), tab="dns", msg=msg)
    elif a == "delete":
        n = d.execute("SELECT COUNT(*) FROM hosts WHERE zone=?", (zone,)).fetchone()[0]
        if n:
            session["msg"] = f"{n} hôte(s) existent dans {zone} : supprime-les d'abord"
            audit("refusé : hôtes présents", zone, "Zone")
        else:
            d.execute("DELETE FROM dns_zones WHERE zone=?", (zone,))
            d.execute("DELETE FROM user_zones WHERE zone=?", (zone,))
            d.commit()
            audit("supprimée", zone, "Zone")
            session["msg"] = f"Zone {zone} supprimée"
    return redirect("/admin/dns")


@app.route("/admin/user", methods=["POST"])
def admin_user_create():
    admin_only()
    f = request.form
    if not f["username"].strip() or len(f["password"]) < 8:
        session["msg"] = "Identifiant ou mot de passe (8 car. min) invalide"
        audit("refusé : identifiant ou mot de passe invalide", f["username"].strip()[:64], "Utilisateur")
        return redirect("/admin/users")
    k, h, e = new_key()
    try:
        cur = db().execute("INSERT INTO users(username, pw, key_hash, key_enc, can_create) VALUES(?, ?, ?, ?, ?)",
                     (f["username"].strip(), generate_password_hash(f["password"]), h, e,
                      1 if f.get("can_create") else 0))
        for z in f.getlist("zones"):
            if z in zones():
                db().execute("INSERT OR IGNORE INTO user_zones VALUES(?, ?)", (cur.lastrowid, z))
        db().commit()
        zl = [z for z in f.getlist("zones") if z in zones()]
        audit("créé" + (f" (zones : {', '.join(zl)})" if zl else "") + (", création d'hôtes autorisée" if f.get("can_create") else ""),
              f["username"].strip(), "Utilisateur", f["username"].strip())
        session["msg"] = f"Utilisateur créé. Clé DynDNS (affichée une seule fois) : {k}"
    except sqlite3.IntegrityError:
        session["msg"] = "Utilisateur existant"
        audit("refusé : utilisateur existant", f["username"].strip()[:64], "Utilisateur")
    return redirect("/admin/users")


@app.route("/admin/user/<int:i>/<a>", methods=["POST"])
def admin_user(i, a):
    admin_only()
    d = db()
    tr = d.execute("SELECT username FROM users WHERE id=?", (i,)).fetchone()
    target = tr["username"] if tr else ""

    def au(result):
        audit(result, target, "Utilisateur", target)

    if i == me()["id"] and a in ("toggle_active", "delete"):
        session["msg"] = "Impossible sur son propre compte"
        au("refusé : impossible sur son propre compte")
        return redirect("/admin/users")
    if a == "toggle_create":
        d.execute("UPDATE users SET can_create=1-can_create WHERE id=?", (i,))
        r = d.execute("SELECT can_create FROM users WHERE id=?", (i,)).fetchone()
        au("création d'hôtes " + ("autorisée" if r and r["can_create"] else "retirée"))
    elif a == "toggle_active":
        d.execute("UPDATE users SET active=1-active WHERE id=?", (i,))
        r = d.execute("SELECT active FROM users WHERE id=?", (i,)).fetchone()
        au("compte " + ("activé" if r and r["active"] else "désactivé"))
    elif a == "zones":
        d.execute("DELETE FROM user_zones WHERE user_id=?", (i,))
        zl = []
        for z in request.form.getlist("zones"):
            if z in zones():
                d.execute("INSERT OR IGNORE INTO user_zones VALUES(?, ?)", (i, z))
                zl.append(z)
        au("zones : " + (", ".join(zl) if zl else "aucune"))
    elif a == "key":
        r = d.execute("SELECT key_enc FROM users WHERE id=?", (i,)).fetchone()
        au("clé copiée")
        try:
            return text(fernet().decrypt(r["key_enc"].encode()).decode())
        except Exception:
            return ("", 404)
    elif a == "show_key":
        r = d.execute("SELECT username, key_enc FROM users WHERE id=?", (i,)).fetchone()
        au("clé affichée")
        try:
            k = fernet().decrypt(r["key_enc"].encode()).decode()
        except Exception:
            k = None
        msg = f"Clé DynDNS de {r['username']} : {k}" if k else "Clé non récupérable : utilise « Régénérer »"
        return page(ADMIN_USERS, tab="users", msg=msg, **users_ctx())
    elif a == "regen_key":
        k, h, e = new_key()
        d.execute("UPDATE users SET key_hash=?, key_enc=? WHERE id=?", (h, e, i))
        au("clé régénérée")
        session["msg"] = f"Nouvelle clé DynDNS (affichée une seule fois) : {k}"
    elif a == "password" and len(request.form.get("password", "")) >= 8:
        d.execute("UPDATE users SET pw=? WHERE id=?", (generate_password_hash(request.form["password"]), i))
        au("mot de passe changé")
    elif a == "delete":
        d.execute("UPDATE hosts SET user_id=NULL WHERE user_id=?", (i,))
        d.execute("DELETE FROM user_zones WHERE user_id=?", (i,))
        d.execute("DELETE FROM users WHERE id=?", (i,))
        au("supprimé")
    d.commit()
    return redirect("/admin/users")


LOGS = """<h2>Historique (UTC)</h2>
<form method=get><input name=q value="{{ q }}" placeholder="Rechercher (date, utilisateur, type, objet, IP, résultat)" size=55>
<button>OK</button>{% if q %} <a href="/logs">Effacer</a>{% endif %}</form>
<table><tr><th>Date<th>Utilisateur<th>Type<th>Objet<th>IP envoyée<th>IP client<th>Résultat</tr>
{% for r in rows %}<tr><td>{{ r.ts }}<td>{{ r.username }}<td>{{ r.type or 'Mise à jour DNS' }}<td>{{ r.hostname }}<td>{{ r.ip }}<td>{{ r.src }}<td>{{ r.result }}</tr>
{% else %}<tr><td colspan=7>Aucune entrée</tr>{% endfor %}</table>
<p>Page {{ p }}{% if p > 1 %} <a href="/logs?p={{ p - 1 }}&amp;q={{ q|urlencode }}">« Précédent</a>{% endif %}{% if more %} <a href="/logs?p={{ p + 1 }}&amp;q={{ q|urlencode }}">Suivant »</a>{% endif %}
<p>Conservation : {{ days }} jours."""


@app.route("/logs")
def logs():
    u = me()
    p = max(request.args.get("p", 1, type=int), 1)
    q = request.args.get("q", "").strip()
    cols = ("ts", "username", "type", "hostname", "ip", "src", "result")
    conds, args = [], []
    if not u["is_admin"]:
        conds.append("(username=? OR about=?)")
        args += [u["username"], u["username"]]
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        conds.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols) + ")")
        args += [like] * len(cols)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    rows = db().execute(f"SELECT * FROM logs {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                        args + [101, (p - 1) * 100]).fetchall()
    return page(LOGS, rows=rows[:100], more=len(rows) > 100, p=p, q=q, days=LOG_DAYS)


@app.route("/me/key", methods=["POST"])
def me_key():
    k, h, e = new_key()
    db().execute("UPDATE users SET key_hash=?, key_enc=? WHERE id=?", (h, e, me()["id"]))
    db().commit()
    audit("clé régénérée", me()["username"])
    session["newkey"] = k
    return redirect("/")


@app.route("/me/password", methods=["POST"])
def me_password():
    u, f = me(), request.form
    if check_password_hash(u["pw"], f["current"]) and len(f["password"]) >= 8:
        db().execute("UPDATE users SET pw=? WHERE id=?", (generate_password_hash(f["password"]), u["id"]))
        db().commit()
        audit("mot de passe changé", u["username"])
        session["msg"] = "Mot de passe modifié"
    else:
        session["msg"] = "Mot de passe actuel incorrect ou nouveau trop court"
        audit("échec : mot de passe actuel incorrect ou nouveau trop court", u["username"])
    return redirect("/")


@app.after_request
def secure_headers(r):
    r.headers.setdefault("X-Frame-Options", "DENY")
    r.headers.setdefault("X-Content-Type-Options", "nosniff")
    r.headers.setdefault("Referrer-Policy", "same-origin")
    return r


IMG_TYPES = ((b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"))


def sniff_image(data):
    for magic, mime in IMG_TYPES:
        if data.startswith(magic):
            return mime
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    try:
        head = data[:2000].decode("utf-8").lstrip("\ufeff \t\r\n").lower()
    except UnicodeDecodeError:
        return None
    if (head.startswith("<svg") or head.startswith("<?xml")) and b"<svg" in data.lower():
        return "image/svg+xml"
    return None


@app.route("/logo")
def logo():
    r = db().execute("SELECT mime, data FROM assets WHERE name='logo'").fetchone()
    if not r:
        abort(404)
    resp = Response(r["data"], mimetype=r["mime"])
    resp.headers["Cache-Control"] = "public, max-age=86400"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
    return resp


def save_brand():
    f, d = request.form, db()
    acc = f.get("accent", "").strip()
    if f.get("accent_default"):
        acc = ""
    if acc and not re.fullmatch(r"#[0-9a-fA-F]{6}", acc):
        session["msg"] = "Couleur invalide"
        return
    if acc != cfg().get("accent", ""):
        setcfg("accent", acc)
        audit("modifiée" if acc else "réinitialisée", "couleur d'accent", "Réglages")
    welcome = f.get("welcome", "").strip()[:120]
    if welcome != cfg().get("welcome", ""):
        setcfg("welcome", welcome)
        audit("modifié", "texte d'accueil", "Réglages")
    msg = "Enregistré"
    file = request.files.get("logo")
    if f.get("remove_logo"):
        d.execute("DELETE FROM assets WHERE name='logo'")
        d.commit()
        audit("supprimé", "logo", "Réglages")
    elif file and file.filename:
        data = file.read(LOGO_MAX + 1)
        mime = sniff_image(data)
        if len(data) > LOGO_MAX:
            msg = "Logo refusé : 200 Ko maximum"
        elif not mime:
            msg = "Logo refusé : PNG, JPG, WebP ou SVG uniquement"
        else:
            d.execute("INSERT OR REPLACE INTO assets VALUES('logo', ?, ?, ?)", (mime, data, sha(data.hex())[:12]))
            d.commit()
            audit("modifié", "logo", "Réglages")
    session["msg"] = msg


@app.route("/admin/apparence", methods=["GET", "POST"])
def admin_appearance():
    admin_only()
    if request.method == "POST":
        if request.form.get("form") == "brand":
            save_brand()
        elif request.form.get("reset"):
            setcfg("custom_css", "")
            session["msg"] = "CSS personnalisé supprimé"
            audit("supprimé", "CSS personnalisé", "Réglages")
        else:
            setcfg("custom_css", request.form.get("css", "")[:100000])
            session["msg"] = "CSS enregistré"
            audit("modifié", "CSS personnalisé", "Réglages")
        return redirect("/admin/apparence")
    return page(ADMIN_CSS, tab="css", css=cfg().get("custom_css", ""), default_css=DEFAULT_CSS,
                msg=session.pop("msg", ""))
