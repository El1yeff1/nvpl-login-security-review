#!/usr/bin/env python3
"""Build the NVPL Login Security Review PDF from real evidence files."""
import base64
import datetime
import html
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EV = os.path.join(ROOT, "evidence")
SHOTS = os.path.join(EV, "screenshots")
HTTP = os.path.join(EV, "http")
OUT_PDF = os.path.join(ROOT, "Nuran_Eliyev_NVPL_Cyber.pdf")


def img64(name):
    with open(os.path.join(SHOTS, name), "rb") as f:
        return "data:image/png;base64," + base64.b64encode(f.read()).decode()


def readtxt(name):
    with open(os.path.join(HTTP, name), encoding="utf-8") as f:
        return f.read().rstrip()


def esc(s):
    return html.escape(s)


def code_block(text, cls="code"):
    return f'<pre class="{cls}">{esc(text)}</pre>'


DATE = datetime.date.today().strftime("%d.%m.%Y")

# ---- vulnerable vs fixed code snippets (short, illustrative) ---------------
SQLI_BAD = """username = request.form["username"]
pw_hash  = md5_hex(request.form["password"])
query = ("SELECT id, username, role FROM users "
         f"WHERE username = '{username}' "
         f"AND password = '{pw_hash}'")
cur.execute(query)          # <-- istifadəçi girişi birbaşa sorğuda"""
SQLI_FIX = """username = request.form["username"]
password = request.form["password"]
cur.execute(
    "SELECT id, username, role, password "
    "FROM users WHERE username = ?",   # parametrli sorğu
    (username,))
row = cur.fetchone()
ok = bcrypt.checkpw(password.encode(), row[3].encode())"""

MD5_BAD = """import hashlib
def md5_hex(v):
    return hashlib.md5(v.encode()).hexdigest()
# saxlanır: duzsuz (unsalted) MD5
INSERT INTO users(..., password) VALUES(?, md5_hex(pw))"""
MD5_FIX = """import bcrypt
hashed = bcrypt.hashpw(pw.encode(),
                       bcrypt.gensalt(rounds=12))
# yoxlama:
bcrypt.checkpw(pw.encode(), stored_hash)"""

BF_BAD = """# heç bir rate-limit / gecikmə / kilid yoxdur
row = cur.fetchone()
if row:
    session["user"] = row[1]      # saysiz cəhd mümkündür"""
BF_FIX = """delay = _progressive_delay(_recent_failures(key))
if delay: time.sleep(delay)       # mərhələli gecikmə
if _locked_until.get(key,0) > now:
    return render(..., 429)        # yumşaq kilid
# açar = hesab + IP"""

ENUM_BAD = """if cur.fetchone():
    error = "Yanlis sifre"            # hesab MÖVCUDDUR
else:
    error = "Bele istifadeci yoxdur"  # hesab YOXDUR
except sqlite3.Error as exc:
    return f"SQL error: {exc}"        # verbose xəta"""
ENUM_FIX = """# tək, ümumi mesaj + həmişə bcrypt yoxlaması
dummy = b"$2b$12$" + b"C"*53
bcrypt.checkpw(pw.encode(), row_hash or dummy)
error = "İstifadəçi adı və ya şifrə yanlışdır\""""

CFG_BAD = """app.secret_key = "dev-secret-123"       # hardcoded
app.config.update(SESSION_COOKIE_HTTPONLY=False,
                  SESSION_COOKIE_SAMESITE=None,
                  SESSION_COOKIE_SECURE=False)
app.run(debug=True)                     # debug açıq"""
CFG_FIX = """app.secret_key = os.environ["NVPL_SECRET_KEY"] \\
    or secrets.token_hex(32)            # env-dən
app.config.update(SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=PROD)
# + CSRF token;  app.run(debug=False)"""

FINDINGS = [
    dict(
        n="01", title="SQL Injection (login bypass)", sev="Critical", sevcls="crit",
        cvss="9.8", vec="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        owasp="A03:2021 — Injection",
        yer="POST /login · parametr <code>username</code>",
        tesvir=("İstifadəçi girişi (<code>username</code>) birbaşa f-string ilə SQL "
                "sorğusuna əlavə olunur. Hücumçu sorğunu dəyişib şifrə yoxlamasını "
                "tamamilə yan keçə bilir."),
        sub=("Lab mühitində <code>admin' -- </code> girişi (boş şifrə ilə) server "
             "tərəfindən <b>302 → /dashboard</b> cavabı verdi və admin sessiyası "
             "yaradıldı. Baseline (düzgün istifadəçi + səhv şifrə) isə rədd olunur."),
        tesir=("İstənilən hesaba şifrəsiz giriş, verilənlər bazasının oxunması, "
               "tam hesab ələ keçirilməsi."),
        hell=("Parametrli sorğu (prepared statement) və ya ORM; minimum DB hüquqları; "
              "giriş validasiyası."),
        shot="03_sqli_dashboard.png",
        shotcap="SQLi nəticəsi: şifrəsiz admin paneli (admin / rol: admin).",
        http="01_sqli.txt", bad=SQLI_BAD, fix=SQLI_FIX,
    ),
    dict(
        n="02", title="Duzsuz (unsalted) MD5 şifrə saxlanması", sev="High", sevcls="high",
        cvss="7.5", vec="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        owasp="A02:2021 — Cryptographic Failures",
        yer="Verilənlər bazası · cədvəl <code>users.password</code>",
        tesvir=("Şifrələr duzsuz MD5 kimi saxlanır. MD5 sürətli və köhnəlmiş hash-dir; "
                "duz olmadığı üçün rainbow-table və lüğət hücumu ilə ani açılır."),
        sub=("DB dump edildi və hər üç hesabın hash-i ümumi lüğətlə dərhal açıldı "
             "(məs. <code>28db9e12…</code> = <code>md5('SuperSecret123')</code>). "
             "Düzəldilmiş baza bcrypt (duzlu) saxlayır."),
        tesir=("DB sızması zamanı bütün şifrələrin ani açılması; şifrə təkrarı "
               "səbəbilə digər sistemlərə keçid."),
        hell=("bcrypt / argon2 (duzlu, adaptiv qiymət); köhnə hash-lərin girişdə "
              "miqrasiyası."),
        shot=None, shotcap=None,
        http="02_md5.txt", bad=MD5_BAD, fix=MD5_FIX,
        note=("Bu zəiflik tək başına uzaqdan deyil, DB-yə çıxış əldə edildikdən "
              "(məs. #01 ilə) sonra realizə olunur; CVSS bunu nəzərə alır."),
    ),
    dict(
        n="03", title="Rate-limit yoxdur (brute-force)", sev="Medium", sevcls="med",
        cvss="5.9", vec="AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        owasp="A07:2021 — Identification & Authentication Failures",
        yer="POST /login — giriş cəhdlərinin sayı məhdudlaşdırılmır",
        tesvir=("Login heç bir rate-limit, gecikmə və ya kilidə malik deyil. Hücumçu "
                "saniyədə yüzlərlə şifrə yoxlaya bilir."),
        sub=("60 cəhdlik skript admin hesabını <b>15-ci cəhddə</b> açdı; effektiv "
             "sürət <b>≈25 700 cəhd/dəq</b>, heç bir boğulma (HTTP 429 = 0). "
             "Düzəldilmiş versiyada eyni hücum boğulur (aşağıda retest)."),
        tesir="Zəif şifrələrin avtomatik ələ keçirilməsi; credential-stuffing.",
        hell=("Mərhələli gecikmə + hesab/IP açarlı rate-limit + yumşaq kilid; "
              "CAPTCHA, MFA (Düşünmə hissəsinə bax)."),
        shot=None, shotcap=None,
        http="03_bruteforce_vuln.txt", bad=BF_BAD, fix=BF_FIX,
    ),
    dict(
        n="04", title="İstifadəçi enumerasiyası + verbose SQL xətası", sev="Low",
        sevcls="low", cvss="5.3", vec="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        owasp="A07:2021 — Identification & Auth Failures (və A05 — xəta sızması)",
        yer="POST /login — fərqli xəta mesajları və SQL xəta sızması",
        tesvir=("Mövcud istifadəçi (“Yanlis sifre”) ilə mövcud olmayan istifadəçi "
                "(“Bele istifadeci yoxdur”) üçün fərqli mesaj qaytarılır → hesab adları "
                "sayıla bilir. Pozulmuş girişdə həmçinin xam SQL xətası sızır."),
        sub=("<code>admin</code> → “Yanlis sifre”; <code>nosuchuser</code> → "
             "“Bele istifadeci yoxdur”. <code>admin'</code> → "
             "<code>SQL error: unrecognized token…</code>. Düzəlişdə hər iki halda "
             "eyni ümumi mesaj."),
        tesir=("Keçərli hesab siyahısının toplanması (brute-force/phishing üçün "
               "hazırlıq); texnologiya barədə məlumat sızması."),
        hell=("Bütün hallarda tək ümumi mesaj; xam xətaların gizlədilməsi (log-a "
              "yazmaq, istifadəçiyə yox); sabitləşdirilmiş cavab vaxtı."),
        shot="05_enum_absent.png",
        shotcap="Mövcud olmayan istifadəçi üçün fərqli mesaj (enumerasiya).",
        http="04_enum.txt", bad=ENUM_BAD, fix=ENUM_FIX,
        note=("CVSS baza balı 5.3-dür (yalnız məlumat sızması olduğu üçün), lakin "
              "biznes-təsiri aşağı olduğundan keyfiyyət riski <b>Low</b> təyin edilib."),
    ),
    dict(
        n="05", title="Təhlükəsizlik konfiqurasiyası (debug, secret, cookie, CSRF)",
        sev="Critical", sevcls="crit", cvss="9.1",
        vec="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        owasp="A05:2021 — Security Misconfiguration",
        yer="Tətbiq konfiqurasiyası (<code>app.py</code>)",
        tesvir=("Üç problem: (a) sabit kodlanmış <code>SECRET_KEY='dev-secret-123'</code> "
                "— sessiya cookie-si saxtalaşdırıla bilir; (b) cookie-də HttpOnly/"
                "SameSite/Secure yoxdur; (c) <code>debug=True</code> (Werkzeug interaktiv "
                "konsolu); CSRF müdafiəsi yoxdur."),
        sub=("Məlum secret ilə <b>heç bir giriş olmadan</b> admin sessiyası "
             "saxtalaşdırıldı → <code>GET /dashboard</code> HTTP 200, “admin” kimi daxil. "
             "Set-Cookie: HttpOnly/SameSite/Secure = yoxdur. Log-da “Debugger is active”. "
             "Düzəlişdə: random/env secret (saxta cookie rədd), HttpOnly+SameSite, "
             "CSRF-siz POST → HTTP 400."),
        tesir=("İstənilən istifadəçi kimi saxta sessiya; XSS ilə cookie oğurluğu; "
               "debug konsolu ilə potensial kod icrası (RCE)."),
        hell=("Secret env-dən; <code>debug=False</code>; HttpOnly+SameSite+Secure; "
              "CSRF token; icazəsiz məlumat ifşasının bağlanması."),
        shot=None, shotcap=None,
        http="07_misconfig.txt", bad=CFG_BAD, fix=CFG_FIX,
    ),
]

RETEST = readtxt("06_retest_fixed.txt") + "\n\n" + readtxt("06b_enum_retest_fixed.txt") \
    + "\n\n" + readtxt("03_bruteforce_fixed.txt") + "\n\n" + readtxt("05_realuser_fixed.txt") \
    + "\n\n" + readtxt("08_fixed_cookie.txt")

CSS = """
@page { size: A4; margin: 18mm 16mm 16mm 16mm;
  @bottom-center { content: "NV ProjectLab — Login Security Review · Nuran Eliyev"; font-size:8pt; color:#64748b; }
  @bottom-right  { content: "səh. " counter(page) " / " counter(pages); font-size:8pt; color:#64748b; } }
@page :first { margin:0; @bottom-center{content:""} @bottom-right{content:""} }
* { box-sizing:border-box; }
body { font-family:"DejaVu Sans", sans-serif; color:#1e293b; font-size:10.3pt; line-height:1.5; }
h1,h2,h3 { color:#0f172a; line-height:1.25; }
h2 { font-size:15pt; border-bottom:2px solid #2563eb; padding-bottom:4px; margin-top:26px; }
h3 { font-size:12pt; margin:16px 0 6px; }
a { color:#2563eb; }
code { font-family:"DejaVu Sans Mono", monospace; background:#eef2ff; padding:0 3px; border-radius:3px; font-size:9pt; }
pre.code { font-family:"DejaVu Sans Mono", monospace; font-size:7.8pt; line-height:1.35;
  background:#0f172a; color:#e2e8f0; padding:10px 12px; border-radius:6px; white-space:pre-wrap;
  word-break:break-word; overflow-wrap:anywhere; }
pre.ev { font-family:"DejaVu Sans Mono", monospace; font-size:7.6pt; line-height:1.35;
  background:#f1f5f9; color:#0f172a; padding:9px 11px; border-radius:6px; white-space:pre-wrap;
  word-break:break-word; overflow-wrap:anywhere; border:1px solid #e2e8f0; }
table { border-collapse:collapse; width:100%; font-size:9.3pt; margin:10px 0; }
th,td { border:1px solid #cbd5e1; padding:6px 8px; text-align:left; vertical-align:top; }
th { background:#1e293b; color:#fff; font-weight:600; }
tr:nth-child(even) td { background:#f8fafc; }
.cover { height:297mm; background:linear-gradient(140deg,#0f172a,#1e3a8a); color:#fff;
  padding:40mm 24mm; display:flex; flex-direction:column; }
.cover .kicker { letter-spacing:3px; font-size:11pt; color:#93c5fd; margin-bottom:6px; }
.cover h1 { color:#fff; font-size:34pt; margin:0 0 6px; }
.cover .sub { color:#cbd5e1; font-size:13pt; max-width:120mm; }
.cover .meta { margin-top:auto; font-size:11pt; color:#e2e8f0; }
.cover .meta b { color:#fff; }
.cover .chips { margin-top:18px; }
.chip { display:inline-block; border:1px solid #93c5fd; color:#dbeafe; border-radius:14px;
  padding:3px 12px; font-size:9.5pt; margin:3px 6px 3px 0; }
.finding { border:1px solid #cbd5e1; border-radius:8px; padding:0; margin:14px 0 20px;
  overflow:hidden; }
.fhead { display:flex; justify-content:space-between; align-items:center; padding:9px 14px;
  color:#fff; font-size:11.5pt; font-weight:700; }
.fhead .meta { font-size:9pt; font-weight:600; }
.crit { background:#b91c1c; } .high{ background:#c2410c; } .med{ background:#b45309; } .low{ background:#15803d; }
.fbody { padding:12px 14px; }
.row { margin:6px 0; } .row b.k { display:inline-block; min-width:62px; color:#1e293b; }
.badge { display:inline-block; border-radius:4px; padding:1px 7px; font-size:8.5pt; color:#fff; font-weight:600; }
.b-crit{background:#b91c1c}.b-high{background:#c2410c}.b-med{background:#b45309}.b-low{background:#15803d}
.codegrid { display:flex; gap:10px; margin-top:8px; }
.codegrid > div { flex:1; min-width:0; }
.codegrid h4 { margin:0 0 4px; font-size:9pt; }
.bad h4 { color:#b91c1c; } .good h4 { color:#15803d; }
.cap { font-size:8.3pt; color:#64748b; margin:4px 0 0; }
.shot { max-width:60%; max-height:230px; width:auto; border:1px solid #cbd5e1; border-radius:6px; margin-top:8px; display:block; }
.note { background:#fffbeb; border:1px solid #fcd34d; border-radius:6px; padding:7px 10px;
  font-size:9pt; margin-top:8px; }
.toc li { margin:3px 0; }
.ethics { background:#ecfdf5; border:1px solid #6ee7b7; border-radius:8px; padding:12px 16px; }
ul { margin:6px 0; padding-left:20px; } li { margin:2px 0; }
.small { font-size:8.8pt; color:#475569; }
"""

def finding_html(f):
    shot = ""
    if f.get("shot"):
        shot = (f'<img class="shot" src="{img64(f["shot"])}">'
                f'<p class="cap">Şəkil: {esc(f["shotcap"])}</p>')
    note = f'<div class="note">{f["note"]}</div>' if f.get("note") else ""
    return f"""
    <div class="finding">
      <div class="fhead {f['sevcls']}">
        <span>FINDING #{f['n']} — {esc(f['title'])}</span>
        <span class="meta">{f['sev'].upper()} · CVSS {f['cvss']}</span>
      </div>
      <div class="fbody">
        <div class="row"><b class="k">Yer</b> {f['yer']}</div>
        <div class="row"><b class="k">Təsvir</b> {f['tesvir']}</div>
        <div class="row"><b class="k">Sübut</b> {f['sub']}</div>
        <div class="row"><b class="k">Təsir</b> {f['tesir']}</div>
        <div class="row"><b class="k">Həll</b> {f['hell']}</div>
        <div class="row"><b class="k">CVSS</b> <code>CVSS:3.1/{f['vec']}</code> &nbsp;·&nbsp;
            <b>OWASP:</b> {esc(f['owasp'])}</div>
        {note}
        {shot}
        <div class="codegrid">
          <div class="bad"><h4>❌ Zəif kod</h4>{code_block(f['bad'])}</div>
          <div class="good"><h4>✅ Düzəldilmiş kod</h4>{code_block(f['fix'])}</div>
        </div>
        <h4 style="margin:12px 0 2px; font-size:9pt;">Real sübut (HTTP / çıxış):</h4>
        <pre class="ev">{esc(readtxt(f['http']))}</pre>
      </div>
    </div>"""

summary_rows = "".join(
    f"<tr><td>#{f['n']}</td><td>{esc(f['title'])}</td>"
    f"<td><span class='badge b-{f['sevcls']}'>{f['sev']}</span></td>"
    f"<td>{f['cvss']}</td><td>{esc(f['owasp'])}</td></tr>"
    for f in FINDINGS
)

html_doc = f"""<!doctype html><html lang="az"><head><meta charset="utf-8">
<style>{CSS}</style></head><body>

<div class="cover">
  <div class="kicker">NV PROJECTLAB · CYBERSECURITY · QƏBUL TAPŞIRIĞI</div>
  <h1>Login Security<br>Review</h1>
  <p class="sub">Login sisteminin təhlükəsizlik analizi, risk qiymətləndirməsi
     və həll yolları — zəif vs düzəldilmiş tətbiqin müqayisəsi.</p>
  <div class="chips">
    <span class="chip">5 zəiflik</span><span class="chip">Real istismar</span>
    <span class="chip">CVSS v3.1</span><span class="chip">OWASP Top 10 2021</span>
    <span class="chip">Before / After retest</span>
  </div>
  <div class="meta">
    <b>Namizəd:</b> Nuran Eliyev<br>
    <b>Sahə / səviyyə:</b> Cybersecurity · Junior<br>
    <b>Mühit:</b> Python + Flask + SQLite · yalnız localhost<br>
    <b>Tarix:</b> {DATE}
  </div>
</div>

<h2>1. Məzmun</h2>
<ol class="toc">
  <li>Scope və etika (hüquqi bəyanat)</li>
  <li>Test mühitinin təsviri</li>
  <li>Metodologiya</li>
  <li>Tapıntıların xülasəsi</li>
  <li>Tapıntılar (detallı, sübutlarla)</li>
  <li>Retest nəticələri (düzəlişdən sonra)</li>
  <li>Düşünmə hissəsi — brute-force həlli</li>
  <li>Nəticə</li>
  <li>Əlavə (metodlar və skriptlər)</li>
</ol>

<h2>2. Scope və etika</h2>
<div class="ethics">
<p><b>Bütün testlər yalnız özüm qurduğum lokal tətbiqlərdə aparılıb:</b>
zəif versiya <code>http://127.0.0.1:5001</code>, düzəldilmiş versiya
<code>http://127.0.0.1:5002</code>. Hər iki server yalnız <code>127.0.0.1</code>-ə
bağlıdır.</p>
<p>Heç bir real, üçüncü tərəf və ya xarici sistemə toxunulmayıb və sınaqdan
keçirilməyib. İcazəsiz real sistemlərdə belə testlər qanunla qadağandır və
etik deyil. Məqsəd hücum deyil — zəifliyi görmək və həll təklif etməkdir.</p>
<p class="small">Bu tətbiqlər qəsdən zəif qurulub və yalnız təlim məqsədlidir;
production-da istifadə edilməməlidir.</p>
</div>

<h2>3. Test mühitinin təsviri</h2>
<table>
<tr><th>Komponent</th><th>Dəyər</th></tr>
<tr><td>Dil / framework</td><td>Python 3.13 + Flask (Werkzeug dev server)</td></tr>
<tr><td>Verilənlər bazası</td><td>SQLite</td></tr>
<tr><td>Zəif tətbiq</td><td><code>vulnerable/</code> → 127.0.0.1:5001 (MD5, SQLi, debug)</td></tr>
<tr><td>Düzəliş tətbiqi</td><td><code>fixed/</code> → 127.0.0.1:5002 (bcrypt, parametrli sorğu, rate-limit, CSRF)</td></tr>
<tr><td>İstifadə olunan alətlər</td><td><code>curl</code>, Python <code>requests</code>, Playwright (başlıqsız Chrome), öz Python/bash skriptlərim, öz CVSS kalkulyatorum</td></tr>
<tr><td>Docker</td><td>Bu mühitdə mövcud deyil → Python <code>venv</code> (README-də addımlar)</td></tr>
<tr><td>Seed istifadəçilər</td><td>admin/SuperSecret123 (admin), nuran/password1, test/qwerty</td></tr>
</table>
<p class="small">Qeyd: Burp Suite / OWASP ZAP istifadə edilməyib; eyni istismarlar
<code>curl</code> və Python ilə təkrarlana bilən şəkildə aparılıb. Yalnız faktiki
istifadə etdiyim alətlər sadalanıb.</p>

<h2>4. Metodologiya</h2>
<p>Prosess tapşırığın axınını izləyir:
<b>Mühit → Kəşf → Test → Risk → Həll</b>.</p>
<ul>
<li><b>Mühit:</b> öz zəif Flask login tətbiqimi qurdum (localhost).</li>
<li><b>Kəşf:</b> login formu, sorğular və xəta cavablarını araşdırdım.</li>
<li><b>Test:</b> hər zəifliyi real istismar etdim, HTTP sorğu/cavabını və ekran
    şəkillərini saxladım (uydurma çıxış yoxdur — hamısı real işləmədəndir).</li>
<li><b>Risk:</b> hər tapıntıya keyfiyyət riski (Low→Critical), CVSS v3.1 vektoru/balı
    və OWASP Top 10 (2021) uyğunluğu verdim.</li>
<li><b>Həll:</b> düzəldilmiş versiyanı yazdım və hər istismarı yenidən test etdim
    (before/after).</li>
</ul>

<h2>5. Tapıntıların xülasəsi</h2>
<table>
<tr><th>#</th><th>Zəiflik</th><th>Risk</th><th>CVSS v3.1</th><th>OWASP Top 10 (2021)</th></tr>
{summary_rows}
</table>
<p class="small">CVSS balları konteksdən asılıdır: yuxarıdakılar “internetə açıq
sistem” fərziyyəsi ilə verilib. Faktiki lab lokal olduğundan real risk daha
aşağıdır. CVSS balları öz kalkulyatorumla hesablanıb və məlum istinad
vektorları ilə yoxlanılıb (bax: Əlavə).</p>

<h2>6. Tapıntılar</h2>
{''.join(finding_html(f) for f in FINDINGS)}

<h2>7. Retest nəticələri (düzəlişdən sonra)</h2>
<p>Hər istismar düzəldilmiş versiyaya (<code>:5002</code>) qarşı yenidən
işlədildi. Nəticələr:</p>
<ul>
<li><b>#01 SQLi:</b> <code>admin' -- </code> → HTTP 200, ümumi xəta (bypass yoxdur).</li>
<li><b>#02 MD5 → bcrypt:</b> baza duzlu bcrypt saxlayır, lüğətlə açılmır.</li>
<li><b>#03 Brute-force:</b> 25 700 → ~198 cəhd/dəq, sonra soft-lock (HTTP 429), giriş alınmır.</li>
<li><b>#04 Enumerasiya:</b> mövcud/olmayan istifadəçi üçün eyni mesaj.</li>
<li><b>#05 Misconfig:</b> köhnə secret ilə saxta cookie rədd (302 → /login); cookie HttpOnly+SameSite; CSRF-siz POST → HTTP 400.</li>
<li><b>Real istifadəçi:</b> 2 səhv + düzgün şifrə → uğurlu giriş (bloklanmır).</li>
</ul>
<pre class="ev">{esc(RETEST)}</pre>

<h2>8. Düşünmə hissəsi — brute-force</h2>
<div class="note"><b>Sual:</b> Hücumçu bir hesaba dəqiqədə 1000 şifrə yoxlayırsa,
şifrəni 2 dəfə səhv yazan real istifadəçini bloklamadan bunun qarşısını necə alardınız?</div>
<p><b>Qısa cavab:</b> sərt “hesab kilidi” əvəzinə <b>mərhələli (eksponensial)
gecikmə</b>, <b>hesab + IP</b> açarlı rate-limit və yalnız hədd aşıldıqdan sonra
əlavə maneələr. Beləliklə 2 səhv heç vaxt həddə çatmır, 1000/dəq hücum isə dərhal
boğulur.</p>
<ol>
<li><b>Rate-limit (hesab + IP açarı)</b> + hər hesab üzrə qlobal limit — bir IP real
istifadəçini qlobal bloklaya bilmir, hesab isə hər mənbə üzrə qorunur.</li>
<li><b>Mərhələli gecikmə:</b> ilk 5 cəhd sərbəst, sonra eksponensial gecikmə
(0.5s→8s), <i>kilid yox</i>. 2 səhv (hədd = 5) heç vaxt gecikməyə belə düşmür.</li>
<li><b>CAPTCHA yalnız həddən sonra</b> — normal istifadəçi görmür.</li>
<li><b>Yumşaq müvəqqəti kilid + email bildiriş</b> və <b>etibarlı cihaz cookie-si</b>
— tanınan cihaz bloklanmır.</li>
<li><b>IP reputasiyası / credential-stuffing aşkarlanması</b> (hesablar arası).</li>
<li><b>MFA</b> və <b>sızmış şifrə yoxlaması</b> (HIBP k-anonymity).</li>
<li><b>Loglama və alert</b> — anomal cəhd artımında.</li>
</ol>
<p><b>Niyə 2 səhv heç vaxt bloklamır:</b> 1000 cəhd/dəq (≈16/san) qapıda boğulur,
amma hədd 15 dəqiqədə 5 səhvdir — 2 səhv buna yaxın deyil.<br>
<b>Niyə sərf hesab kilidi pisdir:</b> hücumçu qəsdən səhv şifrə göndərib real
istifadəçiləri kütləvi bloklaya bilər (DoS). Ona görə gecikmə + kontekst (IP,
cihaz) üstündür.</p>
<p>Bu məntiq <code>fixed/app.py</code>-də tətbiq olunub və <b>nümayiş
etdirilib</b>: 2 səhv + düzgün şifrə → uğurlu giriş; 60 cəhdlik partlayış →
boğulur və kilidlənir (yuxarıdakı retest çıxışına bax).</p>

<h2>9. Nəticə</h2>
<p>Zəif login tətbiqində 5 real zəiflik tapıldı: 2 Critical (SQLi, konfiqurasiya),
1 High (MD5), 1 Medium (brute-force), 1 Low (enumerasiya). Hamısı lokal mühitdə
real istismar edildi, sonra düzəldilmiş versiyada aradan qaldırıldığı təsdiqləndi.
Əsas tövsiyələr: parametrli sorğular, bcrypt/argon2, hesab+IP açarlı mərhələli
rate-limit, ümumi xəta mesajları, təhlükəsiz konfiqurasiya (env secret, debug off,
HttpOnly/SameSite/Secure cookie, CSRF) və MFA.</p>

<h2>10. Əlavə — metod və skriptlər</h2>
<ul>
<li><code>vulnerable/</code>, <code>fixed/</code> — iki tətbiq (kod + şablon + DB seed).</li>
<li><code>exploits/01_sqli.sh</code>, <code>03_bruteforce.py</code>,
<code>03b_bruteforce_fixed.py</code>, <code>04_enum.sh</code>,
<code>05_realuser_fixed.py</code>, <code>06_retest_fixed.py</code>,
<code>cvss_calc.py</code>.</li>
<li><code>evidence/http/</code> — real HTTP sorğu/cavablar; <code>evidence/screenshots/</code>
— başlıqsız Chrome ekran şəkilləri.</li>
<li>CVSS kalkulyatoru FIRST.org v3.1 düsturunu tətbiq edir və məlum vektorlarla
(9.8, 7.5, 10.0) yoxlanılıb.</li>
</ul>
<p class="small">Bütün çıxışlar real işləmədən götürülüb; heç bir sorğu/cavab
uydurulmayıb.</p>

</body></html>"""

with open(os.path.join(ROOT, "report", "report.html"), "w", encoding="utf-8") as f:
    f.write(html_doc)

from weasyprint import HTML
HTML(string=html_doc, base_url=ROOT).write_pdf(OUT_PDF)
print("PDF written:", OUT_PDF, os.path.getsize(OUT_PDF), "bytes")
