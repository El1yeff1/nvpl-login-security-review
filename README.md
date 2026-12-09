# NV ProjectLab — Login Security Review (Nuran Eliyev)

> **Qəbul tapşırığı · Cybersecurity · Junior**
> Login səhifəsinin təhlükəsizlik analizi, risk qiymətləndirməsi və həll yolları.
> Bütün testlər **yalnız lokal mühitdə (localhost)** aparılıb.

Bu repo iki versiyadan ibarətdir: qəsdən **zəif** (`vulnerable/`) və **düzəldilmiş**
(`fixed/`) login tətbiqi. Hər zəiflik zəif versiyada real istismar edilib, sonra
düzəldilmiş versiyada yenidən test olunub (before/after).

## 1. Test mühiti

| Komponent | Dəyər |
|---|---|
| Dil / framework | Python 3.13 + Flask |
| Verilənlər bazası | SQLite |
| Şifrə (zəif) | unsalted MD5 |
| Şifrə (düzəliş) | bcrypt (cost 12) |
| Zəif tətbiq | `http://127.0.0.1:5001` |
| Düzəliş tətbiqi | `http://127.0.0.1:5002` |
| Alətlər | `curl`, Python `requests`, Playwright (başlıqsız Chrome), öz skriptlərim |
| İzolyasiya | hər iki server yalnız `127.0.0.1`-ə bağlıdır |

> **Qeyd:** Docker bu mühitdə mövcud deyil, ona görə Python `venv` istifadə olunub
> (tam addımlar aşağıdadır). Nəticəyə təsiri yoxdur — mühit tam lokaldır.

## 2. Quruluş və işə salma

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt          # app + exploit deps
# optional — only to rebuild the PDF / take screenshots:
# pip install -r requirements-report.txt

# verilənlər bazalarını yarat
python vulnerable/init_db.py
python fixed/init_db.py

# serverləri işə sal (iki ayrı terminalda)
python vulnerable/app.py      # http://127.0.0.1:5001
python fixed/app.py           # http://127.0.0.1:5002
```

Seed istifadəçilər (hər iki bazada eyni): `admin / SuperSecret123` (admin),
`nuran / password1`, `test / qwerty`.

## 3. İstismarların işə salınması

```bash
# #01 SQL Injection
bash exploits/01_sqli.sh

# #02 MD5 hash-lərin açılması (DB dump + lüğət)
python exploits/02_md5_crack.py | tee evidence/http/02_md5.txt

# #05 misconfig / cookie forgery / debug
python exploits/05_misconfig.py | tee evidence/http/07_misconfig.txt

# #04 timing (existing vs nonexistent) — must be close after dummy-hash fix
python exploits/04b_timing_enum.py http://127.0.0.1:5002 30 | tee evidence/http/04b_timing_enum.txt
# (fixed app must be started with NVPL_LAB_RESET=1 for the timing reset endpoint)

# #03 X-Forwarded-For bypass attempt — must still throttle after remote_addr-only fix
python exploits/03c_xff_bypass.py http://127.0.0.1:5002 admin 60 | tee evidence/http/03c_xff_bypass.txt

# #03 Brute-force (zəif vs düzəliş)
python exploits/03_bruteforce.py       http://127.0.0.1:5001 admin 60
python exploits/03b_bruteforce_fixed.py http://127.0.0.1:5002 admin 60

# #04 İstifadəçi enumerasiyası
bash exploits/04_enum.sh

# real istifadəçi 2 dəfə səhv yazır, 3-cü dəfə daxil olur (düzəliş)
python exploits/05_realuser_fixed.py http://127.0.0.1:5002

# retest: SQLi / enum / CSRF düzəlişdə
python exploits/06_retest_fixed.py

# CVSS ballarının hesablanması
python exploits/cvss_calc.py
```

## 4. Tapılan zəifliklərin xülasəsi

| # | Zəiflik | Risk | CVSS v3.1 | OWASP Top 10 (2021) |
|---|---|---|---|---|
| 01 | SQL Injection (login bypass) | **Critical** | 9.8 | A03 — Injection |
| 02 | Unsalted MD5 şifrə saxlanması | **Medium** | 5.9 | A02 — Cryptographic Failures |
| 03 | Rate-limit yoxdur (brute-force) | **Medium** | 5.9 | A07 — Identification & Auth Failures |
| 04 | İstifadəçi enumerasiyası + verbose SQL xətası | **Low** | 5.3 | A07 / A05 |
| 05 | Təhlükəsizlik konfiqurasiyası (debug/RCE, hardcoded secret, cookie) | **Critical** | 9.8 | A05 — Security Misconfiguration |

> CVSS balları konteksdən asılıdır. Buradakı ballar “internetə açıq sistem”
> fərziyyəsi ilə verilib; real lab lokal olduğu üçün faktiki risk aşağıdır.
> Tam izah və sübutlar PDF hesabatdadır (`Nuran_Eliyev_NVPL_Cyber.pdf`).

## 5. Düşünmə hissəsi — brute-force həlli

> **Sual:** Hücumçu bir hesaba dəqiqədə 1000 şifrə yoxlayırsa, real istifadəçini
> (şifrəni 2 dəfə səhv yazan) bloklamadan bunun qarşısını necə alardınız?

**Qısa cavab:** sərt “hesab kilidi” əvəzinə **mərhələli (eksponensial) gecikmə**,
**hesab + IP** üzrə açarlanmış rate-limit və yalnız hədd aşıldıqdan sonra əlavə
maneələr. Beləliklə 2 səhv heç vaxt həddə çatmır, 1000/dəq hücum isə dərhal boğulur.

Təbəqələr:
1. **Rate-limit (hesab + IP açarı)** + hər hesab üzrə qlobal limit — bir IP real
   istifadəçini qlobal bloklaya bilmir, hesab isə hər mənbə üzrə qorunur.
2. **Mərhələli gecikmə:** ilk 5 cəhd sərbəst, sonra eksponensial gecikmə
   (0.5s, 1s, 2s … 8s), kilid yox. 2 səhv (hədd = 5) heç vaxt gecikməyə düşmür.
3. **CAPTCHA yalnız həddən sonra** — normal istifadəçi görmür.
4. **Yumşaq müvəqqəti kilid + email bildiriş** və **etibarlı cihaz cookie-si** —
   tanınan cihaz bloklanmır.
5. **IP reputasiyası / credential-stuffing aşkarlanması** (hesablar arası).
6. **MFA** və **sızmış şifrə yoxlaması** (HIBP k-anonymity).
7. **Loglama və alert** — anomal cəhd artımı.

**Niyə 2 səhv heç vaxt bloklamır:** 1000 cəhd/dəq (≈16/san) hücum qapıda
boğulur, amma hədd 15 dəqiqədə 5 səhvdir — 2 səhv buna yaxın belə deyil.
**Niyə sərf hesab kilidi pisdir:** hücumçu qəsdən səhv şifrə göndərib real
istifadəçiləri kütləvi şəkildə bloklaya bilər (DoS). Ona görə gecikmə + kontekst
(IP, cihaz) üstünlük təşkil edir.

Bu məntiq `fixed/app.py`-də tətbiq olunub və nümayiş etdirilib:
- 2 səhv + düzgün şifrə → **uğurlu giriş** (`05_realuser_fixed.py`).
- 60 cəhdlik partlayış → **boğulur, kilid, giriş alınmır** (`03b_bruteforce_fixed.py`).

## 6. Etika / Hüquqi bəyanat

Bütün testlər **yalnız öz yaratdığım lokal tətbiqlərdə** (`127.0.0.1:5001` və
`:5002`) aparılıb. Heç bir real, üçüncü tərəf və ya xarici sistemə toxunulmayıb.
İcazəsiz sistemlərdə belə testlər qanunla qadağandır. Məqsəd hücum deyil —
zəifliyi görmək və həll təklif etməkdir.

## 7. Repo strukturu

```
nvpl-login-review/
├── vulnerable/        # qəsdən zəif Flask tətbiqi (port 5001)
├── fixed/             # düzəldilmiş / hardened tətbiq (port 5002)
├── exploits/          # istismar və test skriptləri
├── evidence/
│   ├── http/          # real HTTP sorğu/cavab və çıxışlar
│   └── screenshots/   # başlıqsız Chrome ekran şəkilləri
├── report/            # HTML mənbə + render olunmuş səhifələr
├── Nuran_Eliyev_NVPL_Cyber.pdf
├── requirements.txt
└── README.md
```
