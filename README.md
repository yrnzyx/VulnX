# VulnX CLI

**VulnX CLI** adalah framework command-line modular berbasis Python 3.11+ untuk identifikasi dan assessment kerentanan aplikasi web secara non-destruktif (indikator SQL Injection, Reflected/DOM XSS, Security Headers, Cookies, dan Technology Fingerprinting).

## Disclaimer Etika & Otorisasi

Tool ini **hanya** ditujukan untuk pengujian berotorisasi:
- Lingkungan lab lokal (`localhost` / `127.0.0.1`, DVWA, bWAPP, OWASP Juice Shop).
- Aplikasi web milik sendiri.
- Program bug bounty atau kontrak pentest dengan izin tertulis yang eksplisit.

Penggunaan terhadap sistem tanpa izin eksplisit adalah dilarang. Untuk target non-localhost, VulnX mewajibkan flag konfirmasi `--yes` (`-y`) serta menerapkan rate limiting, batas kedalaman crawl, dan batas total request secara default.

## Fitur Utama

- **Web Crawler (`core/crawler.py`)**: BFS in-scope crawling, ekstraksi link, parameter GET, dan form HTML (`input`, `textarea`, `select`).
- **HTTP & Technology Analyzer (`core/analyzer.py`, `scanners/headers.py`, `scanners/technology.py`)**: audit security headers, atribut keamanan `Set-Cookie` (`HttpOnly`, `Secure`, `SameSite`), serta identifikasi teknologi berbasis bukti eksplisit.
- **SQL Injection Indicator (`scanners/sqli.py`)**: deteksi non-destruktif berbasis error signature DBMS (MySQL, PostgreSQL, MSSQL, Oracle, SQLite) dan differential response analysis (tanpa dumping/modifikasi data).
- **XSS Indicator (`scanners/xss.py`)**: context-aware reflection analysis (`html`, `attribute`, `javascript`), verifikasi output encoding dengan marker unik non-destruktif, serta static DOM source/sink analysis.
- **Reporting & Storage (`reporting/`, `utils/helpers.py`)**: penyimpanan hasil ke SQLite (`reports/vulnx.db`) dan ekspor laporan ke JSON, TXT, dan HTML.

## Instalasi

### Linux (Kali / Ubuntu / Debian / WSL Ubuntu)

```bash
cd VulnX
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e . --no-build-isolation
```

### Windows (PowerShell)

```powershell
cd VulnX
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e . --no-build-isolation
```

## Penggunaan CLI

Contoh perintah terhadap target lab lokal (misal DVWA di `http://127.0.0.1/dvwa/`):

```bash
# Bantuan & informasi environment
vulnx --help
vulnx --version
vulnx info

# Crawling URL dan parameter dalam scope
vulnx crawl http://127.0.0.1/dvwa/ --max-depth 2 --max-requests 100

# Analisis HTTP headers, cookies, dan teknologi
vulnx analyze http://127.0.0.1/dvwa/

# Deteksi indikator SQL Injection pada parameter spesifik
vulnx sqli "http://127.0.0.1/dvwa/vulnerabilities/sqli/?id=1" --param id

# Deteksi indikator XSS pada parameter spesifik
vulnx xss "http://127.0.0.1/dvwa/vulnerabilities/xss_r/?name=test" --param name

# Full scan pipeline + simpan laporan HTML
vulnx scan http://127.0.0.1/dvwa/ --max-depth 2 --rate-limit 5 --format html -o reports/dvwa.html

# Generate ulang laporan dari database SQLite terakhir
vulnx report --format json -o reports/latest.json
vulnx report --format txt -o reports/latest.txt
vulnx report --format html -o reports/latest.html
```

*(Catatan: jika perintah `vulnx` belum ada di PATH, jalankan dengan `python -m vulnx.main ...`)*

## Struktur Project

```text
VulnX/
├── vulnx/
│   ├── __init__.py
│   ├── main.py
│   ├── cli.py
│   ├── banner.py
│   ├── config.py
│   ├── core/
│   │   ├── crawler.py
│   │   ├── request.py
│   │   ├── response.py
│   │   ├── scope.py
│   │   └── analyzer.py
│   ├── scanners/
│   │   ├── sqli.py
│   │   ├── xss.py
│   │   ├── headers.py
│   │   └── technology.py
│   ├── reporting/
│   │   ├── json_report.py
│   │   ├── html_report.py
│   │   └── txt_report.py
│   └── utils/
│       ├── logger.py
│       └── helpers.py
├── tests/
├── reports/
├── requirements.txt
├── setup.py
├── README.md
└── LICENSE
```

## Pengujian

```bash
pytest -v
```
