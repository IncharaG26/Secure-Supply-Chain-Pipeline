# 🔐 Secure Supply Chain Pipeline

A minimal DevSecOps project demonstrating automated dependency vulnerability scanning
with a risk-gated CI/CD pipeline — no Docker required.

---

## Project Structure

```
secure-supply-chain/
├── app/
│   ├── app.py                  # Flask app (intentionally outdated deps)
│   └── requirements.txt        # Vulnerable dependency versions
├── risk_engine/
│   └── risk.py                 # Parses DC report → computes risk score
├── reports/
│   ├── README.md
│   └── dependency-check-report.sample.json   # Sample report for local testing
├── tests/
│   └── test_app_and_risk.py    # Pytest suite
├── .github/
│   └── workflows/
│       └── pipeline.yml        # GitHub Actions CI/CD
└── .gitignore
```

---

## How It Works

```
Push to GitHub
     │
     ▼
┌─────────────────────────────┐
│  1. pip install (app deps)  │  Installs flask==1.0, requests==2.19, etc.
└────────────┬────────────────┘
             │
             ▼
┌─────────────────────────────┐
│  2. OWASP Dependency-Check  │  Scans installed packages against NVD CVE DB
│     → reports/dc-report.json│
└────────────┬────────────────┘
             │
             ▼
┌─────────────────────────────┐
│  3. risk_engine/risk.py     │  Parses JSON, scores each CVE by severity
│                             │
│   HIGH/CRITICAL  → +10      │
│   MEDIUM         →  +5      │
│   LOW            →  +1      │
└────────────┬────────────────┘
             │
             ▼
┌─────────────────────────────┐
│  4. Decision Gate           │
│                             │
│   score > 15  → ❌ BLOCK    │  Pipeline fails (exit 1)
│   score > 5   → ⚠️  WARNING │  Pipeline continues
│   else        → ✅ SAFE     │  Pipeline continues
└─────────────────────────────┘
             │ (if not BLOCK)
             ▼
┌─────────────────────────────┐
│  5. Unit Tests (pytest)     │
└─────────────────────────────┘
```

---

## Local Setup

### 1. Create a virtual environment

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r app/requirements.txt
pip install pytest
```

### 2. Run the Flask app

```bash
python app/app.py
# → http://localhost:5000
```

### 3. Run the risk engine against the sample report

```bash
python risk_engine/risk.py reports/dependency-check-report.sample.json
```

Expected output (sample has 4 HIGH + 1 MEDIUM = 45 pts):

```
============================================================
  SECURE SUPPLY CHAIN — RISK REPORT
============================================================
  Dependency                     CVE                  Sev      Pts
  ------------------------------ -------------------- -------- ----
  flask-1.0.0                    CVE-2018-1000656     HIGH     +10
  requests-2.19.0                CVE-2018-18074       MEDIUM   +5
  Werkzeug-0.14.1                CVE-2019-14806       HIGH     +10
  Werkzeug-0.14.1                CVE-2023-25577       HIGH     +10
  Jinja2-2.10                    CVE-2019-10906       HIGH     +10

  Total Risk Score : 45
  Decision         : BLOCK
============================================================
  ❌  Pipeline BLOCKED — risk score exceeds threshold (>15).
============================================================
```

### 4. Run tests

```bash
pytest tests/ -v
```

### 5. Run OWASP Dependency-Check locally (requires Java 11+)

```bash
# Download DC CLI
wget https://github.com/jeremylong/DependencyCheck/releases/download/v9.0.9/dependency-check-9.0.9-release.zip
unzip dependency-check-9.0.9-release.zip

# Run scan
./dependency-check/bin/dependency-check.sh \
  --project "secure-supply-chain" \
  --scan . \
  --format JSON \
  --out reports/

# Then run the risk engine
python risk_engine/risk.py reports/dependency-check-report.json
```

---

## CI/CD — GitHub Actions

The pipeline is defined in `.github/workflows/pipeline.yml`.

**Jobs:**

| Job | Runs on | Depends on |
|---|---|---|
| `dependency-scan` | `ubuntu-latest` | — |
| `unit-tests` | `ubuntu-latest` | `dependency-scan` |

**Optional:** Add a free NVD API key as a GitHub Actions secret named `NVD_API_KEY`
to avoid rate-limiting during scans. Get one at https://nvd.nist.gov/developers/request-an-api-key

---

## Remediation

To fix the vulnerabilities, update `app/requirements.txt`:

```
flask>=3.0.0
requests>=2.31.0
Werkzeug>=3.0.0
Jinja2>=3.1.3
```
