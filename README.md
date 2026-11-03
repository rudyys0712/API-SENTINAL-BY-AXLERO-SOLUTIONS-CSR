# API-SENTINAL-BY-AXLERO-SOLUTIONS-CSR

# API-SENTINEL
### Runtime BOLA & Shadow API Detection Engine

API-SENTINEL is a cybersecurity project designed to monitor API traffic in real time, identify suspicious activities, detect potential Broken Object Level Authorization (BOLA) vulnerabilities, and discover undocumented APIs (Shadow APIs).

The project aims to improve API security through traffic monitoring, backend analysis, sensitive data protection, and endpoint comparison.

---

## 1. Project Objectives

- Monitor API traffic in real time.
- Detect suspicious API requests and activities.
- Identify potential BOLA vulnerabilities.
- Discover undocumented or Shadow API endpoints.
- Protect sensitive information through PII masking.
- Compare observed API endpoints with documented API specifications.
- Provide security insights through a centralized dashboard.

## 2. Technology Stack

| Technology | Purpose |
|---|---|
| Rust | Network traffic sniffer |
| eBPF | Kernel-level traffic monitoring |
| Python | Backend processing and analysis |
| FastAPI | Backend API and data ingestion |
| React | Security dashboard |
| Tailwind CSS | Dashboard styling |
| OpenAPI / JSON | API endpoint documentation and comparison |

## 3. Implemented Modules

### M2 - Rust Traffic Sniffer

- Developed a Rust-based network traffic sniffer.
- Implemented traffic monitoring functionality.
- Added a latency timer to measure processing performance.

### M3 - Backend Ingestion & PII Masking

- Developed backend ingestion functionality using FastAPI.
- Implemented incoming traffic data processing.
- Added PII (Personally Identifiable Information) masking.
- Added backend testing functionality.

### M4 - Endpoint Comparator

- Developed an endpoint comparison module.
- Implemented `endpoint_comparator.py`.
- Added `sample_openapi.json` as a sample API specification.
- Created `test_comparator.py` for testing endpoint comparison functionality.

## 4. Project Architecture

The planned workflow of API-SENTINEL:

```text
API Traffic
    |
    v
Rust Traffic Sniffer
    |
    v
Backend Ingestion (FastAPI)
    |
    v
PII Masking
    |
    v
Endpoint Comparator
    |
    v
BOLA & Shadow API Detection
    |
    v
Security Dashboard (React)
```

## 5. Repository Structure

```text
API-SENTINEL/
│
├── app/
│   └── Backend ingestion and PII masking
│
├── sniffer/
│   └── Rust traffic sniffer
│
├── tests/
│   └── Backend tests
│
├── endpoint_comparator.py
├── test_comparator.py
├── sample_openapi.json
├── requirements.txt
├── .gitignore
└── README.md
```

## 6. Installation and Setup

### Step 1: Clone the repository

```bash
git clone https://github.com/rudyys0712/API-SENTINAL-BY-AXLERO-SOLUTIONS-CSR.git
```

### Step 2: Open the project directory

```bash
cd API-SENTINAL-BY-AXLERO-SOLUTIONS-CSR
```

### Step 3: Create a virtual environment

```bash
python -m venv .venv
```

### Step 4: Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Step 5: Build the Rust component

```bash
cd sniffer
cargo build
```

## 7. Testing

Run endpoint comparator tests:

```bash
python -m pytest test_comparator.py -v
```

Run backend tests:

```bash
python -m pytest tests/ -v
```

## 8. Current Development Status

| Module | Description | Status |
|---|---|---|
| M2 | Rust Traffic Sniffer | Completed |
| M3 | Backend Ingestion & PII Masking | Completed |
| M4 | Endpoint Comparator | Completed |
| M5 | BOLA Detection Engine | Planned / In Progress |
| M6 | Shadow API Detection | Planned / In Progress |
| M7 | Frontend Security Dashboard | Planned / In Progress |

## 9. Future Development

1. Develop the BOLA detection engine.
2. Improve Shadow API detection.
3. Integrate all implemented modules.
4. Develop a React-based security dashboard.
5. Perform end-to-end testing.
6. Improve detection accuracy and system performance.

## 10. Security & Privacy

- Use only authorized systems for security testing.
- Use synthetic or anonymized data during development.
- Protect sensitive information such as emails, tokens, and credentials.
- Validate PII masking before processing captured traffic.
- Treat detection results as potential security findings requiring investigation.

## 11. Project Information

**Project Name:** API-SENTINEL

**Organization:** Axlero Solutions

**Project Category:** Cybersecurity

**Focus:** Runtime API Security Monitoring and Threat Detection

**GitHub Repository:**  
https://github.com/rudyys0712/API-SENTINAL-BY-AXLERO-SOLUTIONS-CSR

---

*API-SENTINEL aims to provide a runtime API security monitoring solution by combining network traffic analysis, backend ingestion, PII masking, and endpoint comparison.*
