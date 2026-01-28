TechNovation Lab – Vulnerable Web Application Security Project

Overview

TechNovation Lab is a deliberately vulnerable web application environment built for academic penetration testing and security hardening exercises.
The project follows industry-standard penetration testing methodologies (OWASP, PTES, NIST) and demonstrates both exploitation and remediation of common security flaws.

This environment is intended for educational use only.

Scope:
This project focuses on web application vulnerabilities (SQL Injection, XSS), internal service exposure, and basic security hardening. Wireless attacks and advanced OS exploits are discussed at a conceptual level only.


⸻

Project Objectives
	•	Design a realistic vulnerable environment using Docker
	•	Demonstrate exploitation of common web, network, and service vulnerabilities
	•	Apply secure coding and configuration fixes
	•	Verify remediation using automated testing tools
	•	Produce professional penetration testing documentation

⸻

Environment Architecture

The lab is fully containerized using Docker and consists of:
	•	Web Application: Flask (Python)
	•	Database: MySQL 8.0
	•	Cache Service: Redis
	•	Attacker/Victim Container: Ubuntu-based container for internal testing
	•	Networks:
	•	DMZ Network (public-facing web access)
	•	Internal Network (database and services)

⸻

Technology Stack
	•	Operating System: macOS (host)
	•	Containers: Docker & Docker Compose
	•	Web Framework: Flask (Python 3.11)
	•	Database: MySQL 8.0
	•	Cache: Redis 7
	•	Tools: Python, Requests library, Nmap, Netcat
	•	Browser: Safari

⸻

Setup Instructions

1. Prerequisites
	•	Docker Desktop installed
	•	Docker Compose enabled
	•	Python 3 installed on host
    
2. Start the Lab
```bash
docker compose up -d

3. Verify Containers
docker ps
4. Access the Web Application
http://localhost:8080
### Test Accounts (Lab Use Only)

| Role  | Email                         | Password    |
|------|-------------------------------|-------------|
| Admin | admin@technovation.local      | admin123    |
| User  | alice@technovation.local      | password123 |

Penetration Testing Tools

Reconnaissance Tool
python3 tools/recon_web.py --base http://localhost:8080
Generates:
	•	reports/recon_report.txt
	•	reports/recon_report.json

SQL Injection Testing Tool
python3 tools/sqli_product_poc.py --base http://localhost:8080

Verification after fix:
python3 tools/sqli_product_poc.py --base http://localhost:8080 --mode fixed

Report:
	•	reports/sqli_report.txt

XSS Testing Tool
python3 tools/xss_search_poc.py --base http://localhost:8080
Verification after fix:
python3 tools/xss_search_poc.py --base http://localhost:8080 --mode fixed
Report:
	•	reports/xss_report.txt

Security Fixes Implemented (Phase 3)
	•	Parameterized SQL queries
	•	Strict input validation
	•	Removal of unsafe template rendering (| safe)
	•	Redis authentication enabled
	•	Internal service access restricted
	•	Verification testing using automated tools

Reports Directory

All generated reports are stored in:
reports/
Includes:
	•	Reconnaissance reports
	•	SQL Injection reports
	•	XSS reports
	•	Verification results

Disclaimer

⚠️ This project contains intentionally vulnerable components and must only be used in a controlled lab environment.
Do not deploy this system in production.

Author

TechNovation Lab
Academic Security Testing Project