# SecVanta: AI-Driven Security Log Detection & Incident Analysis Platform

<p align="center">
  <strong>DETECT. ANALYZE. RESPOND.</strong><br />
  An AI-assisted SOC platform for security log detection, incident correlation, and investigation.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React-Frontend-61DAFB?logo=react" alt="React" />
  <img src="https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite" alt="SQLite" />
  <img src="https://img.shields.io/badge/AI-Assisted-8A2BE2" alt="AI Assisted" />
  <img src="https://img.shields.io/badge/Status-Active%20Development-orange" alt="Active Development" />
</p>

## Overview

SecVanta is an AI-assisted Security Operations Center (SOC) investigation platform that transforms raw SSH authentication and Apache web server logs into security findings, correlated incidents, and structured investigation reports.

Rather than treating every suspicious log entry as an isolated event, SecVanta analyzes activity across log sources, groups related alerts into incidents, and provides analysts with a centralized investigation dashboard. It combines deterministic, rule-based detection with optional AI-assisted analysis while retaining explainable detection results and original log lines.

### Why SecVanta?

* **Centralized log analysis:** Ingest and investigate SSH and Apache logs in one place.
* **Threat detection:** Identify brute-force attempts, suspicious web requests, scanning, and host compromise indicators.
* **Incident correlation:** Group related alerts using IP addresses, accounts, hosts, paths, and timestamps.
* **AI-assisted investigation:** Generate structured incident analysis with a deterministic fallback.
* **Threat intelligence:** Enrich IP investigations using optional external intelligence providers.
* **Security reporting:** Export investigation results as JSON, CSV, and PDF.

> SecVanta is an actively developed local/demo prototype and is not a replacement for a production enterprise SIEM.

---

## Dashboard Preview

<p align="center">
  <img src="docs/login.png" alt="SecVanta Login" width="95%" /><br />
  <em>Authenticated login screen</em>
</p>

<p align="center">
  <img src="docs/overview.png" alt="SecVanta Security Dashboard" width="95%" /><br />
  <em>SecVanta security overview dashboard</em>
</p>

<p align="center">
  <img src="docs/incidents.png" alt="SecVanta Incident Investigation" width="95%" /><br />
  <em>Incident management and investigation</em>
</p>

---

## Key Features

### Security Log Ingestion

* SSH authentication and Apache access log ingestion via file upload, direct log-content paste, or REST API.
* Synthetic demo-data generation with current timestamps.
* Full preservation of original raw log lines.

### Multi-Engine Threat Detection

Detection thresholds and windows are configurable via `SENTINEL_SSH_*` and `SENTINEL_APACHE_*` environment variables in `config.py`.

| Detection Category | Capabilities |
| :--- | :--- |
| **SSH Authentication** | Brute force, password spraying, invalid-user abuse |
| **Authentication Correlation** | Successful login after repeated failures, multi-account and multi-IP activity |
| **Web Application Attacks** | SQL injection, XSS, directory traversal, LFI |
| **Web Server Anomalies** | Sensitive path access, suspicious HTTP methods, 404 bursts |
| **Traffic Anomalies** | Request bursts and server-error bursts |
| **Network Activity** | Port scanning and suspicious data transfer |
| **Host Compromise Indicators** | IOC matching, privilege escalation, lateral movement |

### Incident Correlation and Management

* Correlates alerts by source IP, account, host, request path, and alert timing.
* Deterministic, explainable risk scoring and severity management.
* Analyst notes, audit history, and false-positive classification.
* **Supported states:** `New` · `Open` · `Investigating` · `Resolved` · `False Positive`

### AI-Assisted Security Investigation

* Optional Gemini-powered incident analysis with validated structured output and a deterministic fallback when AI is unavailable.
* Legacy per-alert endpoint retains optional Groq compatibility.
* Confirmed rule-based MITRE ATT&CK mappings remain strictly separate from AI-suggested mappings.

### Threat Intelligence Enrichment

* Optional cached lookups for **VirusTotal** and **AbuseIPDB** with source provenance.
* Reports unavailable status honestly when provider data is missing rather than fabricating verdicts.

### Investigation Dashboard & Reporting

* React + Vite dashboard featuring live metrics, charts, searchable SSH/Apache event explorers, alert lists, incident workflows, and AI analysis views.
* Authenticated exports in **JSON**, **CSV**, and **PDF** for individual incidents or the full dataset.

---

## How SecVanta Works

```mermaid
flowchart TD
    A[SSH Authentication Logs] --> C[Log Ingestion]
    B[Apache Access Logs] --> C
    C --> D[Parsing and Validation]
    D --> E[Security Detection Engines]
    E --> F[Alerts and Findings]
    F --> G[Incident Correlation]
    G --> H[Incident Management]
    H --> I[Deterministic Analysis]
    H --> J[Optional AI Investigation]
    J --> K[Structured AI Validation]
    I --> L[Security Dashboard]
    L --> M[Investigation and Reports]
