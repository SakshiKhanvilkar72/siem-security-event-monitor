# SIEM Security Event Monitor

**Cybersecurity Internship Project | Custom Detection Rules Using the ELK Stack**

A Security Information and Event Management (SIEM) project developed using Elasticsearch, Kibana, Python, Flask, Docker, HTML, CSS, and JavaScript.

The project demonstrates security event monitoring, log analysis, visualization, and the implementation and testing of custom detection rules for identifying suspicious activities.

**Disclaimer:** This project is intended for educational and cybersecurity training purposes. All security events used for testing are simulated. No real attacks were performed.

## 1. Project Overview

The SIEM Security Event Monitor is designed to collect, store, analyze, and visualize simulated cybersecurity events.

Elasticsearch stores and searches security event data, Kibana provides log analysis and visualization, and a custom Flask-based dashboard displays security metrics and suspicious activities.

The project also includes three custom detection rules developed and tested to identify specific attack patterns.

### Objectives

- Monitor simulated security events using Elasticsearch.
- Visualize security events through an interactive dashboard.
- Analyze security logs using Kibana.
- Develop custom detection rules for common cybersecurity threats.
- Test detection conditions using simulated attack events.
- Demonstrate security monitoring and threat detection techniques.

## 2. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Security event generation and backend development |
| Flask | REST API and dashboard hosting |
| Elasticsearch 8.13.4 | Security event storage, searching, and aggregation |
| Kibana 8.13.4 | Security log analysis and visualization |
| Docker Compose | Running Elasticsearch and Kibana |
| HTML, CSS, JavaScript | Custom dashboard frontend |
| Chart.js | Security data visualization |
| PowerShell | Testing Elasticsearch queries and detection rules |
| JSON | Custom detection rule definitions |

## 3. System Architecture

```text
             Simulated Security Events
                       |
                       v
              Python Data Generator
                       |
                       v
                 Elasticsearch
                  Port 9200
                       |
            +----------+----------+
            |                     |
            v                     v
         Kibana                Flask API
       Port 5601               Port 5000
            |                     |
            v                     v
      Log Analysis          Custom SIEM Dashboard
      Visualization         Charts, Alerts, Filters

                  Elasticsearch
                       |
                       v
             Custom Detection Queries
                       |
           +-----------+-----------+
           |           |           |
           v           v           v
       Credential     DNS       PowerShell
       Stuffing     Tunnelling  Exploitation
```

The custom detection rules use Elasticsearch queries and aggregation conditions to identify suspicious simulated events.

## 4. Project Structure

```text
siem-dashboard/
|
|-- backend/
|   |-- app.py
|   |-- generate_data.py
|   |-- requirements.txt
|
|-- frontend/
|   |-- index.html
|   |-- css/
|   |   |-- style.css
|   |-- js/
|       |-- app.js
|
|-- detection-rules/
|   |-- credential_stuffing.json
|   |-- dns_tunnelling.json
|   |-- powershell_exploitation.json
|   |-- README.md
|
|-- data/
|   |-- sample_security_events.ndjson
|
|-- Screenshots/
|
|-- docker-compose.yml
|-- .gitignore
|-- README.md
```

## 5. Custom Detection Rules

Three custom detection rules were developed and tested using simulated security events stored in Elasticsearch.

### 5.1 Credential Stuffing Detection

**Severity:** High

**Purpose:** Identify repeated authentication attempts involving multiple usernames from a single source IP address.

**Detection logic:**

- Monitor simulated credential-stuffing events.
- Group events by source IP address.
- Calculate the number of unique usernames.
- Trigger the detection condition when at least five unique usernames are observed within five minutes.

**Test results:**

| Parameter | Result |
|---|---|
| Source IP | `198.51.100.50` |
| Events detected | 6 |
| Unique usernames | 6 |
| Detection threshold | 5 unique usernames |
| Result | Condition satisfied |

**Rule file:** `detection-rules/credential_stuffing.json`

### 5.2 DNS Tunnelling Detection

**Severity:** Critical

**Purpose:** Identify suspicious simulated DNS activity associated with potential DNS tunnelling.

**Detection logic:**

- Search for simulated DNS tunnelling events.
- Group matching events by source IP address.
- Count matching events.
- Trigger the detection condition when at least two matching events are identified from the same source IP.

**Test results:**

| Parameter | Result |
|---|---|
| Source IP | `10.0.4.35` |
| Events detected | 2 |
| Detection threshold | 2 events |
| Result | Condition satisfied |

**Rule file:** `detection-rules/dns_tunnelling.json`

### 5.3 PowerShell Exploitation Detection

**Severity:** Critical

**Purpose:** Identify suspicious PowerShell activity containing the `EncodedCommand` indicator.

**Detection logic:**

- Search for simulated PowerShell exploitation events.
- Check for the `EncodedCommand` indicator.
- Identify matching security events.
- Trigger the detection condition when at least one matching event is present.

**Test results:**

| Parameter | Result |
|---|---|
| Source IP | `10.0.4.35` |
| Matching events | 2 |
| Indicator | `EncodedCommand` |
| Detection threshold | 1 event |
| Result | Condition satisfied |

**Rule file:** `detection-rules/powershell_exploitation.json`

### Detection Rule Summary

| Detection Rule | Severity | Matching Events | Test Result |
|---|---|---:|---|
| Credential Stuffing | High | 6 | Passed |
| DNS Tunnelling | Critical | 2 | Passed |
| PowerShell Exploitation | Critical | 2 | Passed |

These results demonstrate that the defined Elasticsearch detection conditions matched the intended simulated attack events.

The JSON rules were validated and their detection queries were tested against Elasticsearch. They are not presented as automatically scheduled production alerting rules.

## 6. Dashboard Features

The custom SIEM dashboard provides:

- Security event monitoring and visualization.
- Total security event metrics.
- Brute-force, privilege escalation, and data exfiltration event summaries.
- Event timeline charts.
- Severity distribution charts.
- Top suspicious source IP addresses.
- Security alerts and event details.
- Search and filtering functionality.
- Time-range selection.
- API health monitoring.
- Responsive dashboard layout.

The dashboard retrieves security data from Elasticsearch through the Flask backend.

## 7. Installation and Setup

### Prerequisites

- Windows with Docker Desktop and WSL 2 support.
- Python 3.10 or later.
- Visual Studio Code or another code editor.
- Git.

### Step 1 — Clone the Repository

```powershell
git clone https://github.com/SakshiKhanvilkar72/siem-security-event-monitor.git
cd siem-security-event-monitor
```

### Step 2 — Start Elasticsearch and Kibana

```powershell
docker compose up -d
```

Check the running services:

```powershell
docker compose ps
```

Verify Elasticsearch:

```powershell
curl.exe http://localhost:9200
```

### Step 3 — Set Up the Python Environment

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell blocks activation, run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

Then activate the environment again.

### Step 4 — Generate Simulated Security Events

```powershell
python generate_data.py --reset
```

The generator creates simulated security events and loads them into Elasticsearch.

### Step 5 — Start the Flask Dashboard

```powershell
python app.py
```

Open the following URLs:

| Service | URL |
|---|---|
| SIEM Dashboard | http://localhost:5000 |
| Elasticsearch | http://localhost:9200 |
| Kibana | http://localhost:5601 |

### Step 6 — Explore Detection Rules

Open the `detection-rules` folder to examine the three JSON rule definitions.

The rule files contain Elasticsearch query conditions used during testing. See `detection-rules/README.md` for additional information.

## 8. Testing and Validation

The project was tested using simulated security events and Elasticsearch queries.

### Validation Activities

1. Verified Elasticsearch and Kibana Docker services.
2. Confirmed Elasticsearch index availability.
3. Generated and indexed simulated security events.
4. Tested Flask API endpoints.
5. Verified dashboard charts, filters, and event displays.
6. Created three custom detection rule definitions.
7. Validated the JSON syntax of the detection rules.
8. Executed Elasticsearch queries for the three attack scenarios.
9. Verified matching event counts and detection conditions.
10. Captured screenshots of the implementation and results.

### Elasticsearch Index

```text
siem-security-events
```

The index contains simulated security events used for dashboard monitoring and rule testing.

## 9. Project Screenshots

Screenshots of the implementation, dashboard, queries, and detection results are available in the `Screenshots/` directory.

### Main Dashboard

![SIEM Dashboard](Screenshots/Main%20Dashboard.png)

### Detection Rules

![Detection Rules](Screenshots/Detection%20rules.png)

### Credential Stuffing Detection

![Credential Stuffing Detection](Screenshots/credential%20stuffing%20dashboard%201.png)

### DNS Tunnelling Detection

![DNS Tunnelling Detection](Screenshots/dns%20tunnelling%20dashboard%201.png)

### PowerShell Exploitation Detection

![PowerShell Exploitation Detection](Screenshots/powershell%20exploitation%20dashboard%201.png)

### JSON Validation

![JSON Validation](Screenshots/json%20validation.png)

Additional screenshots are available in the repository.

## 10. Security Considerations and Limitations

This project is a local educational environment rather than a production SIEM deployment.

- Security events are simulated.
- Elasticsearch security is disabled for the local lab configuration.
- The project uses a single-node Elasticsearch setup.
- No real-time production log collection is implemented.
- Custom detection queries were tested manually.
- The project does not provide automated alert notifications.
- The rules are intended for demonstration and testing.

For production deployment, authentication, TLS, access controls, secure configuration, automated detection execution, and appropriate log retention would be necessary.

## 11. Troubleshooting

**Elasticsearch does not start**

Check Docker Desktop and available system memory. Restart Docker if necessary.

**Port already in use**

Check whether another application is using ports `9200`, `5601`, or `5000`.

**Elasticsearch index not found**

Regenerate the simulated dataset:

```powershell
python generate_data.py --reset
```

Run this command from the `backend` directory.

**Python module not found**

Activate the virtual environment and install dependencies:

```powershell
pip install -r requirements.txt
```

**Dashboard charts are not visible**

Check your internet connection because Chart.js is loaded from a CDN.

## 12. Future Improvements

Possible future enhancements include:

- Real-time log ingestion using Filebeat or Logstash.
- Scheduled execution of custom detection rules.
- Automated security alert notifications.
- Threat intelligence integration.
- User authentication and role-based access control.
- Additional MITRE ATT&CK-based detection scenarios.
- Advanced incident investigation capabilities.

## 13. Conclusion

The SIEM Security Event Monitor demonstrates how Elasticsearch, Kibana, Flask, and custom detection queries can be combined to support security monitoring and threat analysis.

The project includes three custom detection rules for credential stuffing, DNS tunnelling, and PowerShell exploitation. Each rule was tested using simulated security events, and the expected detection conditions were satisfied.

This implementation provides practical experience with SIEM architecture, security log analysis, Elasticsearch queries, dashboard development, and cybersecurity detection engineering.

---

**Project Type:** Cybersecurity Internship Project

**Environment:** Local Security Monitoring Lab

**Data:** Simulated Security Events Only