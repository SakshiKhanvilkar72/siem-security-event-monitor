# Cybersecurity SIEM Dashboard – Security Event Monitoring and Analysis

A beginner-friendly SIEM lab. **All events are simulated** (labelled `[SIMULATED]`; public IPs use reserved documentation ranges). Nothing here is a real attack.

## 1. Architecture

```
generate_data.py ──bulk──▶ Elasticsearch (9200) ◀── Kibana (5601)   <- built-in analysis
                                  ▲
                          Flask API (5000)  /api/dashboard, /api/alerts, /api/health
                                  ▲
                   Custom dashboard (HTML + CSS + JS + Chart.js)
```
- **Docker Compose** runs Elasticsearch 8.13.4 and Kibana 8.13.4 (security disabled, local lab only).
- **Flask** queries Elasticsearch, applies filters, and serves the dashboard at one address (no CORS setup).
- **Dashboard** refreshes every 30 s and on every filter change. Clicking a metric card filters by that event type.

## 2. Folder structure

```
siem-dashboard/
├── docker-compose.yml
├── README.md
├── backend/
│   ├── app.py              Flask API + serves frontend
│   ├── generate_data.py    simulated events -> Elasticsearch
│   └── requirements.txt
├── data/
│   └── sample_security_events.ndjson   (written by generate_data.py)
└── frontend/
    ├── index.html
    ├── css/style.css
    └── js/app.js
```
Create these folders in VS Code (File > Open Folder > new folder `siem-dashboard`), then create each file at the path above and paste its contents.

## 3. Windows installation

1. **Docker Desktop**: install from docker.com, keep "Use WSL 2" ticked, restart, open Docker Desktop and wait for "Engine running". In Docker Desktop > Settings > Resources, give it at least 4 GB RAM.
2. **Python 3.10+**: install from python.org and tick **Add python.exe to PATH**. Check: `python --version`.
3. **VS Code**: install, with the Python extension.

## 4. Run the project (PowerShell in the project folder)

```powershell
# 1) Start Elasticsearch and Kibana (first run downloads ~1.5 GB)
docker compose up -d
docker compose ps                      # wait until siem-elasticsearch says "healthy" (1-2 min)
curl.exe http://localhost:9200         # should print JSON with "cluster_name": "siem-lab"

# 2) Python environment
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1           # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt

# 3) Load simulated events
python generate_data.py --reset

# 4) Start the dashboard
python app.py
```
Open **http://localhost:5000** (dashboard) and **http://localhost:5601** (Kibana).
Stop: `Ctrl+C`, then `docker compose down` (add `-v` to delete stored data).
Add more data any time: `python generate_data.py --count 3000` (without `--reset` it adds to the index).

## 5. Build the Kibana dashboard

1. Kibana > menu > **Stack Management > Data Views > Create data view**: name `siem-security-events`, index pattern `siem-security-events`, timestamp field `@timestamp`.
2. **Analytics > Dashboard > Create dashboard > Create visualization** (Lens), set time picker to *Last 7 days*:
   - Metric: Count of records (total events)
   - Bar (stacked): X `@timestamp`, Y count, break down by `event_type` (events over time)
   - Donut: slice by `severity`
   - Horizontal bar: top values of `source_ip`, size 10
   - Table: columns `@timestamp`, `severity`, `event_type`, `source_ip`, `user`, `message`
   - Three Metric panels using KQL filters: `event_type : "brute_force"`, `event_type : "privilege_escalation"`, `event_type : "data_exfiltration"`
3. Save as **SIEM Security Overview**. Use the filter bar and KQL search (e.g. `severity : "critical" and source_ip : "203.0.113.45"`).

## 6. Testing

| # | Test | Expected |
|---|------|----------|
| 1 | `docker compose ps` | Both services running, Elasticsearch healthy |
| 2 | `curl.exe http://localhost:5000/api/health` | `"status":"ok"` and `"documents":1500` |
| 3 | `curl.exe "http://localhost:5000/api/dashboard?range=24h"` | JSON with `total`, `by_type`, `timeline`, `top_ips` |
| 4 | Open dashboard | 4 metric cards, 2 charts, IP list and alerts table filled |
| 5 | Click "Brute-force attacks" card | Table and charts show only brute-force; card highlighted |
| 6 | Search `203.0.113.45` | Only events from that IP |
| 7 | Search `jsmith`, then `vpn-gw` | Results narrow by user / host |
| 8 | Severity = Critical, range = Last hour | Counts drop; empty state message if none |
| 9 | Run `python generate_data.py --count 500`, press Refresh | Total grows by about 500 |
| 10 | Stop Elasticsearch: `docker compose stop elasticsearch`, refresh | Red banner explains how to start it; status shows Disconnected |
| 11 | `docker compose start elasticsearch`, wait, refresh | Dashboard recovers |
| 12 | Shrink the browser to phone width | Cards stack, table scrolls sideways |

## 7. Troubleshooting

- **Elasticsearch keeps restarting**: raise Docker Desktop memory (Settings > Resources) or run `wsl --shutdown` and restart Docker.
- **Port 9200/5601/5000 in use**: stop the other program, or change the left side of the port mapping in `docker-compose.yml`.
- **Banner says index not found**: run `python generate_data.py --reset`.
- **Charts missing**: the page loads Chart.js from cdnjs, so it needs internet access.
- **`ModuleNotFoundError`**: activate the venv (`.\.venv\Scripts\Activate.ps1`) and run `pip install -r requirements.txt`.

## 8. Screenshots checklist

- [ ] `docker compose ps` showing both containers running
- [ ] `curl.exe http://localhost:9200` output
- [ ] Terminal after `generate_data.py` ("Indexed 1500 events")
- [ ] Full custom dashboard (top to bottom, Last 7 days)
- [ ] Each metric card selected (brute-force, privilege escalation, data exfiltration)
- [ ] Search result for an IP address, and for a username
- [ ] Severity = Critical filter applied
- [ ] Alerts table with pagination
- [ ] Error banner with Elasticsearch stopped
- [ ] Kibana data view settings
- [ ] Kibana dashboard with all panels
- [ ] Kibana Discover with a KQL query
- [ ] Dashboard at phone width (browser dev tools)
- [ ] VS Code with the project folder open

## 9. Internship report outline

1. **Title page and abstract**
2. **Introduction**: purpose of a SIEM, problem statement, objectives, scope (simulated data only)
3. **Background**: log collection, correlation, ELK Stack, MITRE ATT&CK (T1110 Brute Force, T1548 Abuse Elevation Control, T1041 Exfiltration Over C2 Channel)
4. **Requirements**: functional (metrics, filters, charts) and non-functional (usability, error handling, local security)
5. **System design**: architecture diagram, data model (index mapping), API design, UI design choices
6. **Implementation**: Docker Compose, data generator, Flask API and queries (filters, aggregations), frontend, Kibana dashboard
7. **Testing and results**: test table from section 6 with screenshots
8. **Security considerations**: input handling (wildcard stripping, HTML escaping), why security is disabled in the lab, what production needs (TLS, authentication, role-based access, retention)
9. **Limitations**: simulated data, no real log shipper, no alert notifications, single-node cluster
10. **Future work**: Filebeat/Logstash ingestion of real logs, detection rules and alerting, threat-intel enrichment, authentication
11. **Conclusion**, **References**, **Appendix** (source code, screenshots)

## 10. Demo video script (about 5 minutes)

1. **0:00 Intro**: "This is a SIEM dashboard built on Elasticsearch and Kibana. All data you will see is simulated for training."
2. **0:30 Architecture**: show the diagram and folder structure in VS Code.
3. **1:00 Start the stack**: run `docker compose up -d`, then `docker compose ps`.
4. **1:30 Load data**: activate the venv, run `generate_data.py --reset`, point out `[SIMULATED]` messages.
5. **2:00 Dashboard tour**: start `app.py`; walk through total events, the three threat cards, timeline spikes, severity donut, top source IPs, alerts table.
6. **3:00 Filtering**: click the brute-force card, search `203.0.113.45`, set severity to Critical, change the time range.
7. **3:45 Kibana**: show the data view, a Lens chart, and a KQL query in Discover.
8. **4:15 Error handling**: stop Elasticsearch, show the banner, restart and refresh.
9. **4:40 Wrap-up**: summarise what was built, the limitations, and future work (real log ingestion and alert rules).
