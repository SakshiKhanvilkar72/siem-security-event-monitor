"""
Generates SIMULATED security events and loads them into Elasticsearch.
All events are fake. IPs come from reserved documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and private ranges (10.0.0.0/8).

Usage (from the backend folder, venv active):
    python generate_data.py                 # create index + load 1500 events
    python generate_data.py --count 3000    # more events
    python generate_data.py --reset         # delete index first, then reload
    python generate_data.py --no-load       # only write ../data/sample_security_events.ndjson
"""
import argparse
import json
import os
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ES_URL = os.getenv("ES_URL", "http://localhost:9200")
INDEX = os.getenv("ES_INDEX", "siem-security-events")
OUT_FILE = Path(__file__).resolve().parent.parent / "data" / "sample_security_events.ndjson"

MAPPING = {
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "event_id": {"type": "keyword"},
            "event_type": {"type": "keyword"},
            "severity": {"type": "keyword"},
            "rule_name": {"type": "keyword"},
            "source_ip": {"type": "ip"},
            "destination_host": {"type": "keyword"},
            "user": {"type": "keyword"},
            "message": {"type": "text"},
            "failed_attempts": {"type": "integer"},
            "bytes_out": {"type": "long"},
            "simulated": {"type": "boolean"},
        }
    }
}

BRUTE_IPS = ["203.0.113.45", "203.0.113.77", "198.51.100.23", "198.51.100.200", "192.0.2.15", "203.0.113.9"]
INTERNAL_IPS = ["10.0.4.21", "10.0.4.35", "10.0.7.12", "10.0.9.8"]
EXFIL_IPS = ["10.0.4.35", "10.0.7.12", "192.0.2.88"]
HOSTS = ["web-01", "db-01", "vpn-gw", "file-srv", "dc-01"]
USERS = ["admin", "root", "svc_backup", "jsmith", "alee", "mkhan"]
PRIV_METHODS = [
    "sudo executed to gain root shell",
    "user added to local Administrators group",
    "unexpected SUID binary executed",
    "service account token elevated",
]


def brute_force():
    attempts = random.choice([random.randint(5, 25), random.randint(20, 60), random.randint(50, 150)])
    sev = "critical" if attempts >= 100 else "high" if attempts >= 50 else "medium" if attempts >= 20 else "low"
    user = random.choice(USERS)
    host = random.choice(["vpn-gw", "web-01", "dc-01"])
    return {
        "event_type": "brute_force", "severity": sev, "rule_name": "Multiple failed logins from one source",
        "source_ip": random.choice(BRUTE_IPS), "destination_host": host, "user": user,
        "failed_attempts": attempts,
        "message": f"[SIMULATED] {attempts} failed logins for '{user}' on {host} within 5 minutes",
    }


def privilege_escalation():
    method = random.choice(PRIV_METHODS)
    user = random.choice(["jsmith", "alee", "mkhan", "svc_backup"])
    host = random.choice(HOSTS)
    sev = random.choices(["medium", "high", "critical"], weights=[3, 5, 2])[0]
    return {
        "event_type": "privilege_escalation", "severity": sev, "rule_name": "Unexpected privilege change",
        "source_ip": random.choice(INTERNAL_IPS), "destination_host": host, "user": user,
        "message": f"[SIMULATED] {method} by '{user}' on {host}",
    }


def data_exfiltration():
    mb = random.choice([random.randint(60, 300), random.randint(300, 900), random.randint(900, 3000)])
    sev = "critical" if mb >= 1500 else "high" if mb >= 500 else "medium" if mb >= 150 else "low"
    host = random.choice(["file-srv", "db-01", "web-01"])
    user = random.choice(["jsmith", "alee", "svc_backup"])
    return {
        "event_type": "data_exfiltration", "severity": sev, "rule_name": "Large outbound transfer",
        "source_ip": random.choice(EXFIL_IPS), "destination_host": host, "user": user,
        "bytes_out": mb * 1024 * 1024,
        "message": f"[SIMULATED] {mb} MB sent from {host} to an external address by '{user}'",
    }

def credential_stuffing():
    attempts = random.randint(20, 60)
    user = random.choice(USERS)
    host = random.choice(["vpn-gw", "web-01", "dc-01"])
    return {
        "event_type": "credential_stuffing",
        "severity": "high",
        "rule_name": "Multiple usernames targeted from one source",
        "source_ip": random.choice(BRUTE_IPS),
        "destination_host": host,
        "user": user,
        "failed_attempts": attempts,
        "message": f"[SIMULATED] Credential stuffing: {attempts} failed login attempts targeting multiple accounts on {host}",
    }


def dns_tunnelling():
    domain = random.choice([
        "a8f92k3m7x.example.test",
        "longencodedpayload.example.test",
        "data-exfil.example.test",
    ])
    return {
        "event_type": "dns_tunnelling",
        "severity": "critical",
        "rule_name": "Suspicious DNS tunnelling pattern",
        "source_ip": random.choice(INTERNAL_IPS),
        "destination_host": "dns-resolver",
        "user": random.choice(USERS),
        "message": f"[SIMULATED] Suspicious high-entropy DNS query detected: {domain}; unusual repeated DNS requests",
    }


def powershell_exploitation():
    commands = [
        "powershell.exe -EncodedCommand SIMULATED_PAYLOAD",
        "powershell.exe -ExecutionPolicy Bypass -File suspicious_script.ps1",
        "powershell.exe -NoProfile -WindowStyle Hidden -Command SIMULATED_TEST",
    ]
    return {
        "event_type": "powershell_exploitation",
        "severity": "critical",
        "rule_name": "Suspicious PowerShell execution",
        "source_ip": random.choice(INTERNAL_IPS),
        "destination_host": random.choice(HOSTS),
        "user": random.choice(USERS),
        "message": f"[SIMULATED] Suspicious PowerShell command detected: {random.choice(commands)}",
    }


def make_detection_test_events():
    now = datetime.now(timezone.utc)
    events = []

    # Credential stuffing: same IP, multiple usernames, within 5 minutes
    for i, username in enumerate(["admin", "jsmith", "mkhan", "alee", "root", "testuser"]):
        events.append({
            "event_type": "credential_stuffing",
            "severity": "high",
            "rule_name": "Credential stuffing detection test",
            "source_ip": "198.51.100.50",
            "destination_host": "vpn-gw",
            "user": username,
            "failed_attempts": 5,
            "message": f"[SIMULATED TEST] Multiple failed login attempts for {username}",
            "@timestamp": (now - timedelta(seconds=i * 30)).isoformat(timespec="seconds"),
            "event_id": str(uuid.uuid4()),
            "simulated": True,
        })

    # DNS tunnelling test event
    events.append({
        "event_type": "dns_tunnelling",
        "severity": "critical",
        "rule_name": "DNS tunnelling detection test",
        "source_ip": "10.0.4.21",
        "destination_host": "dns-resolver",
        "user": "testuser",
        "message": "[SIMULATED TEST] Repeated suspicious high-entropy DNS queries",
        "@timestamp": now.isoformat(timespec="seconds"),
        "event_id": str(uuid.uuid4()),
        "simulated": True,
    })

    # PowerShell exploitation test event
    events.append({
        "event_type": "powershell_exploitation",
        "severity": "critical",
        "rule_name": "PowerShell detection test",
        "source_ip": "10.0.4.35",
        "destination_host": "web-01",
        "user": "testuser",
        "message": "[SIMULATED TEST] powershell.exe -EncodedCommand SIMULATED_PAYLOAD",
        "@timestamp": now.isoformat(timespec="seconds"),
        "event_id": str(uuid.uuid4()),
        "simulated": True,
    })

    return events


def make_events(count):
    now = datetime.now(timezone.utc)
    bursts = [now - timedelta(hours=random.uniform(2, 160)) for _ in range(5)]
    events = []
    for _ in range(count):
        if random.random() < 0.4:
            ts = random.choice(bursts) + timedelta(minutes=random.gauss(0, 25))
        else:
            ts = now - timedelta(minutes=random.uniform(0, 7 * 24 * 60))
        ts = min(ts, now)
        maker = random.choices(
    [
        brute_force,
        privilege_escalation,
        data_exfiltration,
        credential_stuffing,
        dns_tunnelling,
        powershell_exploitation
    ],
    weights=[40, 20, 15, 10, 8, 7]
)[0]
        doc = maker()
        doc.update({
            "@timestamp": ts.isoformat(timespec="seconds"),
            "event_id": str(uuid.uuid4()),
            "simulated": True,
        })
        events.append(doc)
    events.sort(key=lambda d: d["@timestamp"])
    return events


def main():
    parser = argparse.ArgumentParser(description="Generate simulated SIEM events")
    parser.add_argument("--count", type=int, default=1500)
    parser.add_argument("--reset", action="store_true", help="delete the index before loading")
    parser.add_argument("--no-load", action="store_true", help="only write the sample file")
    args = parser.parse_args()

    events = make_events(max(1, args.count))
    events.extend(make_detection_test_events())
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with OUT_FILE.open("w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    print(f"Wrote {len(events)} simulated events to {OUT_FILE}")
    if args.no_load:
        return 0

    try:
        from elasticsearch import Elasticsearch, helpers
        es = Elasticsearch(ES_URL, request_timeout=15)
        if not es.ping():
            raise ConnectionError("ping failed")
        if args.reset and es.indices.exists(index=INDEX):
            es.indices.delete(index=INDEX)
            print(f"Deleted index '{INDEX}'")
        if not es.indices.exists(index=INDEX):
            es.indices.create(index=INDEX, **MAPPING)
            print(f"Created index '{INDEX}'")
        actions = ({"_index": INDEX, "_id": e["event_id"], "_source": e} for e in events)
        ok, errors = helpers.bulk(es, actions, raise_on_error=False)
        es.indices.refresh(index=INDEX)
        print(f"Indexed {ok} events into '{INDEX}'. Errors: {len(errors)}")
        return 0 if not errors else 1
    except ImportError:
        print("ERROR: run 'pip install -r requirements.txt' inside your virtual environment first.")
    except Exception as exc:
        print(f"ERROR: could not load data into Elasticsearch at {ES_URL}: {exc}")
        print("Check that Docker Desktop is running and 'docker compose ps' shows siem-elasticsearch as healthy.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
