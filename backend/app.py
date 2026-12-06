"""
Flask API + static file server for the SIEM dashboard.
Run from the backend folder:  python app.py   ->  http://localhost:5000
"""
import ipaddress
import os
from pathlib import Path

from elasticsearch import ConnectionError as ESConnectionError
from elasticsearch import Elasticsearch, NotFoundError, TransportError
from flask import Flask, jsonify, request, send_from_directory

ES_URL = os.getenv("ES_URL", "http://localhost:9200")
INDEX = os.getenv("ES_INDEX", "siem-security-events")
FRONTEND = Path(__file__).resolve().parent.parent / "frontend"

TYPES = [
    "brute_force",
    "privilege_escalation",
    "data_exfiltration",
    "credential_stuffing",
    "dns_tunnelling",
    "powershell_exploitation"
]

SEVERITIES = ["low", "medium", "high", "critical"]
RANGES = {"1h": "5m", "24h": "1h", "7d": "6h", "30d": "1d"}  # range -> histogram bucket size

app = Flask(__name__, static_folder=str(FRONTEND), static_url_path="")
es = Elasticsearch(ES_URL, request_timeout=10)


def build_query():
    rng = request.args.get("range", "7d")
    if rng not in RANGES:
        rng = "7d"
    filters = [{"range": {"@timestamp": {"gte": f"now-{rng}", "lte": "now"}}}]
    etype = request.args.get("type", "")
    sev = request.args.get("severity", "")
    if etype in TYPES:
        filters.append({"term": {"event_type": etype}})
    if sev in SEVERITIES:
        filters.append({"term": {"severity": sev}})

    must = []
    q = (request.args.get("q") or "").strip()[:100]
    if q:
        try:
            ipaddress.ip_address(q)
            must.append({"term": {"source_ip": q}})
        except ValueError:
            safe = q.replace("*", "").replace("?", "").replace("\\", "")
            if safe:
                must.append({"bool": {"minimum_should_match": 1, "should": [
                    {"match": {"message": safe}},
                    {"wildcard": {"user": {"value": f"*{safe}*", "case_insensitive": True}}},
                    {"wildcard": {"destination_host": {"value": f"*{safe}*", "case_insensitive": True}}},
                    {"wildcard": {"rule_name": {"value": f"*{safe}*", "case_insensitive": True}}},
                ]}})
    return rng, {"bool": {"filter": filters, "must": must}}


def counts(buckets, keys):
    result = {k: 0 for k in keys}
    for b in buckets:
        result[b["key"]] = b["doc_count"]
    return result


@app.errorhandler(NotFoundError)
def index_missing(_):
    return jsonify(error=f"Index '{INDEX}' not found. Run: python generate_data.py"), 404


@app.errorhandler(ESConnectionError)
def es_down(_):
    return jsonify(error=f"Cannot reach Elasticsearch at {ES_URL}. Start it with: docker compose up -d"), 503


@app.errorhandler(TransportError)
def es_transport(exc):
    return jsonify(error=f"Elasticsearch error: {exc}"), 502


@app.errorhandler(Exception)
def unexpected(exc):
    app.logger.exception(exc)
    return jsonify(error="Unexpected server error. See the Flask terminal for details."), 500


@app.get("/")
def home():
    return send_from_directory(FRONTEND, "index.html")


@app.get("/api/health")
def health():
    if not es.ping():
        return jsonify(status="down", error=f"Cannot reach Elasticsearch at {ES_URL}"), 503
    exists = es.indices.exists(index=INDEX)
    docs = es.count(index=INDEX)["count"] if exists else 0
    return jsonify(status="ok", index=INDEX, index_exists=bool(exists), documents=docs)


@app.get("/api/dashboard")
def dashboard():
    rng, query = build_query()
    body = es.search(
        index=INDEX, query=query, size=0, track_total_hits=True,
        aggs={
            "types": {"terms": {"field": "event_type", "size": 10}},
            "severity": {"terms": {"field": "severity", "size": 10}},
            "timeline": {
                "date_histogram": {
                    "field": "@timestamp", "fixed_interval": RANGES[rng], "min_doc_count": 0,
                    "extended_bounds": {"min": f"now-{rng}", "max": "now"},
                },
                "aggs": {"types": {"terms": {"field": "event_type", "size": 10}}},
            },
            "top_ips": {
                "terms": {"field": "source_ip", "size": 8},
                "aggs": {"main_type": {"terms": {"field": "event_type", "size": 1}}},
            },
        },
    )
    aggs = body["aggregations"]
    timeline = []
    for b in aggs["timeline"]["buckets"]:
        row = {"t": b["key"]}
        row.update(counts(b["types"]["buckets"], TYPES))
        timeline.append(row)
    top_ips = []
    for b in aggs["top_ips"]["buckets"]:
        sub = b["main_type"]["buckets"]
        top_ips.append({"ip": b["key"], "count": b["doc_count"], "main_type": sub[0]["key"] if sub else None})
    return jsonify(
        range=rng,
        total=body["hits"]["total"]["value"],
        by_type=counts(aggs["types"]["buckets"], TYPES),
        by_severity=counts(aggs["severity"]["buckets"], SEVERITIES),
        timeline=timeline,
        top_ips=top_ips,
    )


@app.get("/api/alerts")
def alerts():
    _, query = build_query()
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(50, max(1, int(request.args.get("size", 10))))
    except ValueError:
        return jsonify(error="page and size must be numbers"), 400
    body = es.search(
        index=INDEX, query=query, size=size, from_=(page - 1) * size,
        sort=[{"@timestamp": "desc"}], track_total_hits=True,
    )
    return jsonify(
        page=page, size=size, total=body["hits"]["total"]["value"],
        alerts=[h["_source"] for h in body["hits"]["hits"]],
    )


if __name__ == "__main__":
    print(f"Dashboard: http://localhost:5000   (Elasticsearch: {ES_URL}, index: {INDEX})")
    app.run(host="127.0.0.1", port=5000, debug=True)
