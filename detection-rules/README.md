# SIEM Dashboard - Detection Rules

## Overview
This folder contains three custom detection rules developed for the SIEM Dashboard internship project. The rules use simulated security events stored in Elasticsearch.

Elasticsearch index: `siem-security-events`

## 1. Credential Stuffing Detection

**Purpose:** Identify a source IP attempting to access multiple user accounts within a short period.

- Event type: `credential_stuffing`
- Severity: High
- Threshold: 5 or more unique usernames
- Time window: 5 minutes
- Grouping field: `source_ip`
- Detection method: Terms aggregation, cardinality aggregation, and bucket selector.

**Test result:**
- Source IP: `198.51.100.50`
- Events detected: 6
- Unique usernames: 6
- Result: Detection condition satisfied.

## 2. DNS Tunnelling Detection

**Purpose:** Identify repeated suspicious DNS tunnelling events originating from the same source IP.

- Event type: `dns_tunnelling`
- Severity: Critical
- Threshold: 2 or more events
- Grouping field: `source_ip`
- Detection method: Terms aggregation, value count, and bucket selector.

**Test result:**
- Source IP: `10.0.4.21`
- DNS events detected: 2
- Result: Detection condition satisfied.

Note: This rule currently counts matching indexed events without a defined time window.

## 3. PowerShell Exploitation Detection

**Purpose:** Identify simulated PowerShell exploitation activity containing the `EncodedCommand` indicator.

- Event type: `powershell_exploitation`
- Severity: Critical
- Threshold: At least 1 matching event
- Indicator: `EncodedCommand`
- Grouping field: `source_ip`
- Detection method: Match phrase query, terms aggregation, value count, and bucket selector.

**Test result:**
- Source IP: `10.0.4.35`
- Matching events detected: 2
- Result: Detection condition satisfied.

Note: Encoded PowerShell commands can also be used legitimately. This indicator alone does not prove malicious activity.

## Testing and Validation

All three detection rules were tested against simulated security events stored in Elasticsearch.

The JSON files were also validated using Python's JSON parser.

Validation result: All three JSON files are valid.

## Important Notes

- The current queries filter for `simulated: true` to support controlled testing.
- These rules demonstrate detection logic; they are not yet configured as scheduled or automatic alerting rules.
- For production use, simulated-event filters, time windows, thresholds, and additional context should be reviewed and adjusted.
- Detection results should be investigated before classifying activity as a confirmed security incident.

## Project Structure

```text
siem-dashboard/
|
+-- detection-rules/
|   +-- credential_stuffing.json
|   +-- dns_tunnelling.json
|   +-- powershell_exploitation.json
|   +-- README.md
```
