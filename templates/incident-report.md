# Incident Report Template

[Templates](README.md) · [Detailed examples](incident-report-detailed.md)

Copy the blank template. Use authorized case identifiers and record only supported findings.

## How to fill out the report

[Detailed guidance and disposition examples](incident-report-detailed.md#how-to-fill-out-the-report).

## Blank template

**Title:** [Incident or hunt]  
**Case / incident ID:** [Assigned IDs, or not applicable]  
**Owner / severity / priority:** [Assigned values]  

## Incident Response Summary

**Category:** [Assigned category and context.]

**Summary:** [One sentence describing the date, verified evidence, response and outcome.]

**What is an incident report?** A written record of a cybersecurity investigation.

**How to read the results:** Verified findings are separate from unconfirmed activity.

## The 5 Ws

- **Who:** [Analyst or responsible team.]
- **What:** [Activity investigated.]
- **When:** [Time window and timezone.]
- **Where:** [Affected scope.]
- **Why:** [Investigation objective.]

## Evidence and timeline

| Time | Source | Verified finding | Limitation |
|---|---|---|---|
| [UTC or local time] | [Authorized source] | [Observed evidence] | [Unverified scope] |

## Scope and impact

[Affected assets, confirmed impact and missing evidence.]

## Root Cause Analysis (RCA)

[Verified cause or unknown; do not infer a cause from timing alone.]

## Response and recovery

[Approved actions, status and verification. Do not claim completion without evidence.]

## Disposition and handoff

**Disposition:** [Confirmed, benign, false positive, inconclusive, or not assessed; explain evidence.]

**Next action:** [Owner, deadline, required validation.]

**Handoff:** [One sentence on findings and outstanding risk.]

## Complete example: APT29-informed incident report

[View completed example](incident-report-detailed.md#complete-example-apt29-informed-incident-report).

## December 12 follow-up: handset DNS lab validation

[View detailed follow-up](incident-report-detailed.md#december-12-follow-up-handset-dns-lab-validation).

## December 12 follow-up: AndroSnitch Splunk coverage

[View detailed follow-up](incident-report-detailed.md#december-12-follow-up-androsnitch-splunk-coverage).

## December 12 follow-up: Sentinel identity coverage

[View detailed follow-up](incident-report-detailed.md#december-12-follow-up-sentinel-identity-coverage).

## Current TheHive-style IR summary (December 2026)

[View the completed example](incident-report-detailed.md#current-thehive-style-ir-summary-december-2026).

Preserve original logs privately, and use a sanitized report for public documentation.
