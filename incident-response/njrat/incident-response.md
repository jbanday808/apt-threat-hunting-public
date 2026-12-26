# Incident response and mitigation: suspected njRAT

[Back to the proactive hunt](../../threat-hunt/njrat/README.md) · [Incident report](incident-report.md)

**What is incident response?** Incident response is the process of investigating and addressing a confirmed security incident. For example, an authorized response may include isolating an affected computer, preserving records and verifying safe recovery. Recommendations are not completed actions until performed and verified.

This is the response workflow for a **future corroborated alert**, aligned with [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final). The seven headings below are practical handling steps. The current lab hunt did not warrant incident declaration or containment.

## 1. Preparation
Define host and time scope, retention, authorized approvers, and a private evidence location. Verify process-start hashing and measure DNS and connection coverage separately. Record the time basis for each source; use stable identifiers when timestamps disagree.

## 2. Detection
Record the alert ID, observed UTC time, host, user, and exact evidence. Validate the original event before escalating an automated verdict. YARA can establish a file matched a pattern; a verified process-start hash establishes the known executable ran. A DNS query does not establish a connection.

## 3. Analysis
Use process GUIDs to verify what launched the file and which subsequent activity belongs to it. Scope related hosts and accounts. Attribute initial access only if endpoint file provenance connects the executed copy to the specific delivered or downloaded copy. Matching hashes prove identical content, not the delivery path. If execution is verified but provenance is missing, record **“Execution confirmed; initial access undetermined.”**

## 4. Containment
**Not performed in this hunt.** If execution or ongoing harm is corroborated, escalate to the incident lead and coordinate targeted isolation under the approved playbook. Preserve raw alert and endpoint evidence, and preserve volatile evidence when feasible without delaying urgent containment. Record approval, action time, impact, and the next check.

## 5. Eradication
**Not performed in this hunt.** Remove verified malicious artifacts and persistence, or rebuild when integrity cannot be established. Fix the verified entry path. Revoke sessions or reset affected credentials when justified by the evidence and response policy.

## 6. Recovery
**Not applicable in this hunt.** For a confirmed incident, restore service in stages. Validate expected business functions, protective controls, and telemetry delivery. Agree on a monitoring window, reopening criteria, and the owner who signs off.

## 7. Post-incident activity
For this hunt, preserve the no-match counts and coverage limits. For a real incident, record the evidence timeline, decision rationale, impact, and root cause or evidence gap. Assign each corrective action an owner, due date, and measurable acceptance check.

## Proposed mitigation and verification

| Priority | Mitigation | Verification |
| --- | --- | --- |
| 1 | Measure SHA-256 and connection-event coverage over a fixed interval. | Match benign local and Splunk records, then verify expected event counts and retained dates. |
| 2 | Pilot the combined YARA rule as a triage signal. | Run it against known-good Windows .NET files and known positives in approved static tooling. Record results before widening deployment. |
| 3 | Review endpoint execution and attachment controls where applicable. | Verify approved applications still work and test the intended controls with harmless fixtures. No delivery channel was established in this hunt. |
| 4 | Corroborate embedded hostnames in authorized DNS, proxy, and endpoint records. | Confirm the originating process and connection context before recommending a block. Avoid blanket blocks based on shared infrastructure or static strings alone. |
