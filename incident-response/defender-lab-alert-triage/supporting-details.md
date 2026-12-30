[Back to concise incident report](incident-report.md)

# ID 3: Multiple threat families detected including Ransomware on one endpoint

[Incident Response](../README.md) · [Detection Engineering](../../detection-engineering/README.md) · [Repository home](../../README.md)

**Author:** James Banday | **Environment:** Authorized cybersecurity training | **Tool:** Microsoft Defender XDR / Defender for Endpoint

**Microsoft Defender reference:** Case ID 3 | Incident ID 129 ([Open Case 3 in Microsoft Defender](https://security.microsoft.com/casesv2/incident/3)). Authorized portal access is required.

## Incident Response Summary

**Category:** Exploit, Malware, Ransomware, Suspicious Activity and Unwanted Software (Microsoft Defender), High case severity. [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) describes the reported training context; [CAT 3 – Unsuccessful Activity Attempt (Event)](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=52) is an illustrative prevention reference only.

**Summary:** On **December 25, 2026 HST**, Microsoft Defender detected suspicious training files on one Windows endpoint. The Cyber Threat Hunter reviewed **40 alerts and 69 prevented file evidence entries**, verifying one quarantine action. Case 3 (Incident 129) was reported closed on December 29; saved notes record Benign Positive – Security Testing. Final classification field and complete recovery remain unverified.

**What is an incident report?** A written record of a security investigation, including findings, evidence, response actions and next steps. Training reports must not be presented as confirmed production incidents.

**How to read the results:** Findings describe observed evidence; limitations identify what could not be verified. A detection does not prove successful execution, and closure does not prove complete recovery.

## The 5 Ws

- **Who:** The Cyber Threat Hunter reviewed the training case; no attacker was identified.
- **What:** Reconciled the alert export, file verdicts and verified response action.
- **When:** December 25, 9:30:55–9:31:49 PM HST; case created and reportedly closed December 29.
- **Where:** One authorized Windows training endpoint and Microsoft Defender records.
- **Why:** Distinguish prevention from execution and verify response outcomes.

## Key findings

| Evidence | Verified result | Meaning |
|---|---:|---|
| Alerts | 40/40 active at report generation | Alert status requires analyst review. |
| Severity | 24 informational, 12 low, 3 medium, 1 high | Prioritize higher-severity findings without ignoring lower-severity evidence. |
| Categories | 5 | Exploit, malware, ransomware, suspicious activity and unwanted software. |
| Impacted assets | 1 lab endpoint | No additional asset was listed in the reviewed case. |
| File evidence records | 69 | Report counts reflect evidence entries, not necessarily unique files. |
| Prevention status | 69/69 prevented | Defender reported prevention for every listed file evidence entry. |
| File verdicts | 68 malicious, 1 suspicious | Verdicts reflect Defender's assessment, not proof of execution. |
| Activity period | 54 seconds | A concentrated cluster of detection activity on December 25. |
| MITRE ATT&CK tactics | 0 mapped in the report | No runtime technique execution established by the case report. |

**Important:** The case report establishes prevention, not successful ransomware execution or proof of complete endpoint cleanup. Multiple threat families were detected; attribution of every detection to WannaCry is not established. The separately documented [WannaCry investigation](../wannacry/incident-report.md) remains a distinct case.

## Alert export reconciliation

The separate 40-row alert CSV corroborated the case report's severity distribution, single-device scope and 54.139-second activity window. All 40 rows were sourced from Antivirus, correlated by the same endpoint and marked New with no determination set. Thirty-eight alert titles explicitly reported prevention; two post-exploitation-tool alerts require individual outcome review rather than an assumption based on title alone. The case report separately documented prevention for all 69 file evidence records.

Alert-level category labels provide additional context but do not establish successful execution or confirmed MITRE ATT&CK technique activity. The raw CSV remains private.

## Microsoft Defender incident scoring and severity

### What is a priority score?

Microsoft Defender uses machine learning to assign an incident a score from 0 to 100. A higher score helps analysts decide which case needs attention first. The calculation considers the seriousness of alerts, importance of affected assets, threat intelligence, unusual activity and attack-disruption signals. Microsoft does not provide a fixed point-by-point formula in its public guidance.

| Priority | Score range | Simple explanation |
|---|---:|---|
| 🔴 Top | 86–100 | Review first. |
| 🟠 Medium | 15–85 | Investigate according to urgency and impact. |
| ⚪ Low | 0–14 | Review through normal triage procedures. |

**Source:** [Microsoft Learn – Prioritize incident cases](https://learn.microsoft.com/en-us/defender-xdr/prioritize-incident-cases) and [Microsoft Learn – Incident priority scoring](https://learn.microsoft.com/en-us/defender-xdr/incident-queue).

### What is severity?

Severity describes the potential harm of a detected threat. Priority score helps determine the order of investigation. A high-severity alert can belong to a medium-priority incident.

| Severity | Plain-language explanation | Practical example |
|---|---|---|
| 🔴 **High** | Serious potential harm to a device or wider organization. | Defender detects activity consistent with ransomware. An analyst investigates immediately to assess possible damage. |
| 🟠 **Medium** | Suspicious behavior that may indicate a security incident. | An unexpected program changes important Windows settings. An analyst checks whether the change was authorized. |
| 🟡 **Low** | A security concern with a potentially limited impact. | Antivirus stops and remediates common malware on one computer. An analyst verifies the scope and response result. |
| ⚪ **Informational** | A security observation useful for awareness and investigation. | Antivirus blocks a malicious download before infection. An analyst checks the prevention record for context. |

**Source:** [Microsoft Learn – Defender for Endpoint alert severity](https://learn.microsoft.com/en-us/defender-endpoint/alerts-queue#severity). Examples illustrate potential classifications; actual severity depends on observed behavior and organizational risk.

### Example from Case 3

| Case detail | Recorded result |
|---|---|
| Initial priority score | 87 |
| Most recent score in exported activity log | 89 (Top priority) |
| Case severity | High |
| Alert severity breakdown | 1 High, 3 Medium, 12 Low, 24 Informational |

**Overview:** Defender raised the incident severity from Informational to High as alerts were correlated. The priority score changed during case processing, reaching 89 at 5:15:40 PM HST on December 29. The score represents investigation urgency, not an 89% probability of compromise. The report does not establish the exact contribution of each signal.

**Why it matters:** Examine high-risk alerts promptly, validate prevention and response outcomes, and avoid dismissing lower-severity alerts without review. A score alone does not determine whether an incident is malicious or resolved.

## Timeline of events

All times use Hawaii Standard Time (HST, UTC−10). Activity timestamps describe when events occurred; case timestamps describe when Defender grouped and reviewed the alerts.

| Date | Time (HST) | Event | Evidence |
|---|---|---|---|
| Dec 25, 2026 | 9:30:34 PM | Earlier full antivirus scan completed. | Prior scan record; before the detection cluster. |
| Dec 25, 2026 | 9:30:55 PM | First case alert activity; one completed file quarantine recorded. | Alert export and file action details. |
| Dec 25, 2026 | 9:31:49 PM | Last case alert activity; 40 alerts recorded over approximately 54 seconds. | Alert export. |
| Dec 29, 2026 | 4:24:26 PM | Defender created Case 3; severity increased from Informational to Low. | Case activity log. |
| Dec 29, 2026 | 4:24:27 PM | Automated correlation raised severity from Low to Medium, then High. | Case activity log. |
| Dec 29, 2026 | 4:24:29 PM | Initial priority score set to 87. | Case activity log. |
| Dec 29, 2026 | 4:24:39 PM | Priority score changed from 87 to 86, then to 88. | Case activity log. |
| Dec 29, 2026 | 4:24:48 PM | Priority score changed from 88 to 87. | Case activity log. |
| Dec 29, 2026 | 4:24:52 PM | Priority score changed from 87 to 86. | Case activity log. |
| Dec 29, 2026 | 4:24:59 PM | Priority score changed from 86 to 87. | Case activity log. |
| Dec 29, 2026 | 4:33 PM | Automatic device isolation completed under a separate EDR incident. | Defender Action Center; not a Case 3 action. |
| Dec 29, 2026 | 5:15:35 PM | Case assigned for investigation. | Case activity log. |
| Dec 29, 2026 | 5:15:40 PM | Priority score increased from 87 to 89. | Case activity log. |
| Dec 29, 2026 | 5:28 PM | Case report exported with 40 active alerts and 69 prevented file evidence entries. | 19-page report, including activity log on pages 18–19. |
| Dec 29, 2026 | Approximately 5:48 PM | Case closure reported by the lab operator. | Operator report; exact portal closure time unverified. |
| Dec 29, 2026 | By approximately 5:53 PM | Lab operator reported deleting the affected VM. | Operator report; exact deletion time unverified. |

**Timeline summary:** Defender recorded the initial alert activity on December 25 and created the case on December 29. Automated severity changes, analyst assignment, evidence review and reported closure provide a clear record of the response. Case creation and priority changes do not indicate additional malware execution.

## Seven-step incident response

### Step 1 – Preparation

**Action:** Identify the authorized training scope and preserve original evidence.

**Finding:** One Windows lab endpoint; original private report retained.

### Step 2 – Identification

**Action:** Review the case, timeline and alert severity.

**Finding:** 40 active alerts across five threat categories.

### Step 3 – Analysis

**Action:** Compare alert records with file evidence and the training context.

**Finding:** 69 file evidence records were marked Prevented. The operator reported authorized training activity; exact file provenance still requires verification.

### Step 4 – Containment

**Action:** Review endpoint response actions and preserve isolation.

**Finding:** A separate December 29 EDR incident confirmed completed device isolation on the same lab endpoint.

### Step 5 – Eradication

**Action:** Review file remediation and Action Center history.

**Finding:** Completed quarantine was verified for one artifact. All 69 evidence entries showed prevention, but complete remediation history still requires review.

### Step 6 – Recovery

**Action:** Confirm a clean scan after the detections and review follow-up activity.

**Finding:** The operator reported a clean full scan and subsequent VM decommissioning on December 29. The previously documented December 25 scan ended before the detection cluster. Post-detection scan results are unverified; live endpoint validation is no longer available following the reported removal.

### Step 7 – Lessons Learned

**Action:** Document evidence, limitations and closure criteria.

**Finding:** The operator reported case closure. Preserve the original case history, confirm residual recovery checks and keep detection coverage intact.

## Separate finding: Automatic attack disruption

During preparation for additional WinDbg training on December 29, DNS resolution succeeded while HTTPS connections failed. Endpoint records subsequently confirmed that Microsoft Defender had completed a device isolation action under a separate high-priority EDR incident. The matching endpoint identity and completed action support isolation as the explanation for the restricted network connection.

**Related case:** [ID 5 – Suspicious activity incident on one endpoint](../defender-suspicious-endpoint-activity/incident-report.md). Case 5 was subsequently shown as Closed, classified Benign Positive – Security Testing, with zero active alerts. Linkage to the earlier isolation incident and the exact triggering activity remain unconfirmed.

**What is device isolation?** A security response that restricts network communication from an affected computer while retaining necessary security-management communication.

**Why it matters:** Isolation helps limit potential spread while an analyst investigates. The later EDR incident requires independent review; prevention records from the December 25 case do not establish the cause or resolution of the December 29 incident. No isolation-release action, disabled protection or network bypass was performed as part of this report.

## What is Attack Disruption?

Attack Disruption is a built-in Microsoft Defender XDR security feature that automatically takes protective action when available security signals indicate an active cyberattack with high confidence. The feature helps limit potential damage while security analysts investigate.

**Example:** If Defender detects behavior consistent with ransomware spreading from a workstation, it can automatically isolate the workstation from most network communication while maintaining required security-management connectivity. Isolation helps protect other computers from potential harm.

### How it works

1. **Detect:** Defender correlates related security warnings to identify a possible attack.
2. **Contain:** Defender can automatically isolate an affected computer or restrict a suspected compromised account.
3. **Investigate:** A security analyst reviews the alerts, available evidence and completed response actions.
4. **Recover:** An authorized security team verifies remediation and recovery before returning affected systems to normal operation.

**[Case 4 example](../defender-attack-disruption/incident-report.md):** Defender completed automatic isolation of the lab endpoint on December 29, 2026. Subsequent connection problems were consistent with isolation. The case was automatically resolved after both alerts were resolved; the exact detection trigger was not conclusively established.

**Case 3 context:** The verified isolation belongs to Case 4, not the December 25 Antivirus case.

**Why It Matters:** Attack Disruption reduces the time between detection and containment and helps limit the possible spread of an attack. Automatic isolation does not prove compromise, and automatic case closure does not verify complete recovery.

**Reference:** [Microsoft Learn – Automatic attack disruption in Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption).

## Remediation actions completed

The following record separates actions confirmed by Defender from actions reported by the lab operator. Each action has a distinct purpose and evidence boundary.

| Response action | Outcome | Verification |
|---|---|---|
| Antivirus prevention | 69 of 69 listed file evidence entries marked Prevented | Verified in the December 25 case report; counts are evidence entries, not individual quarantine actions. |
| File quarantine | One completed quarantine action verified | Defender artifact details confirm the file was quarantined before investigation. Completion of additional quarantine actions was not independently verified. |
| Device isolation | Completed by automatic attack disruption on December 29 | Verified in Action Center for the separate EDR incident on the same lab endpoint. Network communication was restricted to help prevent further spread. |
| Antivirus scanning | Clean full scan reported | A documented December 25 full scan finished before the later detection cluster. A separate post-detection scan remains unverified. |
| VM decommissioning | Lab operator reported deleting the affected virtual machine on December 29 | The affected guest was reported removed from use. Live validation is unavailable; historical evidence is retained. |
| Incident documentation | Alert export and case report reviewed; Case 3 closure reported | 40 alert records reconciled, scope documented, and stakeholder notification example prepared. Closure does not establish complete eradication or recovery. |

**Why it matters:** Prevention blocks detected activity, quarantine restricts access to a detected file, and isolation limits network communication from an affected device. Decommissioning removes the guest from use. An analyst should verify each response action before claiming the entire incident was remediated.

## Alert fine-tuning and validation

The objective is to reduce duplicated analyst effort without reducing meaningful security coverage.

- Review the full alert list and group related records by authorized lab scope and activity period.
- Confirm evidence provenance, prevention results, response action status and scan timing.
- Record an evidence-backed disposition for each alert; preserve visibility of genuine malware detections.
- Test proposed tuning in harmless, synthetic data and review the effect on detection coverage, with human approval.
- Do not suppress malware alerts or automatically resolve unresolved incidents.

## Analyst walkthrough – From alert review to case closure

Use Microsoft Defender from a known-clean, authorized management device. Work within the assigned incident scope.

| Step | Where to go | What to review | Expected result |
|---|---|---|---|
| 1. Open case | Defender portal → Cases → relevant case | Case title, severity, first and last activity | Correct investigation selected. |
| 2. Review scope | Artifacts → Assets | Affected devices and accounts | Confirm the lab endpoint is in scope; escalate unexpected assets. |
| 3. Review alerts | Artifacts → Alerts | Severity, timestamp, detection source and outcome | Prioritize high-severity alerts; group related evidence. |
| 4. Review evidence | Open each alert → Evidence | File details, provenance, verdict and prevention result | Distinguish detection from execution; verify the training origin. |
| 5. Verify actions | Action Center → History and Pending | Relevant action type, status and time; filter by affected endpoint and date | Confirm completed remediation; investigate failed or pending actions. |
| 6. Validate recovery | Endpoint security and investigation records | Post-detection scan result, time and follow-up activity | Confirm recovery evidence; retain isolation until authorized recovery. |
| 7. Document disposition | Case → management and closing-notes review | Findings, authorized activity, residual risk and closure criteria | Prepare a concise closure record for human approval; leave the case open if checks are incomplete. |

### Figure 01 – Draft closing notes

![Figure 01: Draft closing notes prepared for analyst review](screenshots/01_case_closing_notes_draft.png)

**Overview:** The screenshot shows the proposed closing notes entered in Microsoft Defender. The text summarizes the 40 alerts, 69 prevented file evidence entries and reported training context.

**What to look for:** Confirm the proposed classification and remediation claims are supported by evidence. The open dialog does not prove the case was saved, closed or recovered. The later attack-disruption incident requires a separate investigation.

**What is Benign Positive?** An accurate security detection associated with verified, authorized activity rather than an unauthorized attack. For example, a security-testing artifact can trigger a valid warning during a controlled lab exercise. Not every alert in a lab is automatically benign; verify each finding before classification.

## Defender dashboard review – Additional evidence

The following cropped dashboard views provide aggregate context. Dashboard metrics may cover a broader time range or asset population than Case 3, so case-specific findings remain based on the exported case report and alert records.

### Figure 02 – Phishing and ransomware protection

![Figure 02: Cropped protection trend dashboard](screenshots/02_phishing_ransomware_protection_dashboard.png)

**Overview:** The dashboard tracks changes in protection scores over time. A falling score signals an opportunity to review recommended security improvements; protection scores are not attack success rates or proof of an incident.

### Figure 03 – Detection and alert correlation

![Figure 03: Cropped detection and alert correlation dashboard](screenshots/03_detection_alert_correlation_dashboard.png)

**Overview:** Defender consolidated 46 alerts into five incidents in the displayed dashboard view. Correlation helps analysts organize related warnings and investigate a smaller number of cases while retaining individual alert evidence.

### Figure 04 – Investigation and response

![Figure 04: Cropped investigation and response dashboard](screenshots/04_investigation_response_dashboard.png)

**Overview:** The dashboard displays resolved and active alerts and incidents, including a resolved incident with the same title as Case 3. This supports the reported closure, but individual case IDs and recovery results are not visible in the screenshot.

**Why it matters:** Reviewing dashboard trends, alert grouping and closure status helps analysts prioritize work and communicate outcomes. A resolved status does not independently verify complete eradication or recovery. Review the specific incident record and response history before making a final determination.

### Figure 05 – Case details and saved closing notes

![Figure 05: Case 3 details and closing notes](screenshots/05_case_details.png)

**Overview:** The screenshot records Microsoft Defender Case ID 3, Incident ID 129, the five detected categories, and saved closing notes documenting Benign Positive – Security Testing. The text supports the reported case disposition but does not independently verify the classification field or complete recovery.

## Closure and recovery review

- [x] Reviewed 40 case alerts and five categories in the exported case report.
- [x] Reconciled 69 listed file evidence entries and prevention verdicts.
- [x] Confirmed one completed quarantine action and separate endpoint isolation.
- [x] Recorded operator-reported case closure on December 29, 2026.
- [ ] Confirm file provenance and remediation status for relevant artifacts.
- [ ] Confirm a clean scan and recovery evidence after the relevant detections.
- [ ] Confirm authorized security-testing disposition with the responsible security owner.

**Disposition:** Closed as reported by the lab operator. Authorized security training and file prevention were documented; final portal status, determination and complete post-detection recovery evidence remain unverified. Do not infer endpoint recovery or release of isolation from the reported closure.

## Stakeholder email notification – Incident closure

**Example only:** A sample stakeholder communication for an authorized lab investigation. No email was sent as part of this portfolio report.

**To:** SOC leadership, IT security team and incident owner

**Subject:** Incident Response Update | Case ID 3 / Incident ID 129 | Multiple Threat Families Detected | Closed

Good afternoon, Team,

**Microsoft Defender case reference:** [Case ID 3](https://security.microsoft.com/casesv2/incident/3) | Incident ID 129

On December 25, 2026, Microsoft Defender detected suspicious and malicious files on one Windows lab endpoint during authorized security training. The investigation reviewed 40 alerts across five threat categories and confirmed prevention for all 69 listed file evidence records.

**Key findings:** No successful ransomware execution or additional affected asset was established by the reviewed case report. A completed quarantine action was verified for one artifact.

**Status:** Case 3 was reported closed on December 29 following the lab investigation. Complete post-detection recovery evidence remains unverified. A separate December 29 endpoint isolation was recorded; no isolation-release action was performed as part of this investigation.

**Management reference:** [Case ID 5](https://security.microsoft.com/casesv2/incident/5) | Incident ID 147 concerns separate suspicious endpoint activity on December 29 and was closed as Benign Positive – Security Testing. Authorized reviewers can locate either case in the Microsoft Defender portal under Cases → Incident using the Case ID. Case 5's detection trigger remains unconfirmed.

**Next steps:** Preserve the investigation report and alert records, verify outstanding recovery evidence, and route additional suspicious activity to the incident owner.

Respectfully,

James Banday  
Cybersecurity Analyst – Authorized Lab Exercise

## Why It Matters

This investigation demonstrates practical endpoint alert triage, evidence correlation, containment verification and incident response documentation. A reliable analyst distinguishes a detection from execution, prevention from verified remediation, and case closure from endpoint recovery. Clear findings and limitations support better decisions without compromising alert coverage.

## References

- [Microsoft Defender XDR: Investigate alerts](https://learn.microsoft.com/en-us/defender-xdr/investigate-alerts)
- [Microsoft Defender XDR: Manage incident cases](https://learn.microsoft.com/defender-xdr/manage-incident-cases)
- [Microsoft Defender: Action Center remediation history](https://learn.microsoft.com/en-us/defender-endpoint/auto-investigation-action-center)
- [Microsoft Defender XDR: Automatic attack disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption)

**Evidence handling:** Public summary contains aggregate counts and sanitized findings only. Private case reports, tenant and endpoint identifiers, account details, addresses, full file paths, and raw detection evidence are not included.
