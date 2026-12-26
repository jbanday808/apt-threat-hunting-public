# Defender email awareness lab: Screenshot gallery

[Lab guide](README.md) · [Proactive threat hunt](proactive-threat-hunt.md) · [Incident report](../../incident-response/defender-email-awareness/incident-report.md)

**How to read the screenshots:** Each numbered figure documents a recorded step or result. For example, a successful log-matching screenshot shows that a specific record was found; it does not establish a broader incident. Public images are evidence references, not raw private records.

## Key evidence

Start with [Figure 47](#figure-47) and [Figure 49](#figure-49). Together, they show that Defender recorded the harmless email as delivered and Splunk found the matching record after a manual CSV import. No campaign was launched.

### Figure 47

**Defender Explorer delivery.** Defender Explorer confirmed the inbound test was delivered.

![Defender Explorer delivery](screenshots/01_defender_delivery.png)

### Figure 49

**Splunk delivery result.** Splunk showed one matching inbound event marked Delivered.

![Splunk delivery result](screenshots/02_splunk_delivery_table.png)

## Supporting screenshots

Expand a group to see its screenshots. Select an image to open it at full size. The gallery retains the original figure numbers so existing links still work. Images are cropped or redacted for public sharing.

<details>
<summary><strong>Inbound receipt and import checks</strong> (2 figures)</summary>

### Figure 46

**Outlook receipt.** Outlook showed the harmless inbound test message and receipt time.

<a href="screenshots/46_outlook-inbound-control.png"><img src="screenshots/46_outlook-inbound-control.png" alt="Outlook receipt" width="520"></a>

### Figure 48

**Splunk event count.** Splunk returned one event from the CSV import. The raw record is not shown.

<a href="screenshots/48_splunk-event-count.png"><img src="screenshots/48_splunk-event-count.png" alt="Splunk event count" width="520"></a>

</details>

<details>
<summary><strong>Licensing and training preview</strong> (7 figures)</summary>

### Figure 3

**Order confirmation.** Microsoft confirmed the order.

<a href="screenshots/03_order-confirmation.png"><img src="screenshots/03_order-confirmation.png" alt="Order confirmation" width="520"></a>

### Figure 4

**License available.** The lab license was available but not assigned.

<a href="screenshots/04_license-unassigned.png"><img src="screenshots/04_license-unassigned.png" alt="License available" width="520"></a>

### Figure 6

**License assigned.** The license count changed to one assigned seat.

<a href="screenshots/06_license-assigned.png"><img src="screenshots/06_license-assigned.png" alt="License assigned" width="520"></a>

### Figure 7

**Training dashboard.** Opened the Attack Simulation Training dashboard; no campaign launched.

<a href="screenshots/07_training-dashboard.png"><img src="screenshots/07_training-dashboard.png" alt="Training dashboard" width="520"></a>

### Figure 11

**Preview send confirmation.** The portal confirmed that the preview was sent.

<a href="screenshots/11_preview-confirmation.png"><img src="screenshots/11_preview-confirmation.png" alt="Preview send confirmation" width="338"></a>

### Figure 13

**Preview receipt in Outlook.** The authorized preview reached the lab inbox at 3:50 p.m. HST. The message body and sender details are withheld.

<a href="screenshots/13_preview-received.png"><img src="screenshots/13_preview-received.png" alt="Preview receipt in Outlook" width="520"></a>

### Figure 14

**URL reputation snapshot.** One of 93 vendors flagged the URL at the time of the lookup. This is a reputation signal, not proof of a click or a final verdict.

<a href="screenshots/14_url-reputation-result.png"><img src="screenshots/14_url-reputation-result.png" alt="URL reputation snapshot" width="520"></a>

</details>

<details>
<summary><strong>Outbound mail trace</strong> (5 figures)</summary>

### Figure 17

**Message trace filters.** Exchange message trace was scoped by sender, recipient, and time.

<a href="screenshots/17_trace-filters.png"><img src="screenshots/17_trace-filters.png" alt="Message trace filters" width="520"></a>

### Figure 18

**Summary report option.** The summary report provided an immediate trace view.

<a href="screenshots/18_trace-report-types.png"><img src="screenshots/18_trace-report-types.png" alt="Summary report option" width="519"></a>

### Figure 19

**One matching trace result.** Exchange returned one matching trace result.

<a href="screenshots/19_trace-result-count.png"><img src="screenshots/19_trace-result-count.png" alt="One matching trace result" width="520"></a>

### Figure 20

**Delivery stages.** Exchange recorded three stages: Received, Processed, and Sent.

<a href="screenshots/20_trace-delivery-stages.png"><img src="screenshots/20_trace-delivery-stages.png" alt="Delivery stages" width="520"></a>

### Figure 21

**External mail handoff.** Detailed trace events confirmed handoff to an external mail server.

<a href="screenshots/21_trace-external-handoff.png"><img src="screenshots/21_trace-external-handoff.png" alt="External mail handoff" width="520"></a>

</details>

<details>
<summary><strong>Advanced Hunting and permissions</strong> (7 figures)</summary>

### Figure 22

**No Advanced Hunting results.** Advanced Hunting returned no matching rows for the outbound test.

<a href="screenshots/22_hunting-no-results.png"><img src="screenshots/22_hunting-no-results.png" alt="No Advanced Hunting results" width="520"></a>

### Figure 23

**Defender permissions.** Defender showed where email permissions are managed.

<a href="screenshots/23_defender-permissions.png"><img src="screenshots/23_defender-permissions.png" alt="Defender permissions" width="520"></a>

### Figure 24

**Active access controls.** Email and collaboration access controls were active.

<a href="screenshots/24_active-access-controls.png"><img src="screenshots/24_active-access-controls.png" alt="Active access controls" width="520"></a>

### Figure 26

**Custom permissions.** Selected custom permissions rather than broad access.

<a href="screenshots/26_custom-permissions.png"><img src="screenshots/26_custom-permissions.png" alt="Custom permissions" width="520"></a>

### Figure 27

**Metadata-only read access.** Enabled metadata read access and left message content access off.

<a href="screenshots/27_metadata-read-only.png"><img src="screenshots/27_metadata-read-only.png" alt="Metadata-only read access" width="520"></a>

### Figure 29

**Role assignment scope.** The metadata reader assignment was scoped to one lab account and email data.

<a href="screenshots/29_metadata-role-scope.png"><img src="screenshots/29_metadata-role-scope.png" alt="Role assignment scope" width="520"></a>

### Figure 31

**Role created.** Defender confirmed role creation; this did not prove hunting data was available.

<a href="screenshots/31_role-created.png"><img src="screenshots/31_role-created.png" alt="Role created" width="513"></a>

</details>

<details>
<summary><strong>Domain and mailbox checks</strong> (8 figures)</summary>

### Figure 34

**Domain verification error.** The automatic return page showed an error; ownership was verified separately.

<a href="screenshots/34_verification-return-error.png"><img src="screenshots/34_verification-return-error.png" alt="Domain verification error" width="520"></a>

### Figure 35

**Ownership verification.** Microsoft displayed the domain ownership verification page.

<a href="screenshots/35_domain-ownership.png"><img src="screenshots/35_domain-ownership.png" alt="Ownership verification" width="520"></a>

### Figure 36

**Domain connection options.** Reviewed the option to connect the domain manually.

<a href="screenshots/36_domain-connection.png"><img src="screenshots/36_domain-connection.png" alt="Domain connection options" width="520"></a>

### Figure 37

**Required DNS records.** Microsoft displayed the required mail DNS records.

<a href="screenshots/37_dns-requirements.png"><img src="screenshots/37_dns-requirements.png" alt="Required DNS records" width="520"></a>

### Figure 39

**Inbound mail routing.** The MX record directs incoming email to the configured mail server.

<a href="screenshots/39_mx-mail-routing.png"><img src="screenshots/39_mx-mail-routing.png" alt="Inbound mail routing" width="520"></a>

### Figure 40

**Autodiscover record.** Set Autodiscover to DNS only.

<a href="screenshots/40_autodiscover-record.png"><img src="screenshots/40_autodiscover-record.png" alt="Autodiscover record" width="520"></a>

### Figure 41

**SPF record.** Entered the SPF record for authorized mail senders.

<a href="screenshots/41_spf-record.png"><img src="screenshots/41_spf-record.png" alt="SPF record" width="520"></a>

### Figure 44

**Lab mailbox in Exchange.** Exchange listed the lab mailbox after the domain update.

<a href="screenshots/44_exchange-mailbox-check.png"><img src="screenshots/44_exchange-mailbox-check.png" alt="Lab mailbox in Exchange" width="520"></a>

</details>

The [incident report](../../incident-response/defender-email-awareness/incident-report.md) uses its own numbering: report Figures 1 and 2 correspond to gallery Figures 47 and 49.
