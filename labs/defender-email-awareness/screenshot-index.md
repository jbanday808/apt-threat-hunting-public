# Defender email awareness lab: Screenshot gallery

[Lab guide](README.md) · [TheHive-style CAT 0 report](incident-report.md)

Only figures with public screenshots are shown. The original figure numbers are kept so links still work, so the numbering has gaps. Images are cropped or redacted for public sharing. No campaign was launched.

Start with [Figure 47](#figure-47) for Defender delivery and [Figure 49](#figure-49) for the matching Splunk result. The incident report labels these two images Figures 1 and 2.

## Licensing and awareness preview

### Figure 3

Microsoft confirmed the order.

![Figure 3: Microsoft confirmed the order.](screenshots/03_order-confirmation.png)

### Figure 4

The lab license was available but not assigned.

![Figure 4: The lab license was available but not assigned.](screenshots/04_license-unassigned.png)

### Figure 6

The license count changed to one assigned seat.

![Figure 6: The license count changed to one assigned seat.](screenshots/06_license-assigned.png)

### Figure 7

Opened the Attack Simulation Training dashboard; no campaign launched.

![Figure 7: Opened the Attack Simulation Training dashboard; no campaign launched.](screenshots/07_training-dashboard.png)

### Figure 11

The portal confirmed that the preview was sent.

![Figure 11: The portal confirmed that the preview was sent.](screenshots/11_preview-confirmation.png)

## Outbound mail and delivery trace

### Figure 17

Exchange message trace was scoped by sender, recipient, and time.

![Figure 17: Exchange message trace was scoped by sender, recipient, and time.](screenshots/17_trace-filters.png)

### Figure 18

The summary report provided an immediate trace view.

![Figure 18: The summary report provided an immediate trace view.](screenshots/18_trace-report-types.png)

### Figure 19

Exchange returned one matching trace result.

![Figure 19: Exchange returned one matching trace result.](screenshots/19_trace-result-count.png)

### Figure 20

Exchange recorded three stages: Received, Processed, and Sent.

![Figure 20: Exchange recorded three stages: Received, Processed, and Sent.](screenshots/20_trace-delivery-stages.png)

### Figure 21

Detailed trace events confirmed handoff to an external mail server.

![Figure 21: Detailed trace events confirmed handoff to an external mail server.](screenshots/21_trace-external-handoff.png)

## Advanced Hunting and permissions

### Figure 22

Advanced Hunting returned no matching rows for the outbound test.

![Figure 22: Advanced Hunting returned no matching rows for the outbound test.](screenshots/22_hunting-no-results.png)

### Figure 23

Defender showed where email permissions are managed.

![Figure 23: Defender showed where email permissions are managed.](screenshots/23_defender-permissions.png)

### Figure 24

Email and collaboration access controls were active.

![Figure 24: Email and collaboration access controls were active.](screenshots/24_active-access-controls.png)

### Figure 26

Selected custom permissions rather than broad access.

![Figure 26: Selected custom permissions rather than broad access.](screenshots/26_custom-permissions.png)

### Figure 27

Enabled metadata read access and left message content access off.

![Figure 27: Enabled metadata read access and left message content access off.](screenshots/27_metadata-read-only.png)

### Figure 29

The metadata reader assignment was scoped to one lab account and email data.

![Figure 29: The metadata reader assignment was scoped to one lab account and email data.](screenshots/29_metadata-role-scope.png)

### Figure 31

Defender confirmed role creation; this did not prove hunting data was available.

![Figure 31: Defender confirmed role creation; this did not prove hunting data was available.](screenshots/31_role-created.png)

## Domain and mailbox checks

### Figure 34

The automatic return page showed an error; ownership was verified separately.

![Figure 34: The automatic return page showed an error; ownership was verified separately.](screenshots/34_verification-return-error.png)

### Figure 35

Microsoft displayed the domain ownership verification page.

![Figure 35: Microsoft displayed the domain ownership verification page.](screenshots/35_domain-ownership.png)

### Figure 36

Reviewed the option to connect the domain manually.

![Figure 36: Reviewed the option to connect the domain manually.](screenshots/36_domain-connection.png)

### Figure 37

Microsoft displayed the required mail DNS records.

![Figure 37: Microsoft displayed the required mail DNS records.](screenshots/37_dns-requirements.png)

### Figure 39

The MX record directs incoming email to the configured mail server.

![Figure 39: The MX record directs incoming email to the configured mail server.](screenshots/39_mx-mail-routing.png)

### Figure 40

Set Autodiscover to DNS only.

![Figure 40: Set Autodiscover to DNS only.](screenshots/40_autodiscover-record.png)

### Figure 41

Entered the SPF record for authorized mail senders.

![Figure 41: Entered the SPF record for authorized mail senders.](screenshots/41_spf-record.png)

### Figure 44

Exchange listed the lab mailbox after the domain update.

![Figure 44: Exchange listed the lab mailbox after the domain update.](screenshots/44_exchange-mailbox-check.png)

## Inbound delivery and Splunk

### Figure 46

Outlook showed the harmless inbound test message and receipt time.

![Figure 46: Outlook showed the harmless inbound test message and receipt time.](screenshots/46_outlook-inbound-control.png)

### Figure 47

Defender Explorer confirmed the inbound test was delivered.

![Figure 47: Defender Explorer confirmed the inbound test was delivered.](screenshots/01_defender_delivery.png)

### Figure 48

Splunk returned one event from the CSV import. The raw record is not shown.

![Figure 48: Splunk returned one event from the CSV import. The raw record is not shown.](screenshots/48_splunk-event-count.png)

### Figure 49

Splunk showed one matching inbound event marked Delivered.

![Figure 49: Splunk showed one matching inbound event marked Delivered.](screenshots/02_splunk_delivery_table.png)
