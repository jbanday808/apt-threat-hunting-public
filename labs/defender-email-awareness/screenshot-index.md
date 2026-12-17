# Defender email awareness lab: Figures 1–49

[Lab guide](README.md) · [TheHive-style CAT 0 report](incident-report.md)

This index follows the original screenshot order. Images are cropped or redacted for public sharing. Caption-only entries document what was reviewed without exposing account details, mail records, or simulation setup. No campaign was launched.

Start with [Figure 47](#figure-47) for Defender delivery and [Figure 49](#figure-49) for the matching Splunk result. The incident report labels these two images Figures 1 and 2.

## Licensing and awareness preview

### Figure 1

Trial signup for Defender for Office 365 Plan 2. *Caption only.*

### Figure 2

Reviewed the trial terms and recurring billing. *Caption only.*

### Figure 3

Microsoft confirmed the order.

![Figure 3: Microsoft confirmed the order.](screenshots/03_order-confirmation.png)

### Figure 4

The lab license was available but not assigned.

![Figure 4: The lab license was available but not assigned.](screenshots/04_license-unassigned.png)

### Figure 5

The license was assigned to the lab mailbox. *Caption only.*

### Figure 6

The license count changed to one assigned seat.

![Figure 6: The license count changed to one assigned seat.](screenshots/06_license-assigned.png)

### Figure 7

Opened the Attack Simulation Training dashboard; no campaign launched.

![Figure 7: Opened the Attack Simulation Training dashboard; no campaign launched.](screenshots/07_training-dashboard.png)

### Figure 8

Reviewed the available simulation options. *Caption only.*

### Figure 9

Reviewed the draft details for a lab-only preview. *Caption only.*

### Figure 10

Reviewed the built-in training template library. *Caption only.*

### Figure 11

The portal confirmed that the preview was sent.

![Figure 11: The portal confirmed that the preview was sent.](screenshots/11_preview-confirmation.png)

### Figure 12

A page responded, but that did not prove a click was recorded. *Caption only.*

### Figure 13

The preview arrived in the lab inbox. *Caption only.*

### Figure 14

A reputation lookup did not establish safety or click activity. *Caption only.*

## Outbound mail and delivery trace

### Figure 15

Outlook Sent Items showed the plain-text outbound test. *Caption only.*

### Figure 16

Gmail received the outbound test. *Caption only.*

### Figure 17

The Exchange trace was scoped by sender, recipient, and time. *Caption only.*

### Figure 18

The summary report provided an immediate trace view.

![Figure 18: The summary report provided an immediate trace view.](screenshots/18_trace-report-types.png)

### Figure 19

Exchange returned one matching trace result.

![Figure 19: Exchange returned one matching trace result.](screenshots/19_trace-result-count.png)

### Figure 20

The trace recorded receipt, processing, and sending. *Caption only.*

### Figure 21

Trace details showed handoff to an external mail server. *Caption only.*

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

### Figure 25

Created a role intended to read only email metadata. *Caption only.*

### Figure 26

Selected custom permissions rather than broad access.

![Figure 26: Selected custom permissions rather than broad access.](screenshots/26_custom-permissions.png)

### Figure 27

Enabled metadata read access and left message content access off.

![Figure 27: Enabled metadata read access and left message content access off.](screenshots/27_metadata-read-only.png)

### Figure 28

Opened the role assignment screen. *Caption only.*

### Figure 29

Scoped the assignment to one lab account and email data. *Caption only.*

### Figure 30

Reviewed the role settings before saving. *Caption only.*

### Figure 31

Defender confirmed role creation; this did not prove hunting data was available.

![Figure 31: Defender confirmed role creation; this did not prove hunting data was available.](screenshots/31_role-created.png)

## Domain and mailbox checks

### Figure 32

Sent an initial inbound test to the previous domain. *Caption only.*

### Figure 33

Authorized the domain ownership check through the DNS provider. *Caption only.*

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

### Figure 38

Reviewed the tenant-specific mail DNS values. *Caption only.*

### Figure 39

Entered the MX record for inbound mail routing. *Caption only.*

### Figure 40

Set Autodiscover to DNS only.

![Figure 40: Set Autodiscover to DNS only.](screenshots/40_autodiscover-record.png)

### Figure 41

Entered the SPF record for authorized mail senders.

![Figure 41: Entered the SPF record for authorized mail senders.](screenshots/41_spf-record.png)

### Figure 42

Reviewed the new-user wizard; the lab used an existing mailbox. *Caption only.*

### Figure 43

Checked the existing mailbox license. *Caption only.*

### Figure 44

Exchange listed the lab mailbox under the updated domain. *Caption only.*

## Inbound delivery and Splunk

### Figure 45

Gmail sent a plain-text test to the updated lab mailbox. *Caption only.*

### Figure 46

Outlook received the inbound test. *Caption only.*

### Figure 47

Defender Explorer confirmed the inbound test was delivered.

![Figure 47: Defender Explorer confirmed the inbound test was delivered.](screenshots/01_defender_delivery.png)

### Figure 48

A manual CSV import produced one Splunk event; the raw row stayed private. *Caption only.*

### Figure 49

Splunk showed one matching inbound event marked Delivered.

![Figure 49: Splunk showed one matching inbound event marked Delivered.](screenshots/02_splunk_delivery_table.png)
