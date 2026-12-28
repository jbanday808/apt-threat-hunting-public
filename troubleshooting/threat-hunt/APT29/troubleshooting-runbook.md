# Splunk lab troubleshooting runbook

Use this companion to the [beginner Splunk setup](../../../threat-hunt/APT29/beginner-splunk-lab.md). Work top to bottom and stop at the first failed check. Keep the **browser path (443 → NGINX → Splunk Web)** separate from the **forwarder path (Windows Universal Forwarder → Splunk TLS receiver on 9997)**.

This is a defensive lab. Use clean systems, approved test events, and private networking. The addresses and hostnames below are examples, not deployment details. Replace them with your own verified values. Do not publish raw logs, internal names, certificate keys, API tokens, or DNS challenge values.

| Example | Role |
| --- | --- |
| 192.168.56.0/24 | VMware lab subnet |
| 192.168.56.1 | Windows host-side VMware adapter |
| 192.168.56.20 | Windows guest running Universal Forwarder |
| 192.168.56.10 | Linux guest running Splunk |
| splunk.lab.test | Private name used by the forwarder |
| splunk.example.net | Example browser hostname; use a domain you control for a public CA |

**What is troubleshooting?** Troubleshooting means identifying why a tool or search did not produce the expected result. For example, a search may return no records because the selected workspace or time range is wrong. Verify the fix without treating missing data as proof of safety.

## 1. Old address or IP range: fix the VM network before the application

**Clues:** A DNS record resolves but the machine times out, or a guest still shows an address/default gateway from the old subnet. A correct DNS response does not show that the address is reachable.

1. On the Windows **host**, check the VMware adapter with 'ipconfig'. In **VMware Workstation → Edit → Virtual Network Editor**, verify the intended subnet, mask, DHCP range and, for NAT, the actual NAT gateway. The subnet is a network address, not the address of the Splunk VM. Avoid overlaps and save the old settings so you can roll back both the network and guest profiles together. A subnet change can interrupt both guests.
2. From the Linux **guest console**, run 'nmcli -f NAME,DEVICE connection show --active' before editing. Use the actual connection profile name, not necessarily the device name. For a static IPv4 address use 'ipv4.method manual'. Apply with 'nmcli con up "PROFILE"', not 'nmcli INTERFACE up'. The [beginner lab guide](../../../threat-hunt/APT29/beginner-splunk-lab.md#2-pick-a-private-network-and-verify-it-before-changing-anything) shows the full command. Verify with 'ip -br -4 addr' and 'ip route'.
3. In the Windows **guest**, run 'ipconfig /all'. If **DHCP Enabled** is **Yes**, renew that adapter's lease and verify it moved. If **No**, update the static IPv4 address, prefix/mask, and any required gateway and DNS using an unused address outside the DHCP pool. For changes that need elevation, open a separate Administrator PowerShell window:

~~~powershell
Start-Process powershell.exe -Verb RunAs
~~~

**What it does:** Opens a separate PowerShell window with administrator permissions after Windows prompts for approval.

   Approve the Windows prompt. In that **new** window, make the changes from the VMware console. The example below assumes NAT; replace both the gateway and DNS server with the values verified for your network. For host-only, do not add a default route merely to make the two guests talk.

~~~powershell
netsh interface ipv4 set address name="Ethernet0" source=static address=192.168.56.20 mask=255.255.255.0 gateway=YOUR_VERIFIED_NAT_GATEWAY
netsh interface ipv4 set dnsservers name="Ethernet0" source=static address=YOUR_VERIFIED_DNS_SERVER validate=no
Get-NetIPAddress -InterfaceAlias Ethernet0 -AddressFamily IPv4 |
  Format-Table IPAddress,PrefixLength,AddressState
~~~

**What it does:** Assigns the verified IPv4 and DNS settings to the lab adapter and displays the resulting address.

4. If the IPv4 address is initially absent, wait and recheck. **Preferred** is ready; **Tentative** means Windows is still checking; **Duplicate** means stop and select a verified unused address. Verify reachability from the actual client, not another machine. Bidirectional ping proves basic connectivity, not application access.

**Keep isolation intact.** Host-only and NAT are not equivalent. Do not bridge or give a malware-analysis guest internet access to troubleshoot this exercise. [VMware networking reference](https://knowledge.broadcom.com/external/article?legacyId=1006480).

## 2. Splunk Web: distinguish DNS, service, certificate and proxy errors

| What you see | What to check |
| --- | --- |
| Browser timeout on the host | Resolve the browser name and confirm the expected private address. Check listeners on 443 and 8000, then the host-specific 443 rule. |
| Browser timeout only inside the Windows guest | If 443 is host-only by policy, this is expected. Open the browser on the Windows host. The forwarder guest only needs the receiving port. |
| SSL/TLS certificate warning | Check the actual certificate the browser sees, its hostname, trust chain and validity. Don't enter credentials through the warning. |
| 502 Bad Gateway | NGINX answered. Inspect its error log and check Splunk Web on loopback. Do not edit DNS or replace a working browser certificate. |

On Linux, check the actual listeners and make a local request using the scheme already configured for Splunk Web:

~~~bash
sudo ss -lntp '( sport = :443 or sport = :8000 or sport = :9997 )'
curl -ksS -o /dev/null -w 'Local Splunk HTTP status: %{http_code}\n' \
  https://127.0.0.1:8000/en-US/account/login
systemctl is-active nginx
rpm -q nginx
~~~

**What it does:** Checks which ports have listeners, tests the local Splunk endpoint, and verifies NGINX status. The local `curl -k` test does not validate trust.

The loopback curl is a **diagnostic** request without credentials. The final browser test must validate the certificate normally. If Splunk responds but nothing is listening on 443, check for the existing NGINX package and configuration. Install NGINX only if missing and use the separate HTTPS virtual host in the [beginner setup](../../../threat-hunt/APT29/beginner-splunk-lab.md#4-optional-restore-a-private-named-https-url). Test configuration before starting or reloading it. For DNS-only Cloudflare records, use a certificate trusted directly by the Windows client. Cloudflare Origin CA is not a browser-trusted substitute. [Cloudflare guidance](https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/).

### DNS-01 certificate failures

- **'certbot: command not found':** Install it using [Certbot's supported Linux instructions](https://certbot.eff.org/instructions?os=pip&ws=other). If you used an isolated environment, invoke the executable by its full path, such as '/opt/certbot/bin/certbot'. Don't reinstall Splunk or open an inbound internet port to issue a certificate.
- **NXDOMAIN:** Create the TXT record in the authoritative zone with the exact challenge name. The relative name for a hostname starting with 'splunk.' is usually '_acme-challenge.splunk'. Leave the existing A record alone.
- **Incorrect TXT value:** The name was found but its value did not match. Paste the long line shown by the **currently waiting** Certbot session into the TXT value box. Do not paste 'Content', 'New', the hostname, or a previous challenge value. If the request already failed, start a new request and use its new value.
- **Before pressing Enter in Certbot:** In another terminal, run 'dig @1.1.1.1 +short TXT _acme-challenge.YOUR_REAL_HOSTNAME'. Wait until the exact current value is visible. If issuance reports CAA denial, check the effective issuer policy rather than replacing unrelated CAA records.
- **After issuance:** Verify the certificate SAN and dates, configure NGINX with the reported chain and private-key paths, reload after 'nginx -t', and verify the actual certificate from Windows. Manual DNS-01 does not renew unattended. Record the real served expiry and set a reminder; do not assume the next certificate has the same lifetime.

[Let's Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge) · [CAA](https://letsencrypt.org/docs/caa/) · [Certbot manual mode](https://eff-certbot.readthedocs.io/en/stable/using.html#manual)

### 502 when Splunk returns 200 locally

~~~bash
sudo tail -n 25 /var/log/nginx/error.log
getenforce
sudo ausearch -m AVC -ts recent -c nginx | tail -n 25
~~~

**What it does:** Checks recent NGINX errors and SELinux audit denials before changing any settings.

If the NGINX log shows 'Permission denied' to loopback port 8000 and the SELinux audit shows 'name_connect' denied for NGINX, test Red Hat's reverse-proxy setting while keeping SELinux enforcing:

~~~bash
sudo setsebool httpd_can_network_connect on
# Only if the browser test succeeds and the setting is appropriate to this lab:
sudo setsebool -P httpd_can_network_connect on
~~~

**What it does:** Tests whether allowing NGINX outbound connections solves the lab proxy issue. Only make the setting permanent if approved.

The boolean permits outbound connections for services in the SELinux web-server domain. It does not open port 8000 in the firewall. If the audit denial is absent, diagnose the actual error instead of changing the boolean. Verify the browser hostname from the **Windows host** without bypassing trust. [Red Hat reverse-proxy guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html-single/deploying_web_servers_and_reverse_proxies/deploying_web_servers_and_reverse_proxies).

## 3. Forwarder: a passing ping or TCP test is not ingestion

On the Windows **guest**, check the hostname the service is configured to use, not just the server IP:

~~~powershell
$uf = "$env:ProgramFiles\SplunkUniversalForwarder"
Get-Service SplunkForwarder
& "$uf\bin\splunk.exe" btool outputs list --debug |
  Select-String '\[tcpout|\b(defaultGroup|server|useSSL|sslVersions|sslVerifyServerCert|sslVerifyServerName|sslCommonNameToCheck|sslAltNameToCheck|sslRootCAPath|clientCert)\s*='

Test-NetConnection splunk.lab.test -Port 9997
Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" |
  Select-String 'splunk\.lab\.test'
~~~

**What it does:** Checks that the forwarder is running, shows effective receiver and TLS settings, and tests the receiver connection.

- **Wrong RemoteAddress:** Fix the private DNS or the existing lab hosts-file entry. Back up the file before editing it in an administrator editor. Keep the verified hostname in 'outputs.conf' when matching a receiver certificate. Run 'ipconfig /flushdns' and re-test. Do not change other lab aliases without verifying their addresses.
- **Correct address, ping works, TCP fails:** On Linux check 'ss -lntp "sport = :9997"'. If no Splunk listener exists, inspect the configured receiving port and protocol in Splunk before adding one. If a listener is present, check the active firewalld zone and both the runtime and permanent rules. A five-minute test rule may have expired.
- **Listener present, firewall test required:** Add a narrowly scoped runtime rule, test from the Windows guest, then save that exact rule if appropriate. Do not open 9997 to the entire host network.

~~~bash
ZONE='YOUR_LAB_ZONE'
RULE='rule family="ipv4" source address="192.168.56.20/32" port port="9997" protocol="tcp" accept'
sudo firewall-cmd --get-active-zones
sudo firewall-cmd --zone="$ZONE" --add-rich-rule="$RULE" --timeout=5m
# After a successful test and approval to persist:
sudo firewall-cmd --permanent --zone="$ZONE" --add-rich-rule="$RULE"
~~~

**What it does:** Tests a five-minute firewall rule for the named lab forwarder only, with an optional approved permanent rule.

A permanent rule does not replace a timed runtime rule. Apply the permanent rule at a controlled reload, or replace the exact temporary runtime rule with the same untimed rule without reloading the whole firewall. Verify runtime and permanent state, then re-test from the guest. [firewalld command reference](https://firewalld.org/documentation/man-pages/firewall-cmd.html).

On the receiver, use the following search to distinguish a TCP test from a real forwarder connection. Use the actual guest IP and make sure you can search '_internal':

~~~spl
index=_internal source=*metrics.log group=tcpin_connections sourceIp=192.168.56.20 earliest=-30m
| where fwdType="uf"
| stats count AS reports latest(_time) AS last_seen BY sourceIp fwdType
| convert ctime(last_seen)
~~~

**What it does:** Looks for recent receiver records from the named Universal Forwarder address.

A row supports an application connection, not delivery of a particular event. No row is inconclusive. [Splunk receiver-metrics reference](https://help.splunk.com/en/splunk-enterprise/administer/inherit-a-splunk-deployment/10.4/inherited-deployment-tasks/examine-configuration-files-to-determine-your-topology).

## 4. TCP succeeds but the receiver resets the connection

**Observed troubleshooting branch:** The TLS receiver logged 'wrong version number' and the forwarder logged a connection reset. The forwarder's TLS group was configured for encryption and name checks. A local OpenSSL probe negotiated TLS 1.2 and received the expected receiver name; the default trust store didn't trust the private lab issuer. This narrows the problem; it does **not** prove whether the forwarder trusts that CA or why its connection was reset.

Use the actual receiver host name in both probes. The first test shows handshake behavior; the second explicitly validates the receiver using the **verified public CA certificate** from your lab, not a private key. Do not trust a CA solely because the server sent it.

~~~bash
openssl s_client -connect 127.0.0.1:9997 \
  -servername splunk.lab.test -tls1_2 -brief </dev/null

openssl s_client -connect 127.0.0.1:9997 \
  -servername splunk.lab.test -verify_hostname splunk.lab.test \
  -CAfile /path/to/verified-lab-root-ca.pem -verify_return_error \
  -tls1_2 -brief </dev/null
~~~

**What it does:** Tests a local TLS handshake, then repeats it with hostname and certificate trust checks enabled.

1. On Linux, use 'splunk btool inputs list --debug' to identify the active '[splunktcp-ssl:9997]' stanza, protocol settings, certificate path, and whether client certificates are required. Align the output TLS settings on Windows with the listener. A TLS receiver is not interchangeable with a plaintext receiver.
2. On the forwarder, check the effective 'defaultGroup', any '_TCP_ROUTING' overrides in 'inputs.conf', and the exact destination group. Use 'splunk btool server list sslConfig --debug' and 'splunk btool outputs list --debug' to check CA paths and TLS settings. Verify that the configured CA file exists and is readable by the service.
3. Compare forwarder and receiver 'splunkd.log' entries from the same connection time. On Windows, look at 'TcpOutputProc', 'TcpOutputFd', and TLS/certificate errors; on the receiver, look at 'TcpInputProc' and the expected source IP. A warning from 'deploymentclient.conf' is about a separate connection and should not be treated as evidence about forwarding. Do not restart repeatedly while the error is unchanged.
4. Fix only the proven mismatch (for example, wrong output group, unavailable trusted CA, or a certificate name that doesn't match). Keep modern TLS and server certificate/name validation enabled; don't switch to plaintext, add a public port, or substitute the browser's certificate on 443. If the receiver requires client authentication, use your lab's trusted client certificate process. Re-test after one change and preserve the results.

[Splunk forwarding TLS settings](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configuration-file-reference/10.6.0-configuration-file-reference/outputs.conf)

### Latest case: from plaintext resets to a forwarder upgrade

**Verified before the upgrade:** The Windows guest reached the TLS listener. A separate Windows TLS 1.2 probe accepted the receiver's chain and hostname after the lab root was trusted. Sysmon wrote recent native events, but neither destination index received new Windows events. A short lab-only capture showed the forwarder start a connection with readable '--splunk-cooked-mode-v3--' bytes. That proves plaintext on that attempt; the receiver's 'wrong version number' message did not mean it needed older TLS.

| Error or observation | What was checked or changed |
| --- | --- |
| Root CA path not found; Windows import or hash failed with file not found | Locate the real lab CA with the receiver's effective TLS configuration. Export the **public CA only**. Verify SHA-256 against the known source before importing into the lab guest's local machine trust store. Never copy a receiver key or a PEM bundle containing one. |
| SCP timed out; Base64 or PEM decoding reported invalid data | Do not open SSH just to move a certificate. Transfer the public certificate by an approved channel. Verify file existence and hash before import. A placeholder, incomplete copy, or terminal prompt is not certificate data. |
| Manual TLS worked, but the forwarder still logged remote resets | Check the receiver's corresponding error and the forwarder's first TCP payload. A manual handshake proves only that the listener can negotiate TLS with that test client. Warnings involving the deployment server are separate from data forwarding. |
| 'UniversalForwarder not configured' and capture showed zero packets | Effective configuration had a receiver-specific stanza but no output group. Restore '[tcpout]' with 'defaultGroup = lab_tls', then '[tcpout:lab_tls]' with the receiver's 'server = splunk.lab.test:9997'. A server-specific stanza applies options but cannot replace the group destination. |
| Backup or Notepad used the wrong directory; defaults tab was edited | Use the full path to the forwarder's 'etc\system\local\outputs.conf' in an Administrator shell. Back it up first. Leave 'etc\system\default\outputs.conf' as shipped. In 'btool ... --debug', verify both the setting and the file it came from. |
| Group- and server-level 'useSSL = true' still produced plaintext | Confirm the running service uses the expected executable and check for a second process. Explicit top-level 'useSSL = true' was also tried; the subsequent capture still showed plaintext. Keep the receiver TLS-only and leave certificate and hostname checks enabled. |
| 'tshark: command not found' or the capture had zero packets | Use existing 'tcpdump'. Limit the capture to the two lab hosts and the receiver port, and capture briefly while the forwarder attempts a connection. Capture the first client payload, not just TCP handshake packets. Never publish capture output. |
| Windows MSI reported 'wv_1001' was using files | Stop only the 'SplunkForwarder' service in Administrator PowerShell or Windows Services, verify it is stopped, and use **Retry**. If the lock persists, exit the installer and retry after a controlled guest reboot and service stop. Do not stop Windows Event Log or bypass the lock. |

Sample Windows checks (assuming the default install directory):

~~~powershell
$uf = "$env:ProgramFiles\SplunkUniversalForwarder"
Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'" |
  Select-Object State,ProcessId,PathName
& "$uf\bin\splunk.exe" btool outputs list --debug |
  Select-String '\[tcpout|\b(defaultGroup|server|useSSL|sslVerifyServerCert|sslVerifyServerName)\s*='
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 |
  Select-Object TimeCreated,Id,RecordId
~~~

**What it does:** Shows the forwarder service and configuration and checks for recent local Sysmon activity.

**Upgrade status:** The Windows installer reported the in-place upgrade completed. Verify the executable reports the intended build and that the expected settings survived before claiming results. The newer build is a troubleshooting test, not a documented fix for this particular plaintext symptom. [Forwarder downloads](https://www.splunk.com/en_us/download/previous-releases-universal-forwarder.html) · [Supported forwarder and indexer combinations](https://help.splunk.com/en/splunk-enterprise/release-notes-and-updates/compatibility-matrix/splunk-products-version-compatibility/compatibility-between-forwarders-and-splunk-enterprise-indexers).

**If troubleshooting this again:** Recheck the first payload for a TLS handshake instead of readable Splunk framing. Then run the ingestion checks below and match a fresh native event to its indexed copy. If the new build still sends plaintext, document the version and effective settings rather than changing more certificates or repeatedly restarting.

## 5. Receiver works but Windows/Sysmon searches return zero

1. In **Settings → Indexes**, clear filters and confirm the destination indexes exist and are **Active**. If a destination is missing, create the required **Events** index using the name configured on the forwarder. In this lab, Windows logs were searchable while the Sysmon destination was missing; recreating the Sysmon index allowed fresh events to be checked. Creating an index does not recover deleted history. Select the lab app if available. Use your approved disk paths or the defaults, a size appropriate to your lab (for example 5 GB), default bucket sizing, and no TSIDX reduction for this practice. An empty Frozen path means Splunk does not archive aged-out buckets automatically. Leave existing indexes alone.
2. On the forwarder, 'splunk btool inputs list --debug' should show 'disabled = 0' for Application, Security, System, and Sysmon Operational, with the intended index for each. Check native Windows Event Viewer for a real benign event. If the service runs but no native event exists in a channel, repair collection at the source rather than repeatedly restarting the forwarder.
3. After the forwarder and receiver are working, run this read-only check in **Search & Reporting**:

~~~spl
(index=windows OR index=sysmon) earliest=-15m
| stats count AS events latest(_time) AS last_event BY host index source
| convert ctime(last_event)
~~~

**What it does:** Lists recent Windows events in Splunk by host and source to verify ingestion.

Match one harmless native event to its indexed copy using host, timestamp, and record ID when available. If the 'start_from' setting is 'oldest', distinguish recent ingestion of old events from a new event before claiming live coverage. Check permissions, time range, and index routing if no rows are returned.

## 6. Close only what the evidence proves

| Checkpoint | What counts as verified |
| --- | --- |
| Browser access recovered | The intended Windows host opens the original HTTPS Splunk login page with a valid chain and hostname. |
| Forwarder TCP path recovered | The Windows guest reaches the actual receiver IP and port using the configured hostname. |
| Windows event delivery recovered | A known native event appears in the intended index with the same host, timestamp, and record ID. |
| Forwarder TLS verified | Evidence from the actual forwarder-to-receiver session shows TLS. A separate TLS probe and an indexed event do not by themselves verify that session. |
| One handset import verified | A controlled phone event matches the manually uploaded CSV row. This is not a forwarding test. |
| Campaign visibility established | The specific devices, records and UTC time window needed for the hunt are covered. Windows/Sysmon alone does not establish mobile DNS or web coverage. |

**December 12 verification:** After the forwarder upgrade, Windows and Sysmon events were searchable. One harmless Windows DNS lookup matched the native Sysmon Event ID 22 by host, time, and record ID. See the [Windows and Sysmon verification](../../../threat-hunt/APT29/beginner-spl-walkthrough.md#4-match-one-known-windows-dns-lookup-from-end-to-end). This verifies delivery for that test. A separate TLS probe was recorded, but this runbook does not claim an independent packet-level verification of the restored forwarder session.

The later [handset test](../../../threat-hunt/APT29/beginner-spl-walkthrough.md#7-optional-practice-capture-one-phone-dns-query-and-import-it) used an on-device capture and a manual CSV upload. It did not verify a mobile forwarder, a continuous feed, or historical campaign coverage. Document any missing source in the [Jira practice walkthrough](../../../threat-hunt/APT29/beginner-hunt-and-jira.md).

[Back to setup](../../../threat-hunt/APT29/setup-guide.md) · [Beginner Splunk lab](../../../threat-hunt/APT29/beginner-splunk-lab.md)

[All troubleshooting guides](../../README.md)
