# Beginner lab: Splunk, Windows event logs, and trusted HTTPS

This is an optional **personal, defensive lab**, not a prerequisite for reading the public APT29 report. Use only your own machines or an explicitly approved lab. Do not run malware, visit indicators, expose Splunk to the internet, or use employer logs. The [offline SOC exercise](../../threat-hunt/soc-escalation/README.md) works without VMware, Splunk, certificates, or Jira.

**Already troubleshooting?** Start with the [Splunk lab troubleshooting runbook](../../troubleshooting/threat-hunt/APT29/troubleshooting-runbook.md) for stale addresses, certificate and proxy errors, receiver TLS, and empty searches.

**What is Splunk?** Splunk is a tool that collects and searches computer records. For example, an analyst can confirm that a known Windows event appears in a lab index. Use only the authorized private lab and existing approved network settings.

## 1. Know which console you are using

| Console | What you do there |
| --- | --- |
| Windows host | Configure VMware and open Splunk Web in a browser |
| Linux SIEM guest | Run Splunk Enterprise, receive forwarder data, and optionally run NGINX |
| Windows telemetry guest | Run Splunk Universal Forwarder and collect Windows event logs |

You need VMware Workstation or an equivalent hypervisor, a supported Linux guest, a Windows guest, Splunk Enterprise, the Windows Universal Forwarder, and administrator access in the guests. Install the products from official sources. If Sysmon is not already installed and configured, follow [Microsoft's Sysmon guide](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). A channel with no native events cannot supply events to Splunk.

## 2. Pick a private network and verify it before changing anything

1. Put the two **clean telemetry** guests on the same private VMware network and make sure the host has an adapter on it. Use host-only if no outbound connectivity is required. NAT is not host-only: it gives guests outbound network access. Do not move a malware-analysis guest onto NAT or bridge it. [VMware network modes](https://knowledge.broadcom.com/external/article?legacyId=1006480).
2. In **VMware Workstation → Edit → Virtual Network Editor**, record the current network, mask, gateway if used, and DHCP range before editing. A network number such as **192.168.56.0/24** describes a subnet; **192.168.56.10** is an example guest address in that subnet. Choose an unused address outside the DHCP pool (or reserve it) and verify the subnet does not overlap another route. These are examples, not site settings.
3. Prefer a reservation if available. For a static Linux address, run from the **VM console**, not over SSH. Use the active connection profile name from the first command; it can differ from the interface name. The following is a host-only example, so no gateway or DNS is supplied. Only on NAT, configure the actual gateway and approved resolver for that network.

~~~bash
nmcli -f NAME,DEVICE connection show --active
sudo nmcli con mod "YOUR_PROFILE" ipv4.method manual ipv4.addresses 192.168.56.10/24
sudo nmcli con up "YOUR_PROFILE"
ip -br -4 addr
ip route
~~~

**What it does:** Identifies the active connection profile, assigns the lab address to the chosen one, and displays the resulting address and routes.

For a converted host-only profile, check for stale gateway and DNS settings left from its prior network. If renumbering disrupted another VM, roll back the VMware subnet and the original guest profile settings together. Do not change the hypervisor's other networks.

**Checkpoint:** Verify the new address from the Linux console and confirm Windows uses the intended lab adapter. If Windows cannot reach the guest, check the VMware network assignments and host adapter before changing DNS or application settings.

## 3. Verify Splunk Web before adding a proxy

On the Linux guest, start the existing Splunk instance using the service or installation procedure you already use. Do not reinstall Splunk simply because the browser cannot reach it. Verify the listener and make a local request:

~~~bash
sudo ss -lntp '( sport = :8000 or sport = :9997 )'
curl -sS -o /dev/null -w 'HTTP %{http_code}\n' http://127.0.0.1:8000/
~~~

**What it does:** Checks which processes are listening on the Splunk ports and whether the local web endpoint responds.

Use HTTPS instead if the existing Splunk Web listener is configured for TLS. A diagnostic request without certificate verification is acceptable only to the local lab while troubleshooting; do not enter credentials during that test. A login page or redirect from Splunk proves the process is responding. Port **8000** usually serves Splunk Web; the forwarder uses a different port. [Splunk Web documentation](https://help.splunk.com/en/splunk-enterprise/get-started/search-tutorial/10.2/part-1-getting-started/launch-splunk-web).

## 4. Optional: restore a private named HTTPS URL

Skip this section if you already have a working, trusted Splunk Web URL. A certificate is not needed for the offline exercise.

1. **Choose a name and certificate.** Use a name your Windows client resolves to the Linux lab address. For an internal name, use a lab CA already trusted by your lab client. For Let's Encrypt, use a registered hostname in a domain you control. The name shown below, **splunk.example.net**, is a placeholder; do not request a certificate for it.
2. **Keep the service private.** If using a DNS-only Cloudflare A record, verify it resolves locally to the intended private address; use private DNS instead if that fits your lab. Do not turn on public proxying or open router ports. A Cloudflare Origin CA certificate is not trusted by a browser connecting directly to a DNS-only origin. [Cloudflare certificate guidance](https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/).
3. **Issue a certificate with DNS-01 if needed.** Install Certbot using its [official Linux instructions](https://certbot.eff.org/instructions?os=pip&ws=other). After it is installed, substitute your own name:

~~~bash
sudo certbot certonly --manual --preferred-challenges dns -d YOUR_REAL_SPLUNK_HOSTNAME
~~~

**What it does:** Requests a certificate for the named Splunk host using a DNS ownership check.

   If installed in a Python environment, use the full path to its executable (for example, /opt/certbot/bin/certbot). Keep Certbot waiting. In your DNS provider, create the TXT record with the exact name and value shown. In Cloudflare, for a hostname starting with 'splunk.', the relative TXT name is usually '_acme-challenge.splunk'. Paste the actual challenge string into **Content**, not the word 'Content' or 'New'. Verify it in another terminal:

~~~bash
dig @1.1.1.1 +short TXT _acme-challenge.YOUR_REAL_SPLUNK_HOSTNAME
~~~

**What it does:** Checks whether a public DNS resolver can see the certificate challenge record.

   Press Enter in Certbot only when the lookup shows the value from that same waiting session. **NXDOMAIN** means the name was not found; **incorrect TXT** means it was found with the wrong value. A new request can have a new value. If issuance reports CAA denial, inspect the effective issuer policy and change it only with the zone owner's approval. Never publish the certificate private key or a DNS API token. Note the actual expiration date and set a reminder; manual DNS validation does not renew unattended. [Let's Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge) · [CAA guidance](https://letsencrypt.org/docs/caa/) · [Certbot manual mode](https://eff-certbot.readthedocs.io/en/stable/using.html#manual).
4. **Install NGINX on RHEL and verify the certificate.** Run 'sudo dnf install nginx' if it is missing. Use the actual certificate chain and key paths that Certbot or your CA supplies. Verify the certificate hostname and expiration with 'openssl x509 -in PATH_TO_FULLCHAIN -noout -dates -ext subjectAltName'. Preserve existing NGINX files; add a separate file under '/etc/nginx/conf.d/' on standard RHEL setup. Replace all example addresses, names, and paths:

~~~nginx
server {
    listen 192.168.56.10:443 ssl;
    server_name splunk.example.net;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    location / {
        proxy_pass https://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
~~~

   This example assumes NGINX and Splunk run on the **same** guest and Splunk uses HTTPS on port 8000. The upstream is loopback, not a remote server. For a separate backend, configure upstream certificate verification, including a trusted CA and the backend certificate name; do not copy this local-only example unchanged. Run 'sudo nginx -t'; start or reload NGINX only if it passes. [Red Hat NGINX guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html-single/deploying_web_servers_and_reverse_proxies/deploying_web_servers_and_reverse_proxies).
5. **Allow 443 from the Windows host only.** Run 'sudo firewall-cmd --get-active-zones'. Substitute the actual zone and Windows host-side VMware adapter address below; verify in the browser before making it permanent. Do not open 8000 to the network to make NGINX work.

~~~bash
ZONE='YOUR_LAB_ZONE'
RULE='rule family="ipv4" source address="192.168.56.1/32" port port="443" protocol="tcp" accept'
sudo firewall-cmd --zone="$ZONE" --add-rich-rule="$RULE"
# After successful browser verification, persist this exact rule:
sudo firewall-cmd --permanent --zone="$ZONE" --add-rich-rule="$RULE"
~~~

**What it does:** Allows HTTPS from the specified lab address only, then shows how to make that rule permanent after testing.

**Checkpoint:** The original hostname opens the Splunk login page without a certificate warning. A **502** with working TLS means NGINX answered but cannot reach Splunk. Check '/var/log/nginx/error.log' and the loopback request from step 3. On RHEL, if 'ausearch -m AVC -ts recent -c nginx' confirms a 'name_connect' denial, consult Red Hat's guide for the approved reverse-proxy SELinux setting. Keep SELinux enforcing. Do not change DNS, open network ports broadly, or disable certificate verification to fix a 502.

## 5. Send a clean Windows test event to Splunk

1. On **Splunk Enterprise**, check **Settings → Indexes** for 'windows' and 'sysmon'; create lab event indexes if missing and authorized. In **Settings → Forwarding and receiving**, confirm the configured receiver port (commonly **9997**). Restrict the receiver firewall to the intended lab forwarder address; 443 is for the browser, not forwarder traffic. Use the organization's approved forwarding TLS configuration if required; do not weaken an existing TLS deployment.
2. On the **Windows telemetry guest**, verify Application, Security, System, and **Applications and Services Logs → Microsoft → Windows → Sysmon → Operational** in Event Viewer. Open Administrator PowerShell. For a default install:

~~~powershell
$uf = "$env:ProgramFiles\SplunkUniversalForwarder"
& "$uf\bin\splunk.exe" btool inputs list --debug |
    Select-String 'WinEventLog://' -Context 0,8
& "$uf\bin\splunk.exe" btool outputs list --debug |
    Select-String '^\S.*\bserver\s*='
Test-NetConnection 192.168.56.10 -Port 9997
~~~

**What it does:** Displays the forwarder’s effective inputs and outputs and checks whether the receiver’s port is reachable.

   Substitute the actual address and receiver port. If the forwarder is centrally managed, edit its deployment app, not a local override. Otherwise edit the existing stanzas in '$SPLUNK_HOME\etc\system\local\inputs.conf', after backing it up. Preserve unrelated settings and use one header per stanza, each on its own line. Create 'inputs.conf', not 'inputs.conf.txt', if it does not exist. [Splunk event log input guide](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-windows-data/monitor-windows-event-log-data-with-splunk-enterprise).

~~~ini
[WinEventLog://Application]
disabled = 0
index = windows

[WinEventLog://Security]
disabled = 0
index = windows

[WinEventLog://System]
disabled = 0
index = windows

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
renderXml = true
index = sysmon
~~~

3. Verify the effective settings with btool again. Check that the forwarding destination points to the current receiver; fix an obsolete address in the file identified by btool rather than adding a second destination. Restart the Windows 'SplunkForwarder' service only after saving the intended changes. Use a known harmless lab event to test ingestion, such as an ordinary process start if Sysmon collects it.
4. In **Splunk → Search & Reporting**, choose **Last 15 minutes**:

~~~spl
(index=windows OR index=sysmon) earliest=-15m
| stats count latest(_time) AS last_event BY host index source
| convert ctime(last_event)
~~~

**What it does:** Counts recent Windows and Sysmon events by host and source and shows the latest event time.

**Checkpoint:** Match a known native event to its Splunk copy using the Windows host, original event time and event record ID where available. An open receiver port doesn't prove indexing. If records are absent, check receiver reachability, active forwarding destination, index names, service permissions, time range, and the native source before touching the detection. Windows/Sysmon visibility does not establish mobile DNS or cloud audit coverage.

Continue to the [beginner hunt and Jira case](beginner-hunt-and-jira.md), or return to the [main setup guide](setup-guide.md).
