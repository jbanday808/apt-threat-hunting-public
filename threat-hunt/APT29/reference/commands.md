# Read-only commands

Use approved accounts and log sources. These commands do not recreate the reported activity, contact indicator destinations, or change monitored systems.

| Task | Where to start |
| --- | --- |
| Clone on Windows, use Sentinel Logs or Azure CLI, or check an Entra sign-in in Splunk | [Complete setup and copy-ready commands](../setup-guide.md) |
| Search Zeek logs in Splunk or Sentinel | [Query desk](../../../detection-engineering/APT29/queries/README.md) |
| Search Defender endpoint records | [Advanced Hunting walkthrough](defender-advanced-hunting.md) |
| Practice without tenant logs | [Offline Zeek command sheet](../zeek/commands.md) or [inline identity exercise](../lab/) |
| Decide what to report | [Validation and turnover checklist](hunt-validation-checklist.md) |

**What are read-only commands?** Read-only investigation commands retrieve or examine information without changing monitored systems. For example, a search can list recorded sign-ins without modifying the account. Use approved access and scope.

## Quick start: clone and inspect

In PowerShell:

```powershell
git clone https://github.com/jbanday808/apt-threat-hunting-public.git
Set-Location .\apt-threat-hunting-public
git log -1 --oneline
Get-ChildItem .\threat-hunt\APT29\queries
```

**What it does:** Clones the repository, enters it, prints the latest commit, and lists the saved hunt queries.

Open the [query desk](../../../detection-engineering/APT29/queries/README.md) and choose your platform. Verify a known event and the approved UTC window before matching indicators. Save event references and findings in your restricted case system.
