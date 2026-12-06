# Read-only commands

For prerequisites, copyable commands, and troubleshooting, see the [complete read-only setup guide](setup-guide.md).

These examples run searches against logs you are authorized to read. Use your normal organization-approved sign-in, data handling and export process. Do not run commands to recreate the original compromise.

## Clone and review

```sh
git clone https://github.com/jbanday808/apt-threat-hunting-public.git
cd apt-threat-hunting
git log -1 --oneline
```

## Sentinel / Azure Monitor Logs

In the intended workspace, open Logs, paste each .kql file and run it. Use the time picker to cover at least the query's full time window. The first seven production Sentinel files are 00–06; also use 08 to enumerate native operation names. Run 07 only in Defender XDR Advanced Hunting unless the table is independently available in your Sentinel environment. Replace angle-bracket parameters with approved case IDs; capture the workspace/customer ID, exact UTC window, rule version and event IDs. Don't commit environment-specific edits.

For Azure CLI (Bash), only after authenticating to the approved tenant and checking the active context:

```sh
az account show --query '{tenant:tenantId,subscription:id}' -o table
WORKSPACE_ID='<log-analytics-workspace-customer-guid>'
az monitor log-analytics query --workspace "$WORKSPACE_ID" \
  --analytics-query "$(cat hunts/APT29/queries/00-coverage.kql)" \
  --timespan P14D --output table
```

Run the same command with query file 01, 02, 03, or 08 as needed. For parameterized files 04–06, use working copies outside the repository; verify tenant and identity before running. Review credentials, retention, rate limits and approved storage before exporting any real evidence. A workspace customer ID is not an Entra tenant ID. CLI access does not enable missing connectors.

## Splunk

Open Search & Reporting in the authorized tenant or search head. Paste [the SPL query](queries/device-code-signins.spl). Replace its example index and sourcetype; compare fields against one native success and one failure first. Keep _time and _indextime separate. Save query text and relevant event references in your case store, not GitHub.

Reference: [Azure CLI log-analytics query](https://learn.microsoft.com/en-us/cli/azure/monitor/log-analytics#az-monitor-log-analytics-query).
