# APT29 setup guide for beginners

**What is Microsoft Sentinel?** Microsoft Sentinel brings security records from different sources into one place for investigation. For example, an analyst can search identity and network records to compare activity. The relevant records must be connected and available.

**What is SPL?** SPL (Search Processing Language) is Splunk's language for searching and summarizing security logs. For example, an analyst can count recorded sign-in events or search for a suspicious filename. The results depend on which records are available.

**What is log coverage?** Log coverage describes which activity was recorded, for which systems and during which time period. For example, if a computer's DNS logs start in December, those records cannot establish what happened in October. Confirm coverage before interpreting empty results.

## Start with the path that matches your setup

1. **No lab yet?** Start with the [beginner hunt and Jira walkthrough](beginner-hunt-and-jira.md). The offline practice path needs no cloud account or production logs.
2. **Setting up Splunk?** Follow the [beginner Splunk lab setup](beginner-splunk-lab.md). Once Search & Reporting opens, use the [SPL walkthrough](beginner-spl-walkthrough.md) to verify the first event. The [one-phone practice import](beginner-spl-walkthrough.md#7-optional-practice-capture-one-phone-dns-query-and-import-it) is optional and does not require changing the router or setting up a live feed.
3. **Already have approved cloud or SIEM access?** Use the original read-only setup below. Validate which devices, sources, and dates you can see before searching. Keep public research, synthetic practice, and real hunt results separate.

## Read-only cloud and SIEM setup

**Choose your route:** [Windows setup](#1-set-up-the-files-on-windows) → [Sentinel Logs](#2-run-the-hunt-in-sentinel--azure-monitor-logs) or [Azure CLI](#3-repeat-the-sentinel-searches-from-azure-cli-bash). Use [Defender Advanced Hunting](reference/defender-advanced-hunting.md) for endpoint records or the [Splunk cross-check](#4-run-the-splunk-cross-check-and-record-what-you-found) for Entra records. For Zeek, use the [query desk](../../detection-engineering/APT29/queries/README.md). All searches are read-only.

## 1. Set up the files on Windows

You need **Git** and read access to the approved Log Analytics workspace and its tables. Defender and Splunk each require their own read access. You don’t need to create a workspace, change access roles, or enable logging to follow this read-only procedure. If a required source is missing, record the gap and ask its owner.

Open **PowerShell** and clone this public repository. You do not need GitHub credentials to read the public files.

```powershell
git --version
git clone https://github.com/jbanday808/apt-threat-hunting-public.git
Set-Location .\apt-threat-hunting-public
git status --short --branch
git log -1 --oneline
Get-ChildItem .\threat-hunt\APT29\queries
```

**What it does:** Checks Git, downloads the repository, records the current branch and commit, and lists the query files.

- If `git --version` fails, install Git using your organization’s approved software source, then reopen PowerShell.
- If you already cloned the repo, open that folder instead. If you’re on `main` and `git status` shows no local edits, run `git pull --ff-only`.
- **Checkpoint:** You can see the numbered `.kql` files and `device-code-signins.spl`. Write down the Git commit ID, approved data scope, UTC time window, and restricted case location. Don’t put real identifiers, logs, or exports in the repo.

**Prove the matching logic first:** In a KQL editor, paste the [practice query](lab/correlation-smoke-test.kql). It uses fictional data embedded in the query. Expect exactly one row: `lab-a, u1, S-021, A-087`. If your editor applies a time window to the fixture, include January 1, 2026. Passing proves the rule on the sample, not that your production logs are complete.

## 2. Run the hunt in Sentinel / Azure Monitor Logs

1. In the Azure portal, open **Log Analytics workspaces → your approved workspace → Logs**. If a query-selection window appears, close it so you can paste your own query. Confirm the workspace in the scope selector. From the workspace overview, copy the **Workspace ID** (customer ID). It’s different from the **Entra tenant ID**, the **Azure subscription ID**, and the full Azure resource path. [Microsoft’s Log Analytics tutorial](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-analytics-tutorial)
2. Open `00-coverage.kql`, paste it into Logs, and choose **Run**. Use a time picker that covers at least the past **14 days**, or use the query-defined time range if your editor offers it. If researching a fixed historical window, edit the time filters in a working copy and align the portal range. `ago(14d)` otherwise keeps moving with today’s date.
3. **Verify coverage before looking for threats.** Expect rows by log source and day, counts, and a delay estimate where available. Compare a known native Entra sign-in with the corresponding workspace record. Check warnings and missing days. An absent source, permission problem, or missing arrival timestamp limits what you can conclude.
4. Run **08 → 01 → 02**. **08** shows the operation names your directory actually writes. **01** lists successful device-code sign-ins. **02** looks for a registration by the same tenant and user within two hours. Compare the paired record IDs with native logs, approved enrollment records, and the account owner’s explanation. A nearby registration is not proof of compromise.
5. Run **03 → 04** to look independently at app access. **03** flags changes in permissions, credentials or ownership. For **04**, fill in the Entra tenant ID and the app’s **service-principal object ID**, not its client/application ID. A successful app sign-in doesn’t prove what the app did afterward.
6. Run **06 → 05** to check a person and mailbox. **06** takes the Entra tenant ID and the user’s Entra **object ID**. **05** takes the Office tenant ID as stored in your mailbox audit data and the mailbox owner’s recorded sign-in address. Use the original records to verify session context where available. A shared IP or close timestamp is not enough. Mailbox access is not proof of external disclosure. [Microsoft’s mailbox audit guidance](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts)
7. For **07**, **09**, and **10**, use **Microsoft Defender → Investigation & response → Hunting → Advanced hunting** unless the required Defender tables are available in your authorized Sentinel workspace. **07** takes a Defender for Endpoint device ID, not an Entra device ID. Use **[09 for CaptiveCrunch](../../detection-engineering/APT29/queries/09-captivecrunch-ioc-matches-mde.kql)** or **[10 for Poisoned Source](../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql)** and run the network and file blocks separately. Both default to 30 days. For older activity, use explicit UTC bounds and verify actual retention and device coverage. A missing SHA-256 limits file coverage. See the [Defender walkthrough](reference/defender-advanced-hunting.md).

## 3. Repeat the Sentinel searches from Azure CLI (Bash)

You can use an approved Bash environment with Azure CLI installed, such as WSL or Azure Cloud Shell in **Bash** mode if allowed. Clone the repo inside that environment if it cannot see your Windows copy. From the repo root, verify the files and your Azure context:

```bash
git rev-parse --short HEAD
ls threat-hunt/APT29/queries
az --version

TENANT_ID='replace-with-entra-tenant-guid'
SUBSCRIPTION_ID='replace-with-azure-subscription-guid'

# If not already signed into the correct tenant:
az login --tenant "$TENANT_ID"

az account set --subscription "$SUBSCRIPTION_ID"
az account show --query '{tenant:tenantId,subscription:id}' -o table
```

**What it does:** Checks the Git revision and Azure CLI, then selects and verifies the authorized tenant and subscription.

**Checkpoint:** the displayed tenant and subscription match your authorization. Copy the **Workspace ID** from the workspace overview in the portal and paste it below. It isn’t a password and should not be confused with the tenant ID.

```bash
WORKSPACE_ID='replace-with-log-analytics-workspace-customer-guid'
QUERY_DIR='threat-hunt/APT29/queries'
QUERY="$QUERY_DIR/00-coverage.kql"

az monitor log-analytics query \
  --workspace "$WORKSPACE_ID" \
  --analytics-query "$(cat "$QUERY")" \
  --timespan P14D \
  --output table
```

**What it does:** Loads the saved coverage query and runs it against the selected Log Analytics workspace for the last 14 days.

Keep each backslash at the end of its line, with **no spaces after it**. `P14D` is a 14-day CLI window. The query’s own filters must also include the intended dates. To run **01, 02, 03, or 08**, set `QUERY` to the corresponding filename and repeat the command. For **04–06**, copy the query to an approved working folder **outside the repo**, replace its placeholders, and set `QUERY` to that copy’s path.

**If it fails:** `403` or access denied usually points to account, workspace, or table permissions. A table-not-found error points to the wrong workspace, an unavailable connector, or a query that belongs in Defender. If the command succeeds but a source is missing, compare with the native logs before trusting a no-match. [Microsoft Azure CLI reference](https://learn.microsoft.com/en-us/cli/azure/monitor/log-analytics#az-monitor-log-analytics-query)

If you’re staying in **Windows PowerShell** and have approved Azure PowerShell modules, use the native cmdlet instead of pasting the Bash command. After signing into the correct tenant and subscription with `Connect-AzAccount` and checking `Get-AzContext`, run:

```powershell
$WorkspaceId = 'replace-with-workspace-customer-guid'
$Query = Get-Content -Raw .\threat-hunt\APT29\queries\00-coverage.kql
$Response = Invoke-AzOperationalInsightsQuery -WorkspaceId $WorkspaceId `
  -Query $Query -Timespan (New-TimeSpan -Days 14)
$Response.Results | Format-Table
```

**What it does:** Runs the saved 14-day coverage query through Azure PowerShell and displays its results.

[Microsoft Azure PowerShell reference](https://learn.microsoft.com/en-us/powershell/module/az.operationalinsights/invoke-azoperationalinsightsquery)

## 4. Run the Splunk cross-check and record what you found

1. Open **Search & Reporting** in the authorized Splunk environment. Use the time picker for a short window around a known Entra sign-in. Replace the two example names in this base search:

```spl
index=YOUR_INDEX sourcetype=YOUR_ENTRA_SOURCETYPE
| head 10
```

**What it does:** Shows up to ten events from the selected Splunk index and Entra source type to check that the search reaches the right data.

2. Compare one known Entra **success** and one **failure** with their Splunk copies. Check the raw record ID, event time, authentication method, and result code. Inspect whether JSON fields appear at the top level or under `properties`. If you can’t find the sample records, resolve the time range, index access, and ingestion first.
3. Open the [annotated `device-code-signins.spl`](../../detection-engineering/APT29/queries/device-code-signins.spl), replace its example index and source type, and run it. The `earliest=-14d` in the search sets the event-time start. A regular successful sign-in may correctly disappear from the results because this search selects **device-code** successes only.
4. Read the two timestamps separately: **`_time`** is the event time and **`_indextime`** is when Splunk indexed it. An event at 10:05 indexed at 10:30 arrived **1,500 seconds later**. A negative delay warrants checking clock or timestamp parsing. This query handles alternate field paths for protocol and result, but other output columns may still need mapping for your source. [Splunk’s time modifier reference](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.6/time-format-variables-and-modifiers/time-modifiers)
5. In the approved case system, record the UTC window, source and coverage, query filename and Git commit, original event IDs, owner validation, and unresolved gaps. Keep exports in approved storage. Don’t upload them to GitHub.

**How to close:** Use **“No matches in the records reviewed”** only after validating the relevant coverage. Use **“Inconclusive”** if an essential source or time period was missing. Escalate corroborated unauthorized activity through your [incident response playbook](../../incident-response/APT29/incident-response-and-mitigation.md) without waiting to attribute it to APT29.
