# APT29 lab: what to open, run, and expect

This folder contains **two separate exercises using synthetic data**. The identity exercise shows how to connect a sign-in to a later device registration. The Zeek exercise shows how to verify log coverage, match indicators, and follow original network records. Neither exercise searches your tenant or proves anything about the [real Poisoned Source hunt](../training-hunt-report.md).

**Start here:** If all you want is the identity exercise, open [`correlation-smoke-test.kql`](correlation-smoke-test.kql). You do not need Python, Splunk, Zeek, or a Microsoft Defender license for that exercise. You do need access to a compatible KQL editor to run it.

| File | What it does | What to do with it |
| --- | --- | --- |
| `README.md` | This guide | Read it first. |
| [`correlation-smoke-test.kql`](correlation-smoke-test.kql) | A small KQL search with fake sign-in and registration records already inside it | Copy the whole file into a KQL editor and run it. |
| [`expected-results.csv`](expected-results.csv) | The one row the identity search should return | Open it to compare; do not import it or paste it into the query. |
| [`zeek_kql.py`](zeek_kql.py) | Prints one complete Zeek KQL example, including the synthetic logs | Run it in a terminal, then paste its **output** into a KQL editor. |
| [`test_zeek_hunt.py`](test_zeek_hunt.py) | Checks the offline Zeek lookup and matching rules | Run it in a terminal with Python and `jq`. It does not run KQL or SPL. |

**What is synthetic evidence?** Synthetic evidence is practice data created with known results. For example, a sample sign-in and a device registration can be created to test whether two records match. A synthetic match verifies the method, not real attack activity.

## Exercise 1: Match a sign-in to a device registration

### Run it

1. Open [`correlation-smoke-test.kql`](correlation-smoke-test.kql) on GitHub. Use **Copy raw file** or open **Raw** and copy the full text. Include both `let` blocks and the final search.
2. Open a blank tab in a compatible KQL editor, such as **Logs** in an approved Log Analytics workspace, or follow [Microsoft’s Azure Data Explorer web UI quickstart](https://learn.microsoft.com/en-us/azure/data-explorer/web-ui-overview) for a sample connection if you have access. For this exercise, use the inline query only. Do not choose a production data connector, import the CSV, or create a watchlist.
3. Paste the whole file. Select the full query and choose **Run**. The example dates are January 1, 2026 UTC. If the editor applies a time restriction to the results, include the fixture dates.
4. Compare the result with [`expected-results.csv`](expected-results.csv). You should see **one row**:

   | Tenant | Actor | SignInId | AuditId |
   | --- | --- | --- | --- |
   | lab-a | u1 | S-021 | A-087 |

### Understand why only one row matched

- **First `let`:** creates a small sign-in table. `S-021` is a sign-in for user `u1` in tenant `lab-a` at **09:12:00 UTC**.
- **Second `let`:** creates five sample registration records, only one of which qualifies.
- **`join ... on Tenant, Actor`:** matches the same tenant **and** user. This drops `other-tenant` and `other-actor`.
- **`where ... between`:** keeps registrations at or after sign-in and through **11:12:00 UTC**, including both endpoints. It drops `too-early` at 09:11:59 and `too-late` at 11:12:01.
- **`project`:** shows the four fields needed to check the match. `A-087` occurred at **09:19:00**, seven minutes after the sign-in.

**What it proves:** The synthetic join requires the same tenant and user within the forward time window. This is a small check of [query 02](../../../detection-engineering/APT29/queries/02-device-registration-correlation.kql), not a test of native event names, coverage, or whether the registration was authorized. A time match is not proof of compromise.

## Exercise 2: Follow Zeek evidence without importing logs

### Prepare the commands

1. Clone the public repo if needed using the [Windows setup guide](../setup-guide.md#1-set-up-the-files-on-windows). Open PowerShell in the repo root, the folder that contains `hunts`.
2. Check Python and generate the coverage query:

   ```powershell
   py -3 --version
   py -3 .\threat-hunt\APT29\lab\zeek_kql.py 11
   ```

   **What it does:** Checks for Python 3 and prints the generated query for the selected lab scenario.

   If your Windows installation uses `python` instead of `py -3`, use `python`. In Bash, use `python3 threat-hunt/APT29/lab/zeek_kql.py 11`. The helper prints KQL; it does not run a hunt itself.

3. Copy the printed text beginning with `let Zeek_CL = datatable` into a blank KQL tab. Do not paste the shell command or prompt. Run it, then repeat with `12` and `13`, using a fresh tab or replacing the query each time.

### Compare the three results

| Run | Question | Expected result |
| --- | --- | --- |
| `11` | Which logs are present? | **12 records** across six types: 3 DNS, 5 connection, and 1 each for TLS, HTTP, files, and certificates. Sum the `Events` column. There is no real ingestion-delay measurement for inline data. |
| `12` | Which fields match the training lookup? | **9 field matches**: 2 DNS questions, 3 DNS answers, 2 connection destinations, 1 TLS name, and 1 file SHA-256. No HTTP hostname match. This is not a count of visits or compromised devices. |
| `13` | Which records share the connection ID? | The default `CTlsA01` returns **two** records: a connection and a TLS record. Compare the `LogType` and original `Event` fields. |

The helper includes synthetic logs and a training lookup in the printed query. You do not need to import data or create a Sentinel watchlist. These results do not use the real Poisoned Source or CaptiveCrunch packs. See the [worked Zeek lab](../reference/synthetic-zeek-lab-report.md) for the next certificate and file pivots, or the [Query Desk](../../../detection-engineering/APT29/queries/README.md#2-sentinel--log-analytics-zeek-json) for the authorized workspace version.

## Optional: Run the offline Zeek self-check

You need Python and `jq` on your PATH. From the repo root in PowerShell:

```powershell
jq --version
py -3 .\threat-hunt\APT29\lab\test_zeek_hunt.py
```

**What it does:** Checks that `jq` is installed, then runs the local synthetic hunt tests.

In Bash or WSL, run `jq --version` and `python3 threat-hunt/APT29/lab/test_zeek_hunt.py`. Expect **Ran 3 tests** and **OK**. The tests check that campaign packs do not match training data, the expected matches point to the right records, and hostname/time normalization excludes lookalikes and the end boundary. A passing test does not validate your tenant, collector, KQL, or SPL.

## If something does not work

| What you see | First check |
| --- | --- |
| The identity search cannot find `Signins` or `Registrations` | Copy and run the entire file, not just the last four lines. |
| The Zeek KQL search cannot find `Zeek_CL` or `_GetWatchlist` | For practice, run the helper and copy the **entire generated query**. The regular workspace files do not include inline data. |
| The identity result is empty | Verify the whole query ran and that any editor time restriction includes January 1, 2026. Compare against the expected row. |
| The terminal cannot find the Python file | Check that you are in the repository root and use the matching PowerShell or Bash path. |
| The Python test cannot find `jq` | Check `jq --version` in the same shell. Use your approved installation or the Bash/WSL setup in the [Zeek command guide](../zeek/commands.md). |
| You do not have a KQL editor | Follow the [offline Zeek lab](../reference/synthetic-zeek-lab-report.md) for practice without a tenant or KQL editor. You can still read the identity fixture and expected row side by side. |
