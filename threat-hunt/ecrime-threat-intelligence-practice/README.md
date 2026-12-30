# eCrime Threat Intelligence Practice Lab

**Status:** Training draft, synthetic data only. No actual cybercrime investigation or attribution is claimed.

## What you will practice

- Jupyter Notebook: document analysis with repeatable Python cells.
- SQL: filter, count, group and join recorded security events.
- Regex: extract text patterns and validate IP address syntax.
- Tactical intelligence: concise evidence and next steps for the SOC.
- Strategic intelligence: risk, coverage and recommendations for leadership.

## Step-by-step setup (Kali Linux)

1. Open the public GitHub project. Use **Code → Download ZIP**, extract it into a dedicated training folder, then open `threat-hunt/ecrime-threat-intelligence-practice/`. Alternatively, extract the standalone practice ZIP provided in chat. Do not include work or personal logs.
2. Open a terminal in the extracted project directory.

```bash
pwd
```
**Overview:** Shows the current folder.

```bash
ls
```
**Overview:** Confirms the notebook, data and reports are available.

```bash
python3 --version
```
**Overview:** Checks whether Python 3 is installed.

```bash
python3 -m venv .venv
```
**Overview:** Creates a separate Python environment.

```bash
source .venv/bin/activate
```
**Overview:** Activates the new environment.

```bash
python -m pip install notebook
```
**Overview:** Installs Jupyter Notebook from the normal Python package index. Internet access is needed for this initial setup.

```bash
python -m notebook
```
**Overview:** Opens Jupyter locally. Open `ecrime_practice.ipynb`, select the Python 3 kernel and run cells individually with Shift+Enter. Do not expose Jupyter to other computers; analysis itself works offline.

## Investigation workflow

1. Define the intelligence question: Which fictional recorded events match the review list, and what can defenders verify?
2. Load `data/events.csv` and `data/intel_lookup.csv`.
3. Count records by event type and inspect coverage.
4. Join the local review list using an exact domain match.
5. Count matching events, unique hosts and blocked records.
6. Extract domains and IPv4 candidates from fictional analyst notes with regex.
7. Check the benign control and verify expected counts.
8. Produce a tactical analyst handoff and a strategic leadership brief.

## SQL and regex examples

```sql
SELECT event_type, COUNT(*) AS event_count
FROM events
GROUP BY event_type;
```
**Overview:** Counts records by category, such as email and DNS.

```sql
SELECT e.event_id, e.host, e.outcome
FROM events e
JOIN intel i ON e.domain = i.domain
WHERE i.label = 'review';
```
**Overview:** Displays records matching the fictional review list. A match is not proof of compromise.

```python
re.findall(r"\b(?:[a-z0-9-]+\.)+test\b", "Review notice.example.test")
```
**Overview:** Extracts a reserved training domain from text. The notebook also demonstrates validating IPv4 syntax.

## Expected simulated findings

| Metric | Result |
|---|---:|
| Events reviewed | 12 |
| Hosts in dataset | 3 |
| Review-list matches | 6 |
| Hosts with matches | 2 |
| Distinct review domains | 2 |
| Matching records marked blocked | 3 |
| Benign control matches | 2 |
| Recorded execution markers | 0 |

A matching domain does not prove malicious activity, compromise, successful execution or attribution. Zero recorded execution markers does not establish that no execution occurred outside the supplied records. The fictional exercise uses only reserved documentation addresses and .test domain names; never resolve, browse or interact with any indicator.

## Deliverables

- [Notebook](ecrime_practice.ipynb)
- [Synthetic events](data/events.csv)
- [Synthetic review list](data/intel_lookup.csv)
- [Tactical report](reports/tactical.md)
- [Strategic report](reports/strategic.md)

## Why It Matters

Security analysts combine structured records and evidence to prioritize a defensible investigation. Leadership needs a clear explanation of business risk and limitations, rather than a list of raw technical alerts.

Official learning references: [Jupyter documentation](https://docs.jupyter.org/), [SQLite SQL](https://sqlite.org/lang.html), [Python regex](https://docs.python.org/3/library/re.html), [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737).
