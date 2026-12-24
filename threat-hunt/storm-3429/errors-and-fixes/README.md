# Errors and fixes

## IOC variable not recognized

**Error:** The query could not resolve the name IOCs.

1. Open [Q05A](../queries/Q05A.kql).
2. Select the full query, including the `let IOCs = dynamic(...);` line and following search.
3. Click Run query.
4. Confirm the results: 17,023 total and 0 matches in the completed hunt.

![Error](../screenshots/14_ioc_variable_error.png)

![Error detail](../screenshots/15_ioc_error_details.png)

![Corrected query results](../screenshots/16_graph_ioc_results.png)

## Zero records

A zero count may mean no matching activity or missing data. Run coverage queries, check correct workspace/date, review permissions and retention, and try the equivalent Defender-native table. Document unavailable data as not assessed.

[Full troubleshooting](../troubleshooting/README.md)
