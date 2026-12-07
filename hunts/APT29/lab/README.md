# Synthetic identity correlation control

Paste [the entire KQL fixture](correlation-smoke-test.kql) into a KQL editor. Compare it with the [one expected row](expected-results.csv). A registration from a different tenant or actor, one before sign-in, and one just outside the two-hour window must not match. This tests the join in [query 02](../queries/02-device-registration-correlation.kql), not tenant coverage or authorization. This identity example is **not** from the [Zeek exercise](../zeek/); do not join the two cases.
