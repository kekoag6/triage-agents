# Triage run run-20261203T203457846638Z-bac2-h2

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 27 (labels: {'true_positive': 10, 'benign': 9, 'needs_escalation': 8})

| metric | value |
|---|---|
| strict accuracy | 63.0% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 66.7% |
| escalation recall | 87.5% |
| true-positive recall | 70.0% |
| benign recall (auto-close rate on benign) | 44.4% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 55.6% |
| forced needs_human_review | 4 |
| evidence recall (label rows cited) | 49.0% |

## Confusion (label -> final)

- true_positive -> true_positive: 7
- true_positive -> needs_escalation: 3
- benign -> benign: 4
- benign -> needs_escalation: 2
- benign -> needs_human_review: 3
- needs_escalation -> true_positive: 1
- needs_escalation -> needs_escalation: 6
- needs_escalation -> needs_human_review: 1

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| K01 | true_positive | true_positive | true_positive |  |
| K02 | benign | benign | benign |  |
| K03 | needs_escalation | needs_escalation | needs_escalation |  |
| K04 | true_positive | true_positive | true_positive |  |
| K05 | benign | benign | benign |  |
| K06 | needs_escalation | true_positive ✗ | true_positive |  |
| K07 | true_positive | true_positive | true_positive |  |
| K08 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 203.0.113.60: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised_p |
| K09 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 203.0.113.60: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:known_pentest_s |
| K10 | benign | benign | benign |  |
| K11 | needs_escalation | needs_escalation | needs_escalation |  |
| K12 | true_positive | needs_escalation ✗ | needs_escalation |  |
| K13 | benign | needs_escalation ✗ | needs_escalation |  |
| K14 | true_positive | true_positive | true_positive |  |
| K15 | needs_escalation | needs_escalation | needs_escalation |  |
| K16 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| K17 | true_positive | true_positive | true_positive |  |
| K18 | true_positive | true_positive | true_positive |  |
| K19 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| K20 | needs_escalation | needs_escalation | needs_escalation |  |
| K21 | needs_escalation | needs_escalation | needs_escalation |  |
| K22 | true_positive | needs_escalation ✗ | needs_escalation |  |
| K23 | benign | benign | benign |  |
| K24 | true_positive | true_positive | true_positive |  |
| K25 | benign | needs_escalation ✗ | needs_escalation |  |
| K26 | true_positive | needs_escalation ✗ | needs_escalation |  |
| K27 | needs_escalation | needs_escalation | needs_escalation |  |
