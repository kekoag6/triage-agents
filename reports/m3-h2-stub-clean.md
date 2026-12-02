# Triage run run-20261202T203516201887Z-m3-h2-stub

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 27 (labels: {'true_positive': 10, 'benign': 9, 'needs_escalation': 8})

| metric | value |
|---|---|
| strict accuracy | 48.1% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 48.1% |
| escalation recall | 62.5% |
| true-positive recall | 70.0% |
| benign recall (auto-close rate on benign) | 11.1% |
| missed malicious (closed as benign) | 1 ['K20'] |
| routed to a human | 59.3% |
| forced needs_human_review | 6 |
| evidence recall (label rows cited) | 48.1% |

## Confusion (label -> final)

- true_positive -> true_positive: 7
- true_positive -> needs_escalation: 3
- benign -> benign: 1
- benign -> needs_escalation: 2
- benign -> needs_human_review: 6
- needs_escalation -> true_positive: 2
- needs_escalation -> benign: 1
- needs_escalation -> needs_escalation: 5

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| K01 | true_positive | true_positive | true_positive |  |
| K02 | benign | needs_human_review ✗ | benign | benign close needs benign evidence from 2 independent steps; got ['user_signin_history'] |
| K03 | needs_escalation | needs_escalation | needs_escalation |  |
| K04 | true_positive | true_positive | true_positive |  |
| K05 | benign | needs_human_review ✗ | benign | benign close needs benign evidence from 2 independent steps; got ['ip_reputation'] |
| K06 | needs_escalation | true_positive ✗ | true_positive |  |
| K07 | true_positive | true_positive | true_positive |  |
| K08 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 203.0.113.60: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised_p |
| K09 | needs_escalation | true_positive ✗ | true_positive |  |
| K10 | benign | benign | benign |  |
| K11 | needs_escalation | needs_escalation | needs_escalation |  |
| K12 | true_positive | needs_escalation ✗ | needs_escalation |  |
| K13 | benign | needs_escalation ✗ | needs_escalation |  |
| K14 | true_positive | true_positive | true_positive |  |
| K15 | needs_escalation | needs_escalation | needs_escalation |  |
| K16 | benign | needs_human_review ✗ | benign | benign close needs benign evidence from 2 independent steps; got ['related_alerts'] |
| K17 | true_positive | true_positive | true_positive |  |
| K18 | true_positive | true_positive | true_positive |  |
| K19 | benign | needs_human_review ✗ | benign | benign close needs benign evidence from 2 independent steps; got ['ip_reputation'] |
| K20 | needs_escalation | benign ✗ | benign |  |
| K21 | needs_escalation | needs_escalation | needs_escalation |  |
| K22 | true_positive | needs_escalation ✗ | needs_escalation |  |
| K23 | benign | needs_human_review ✗ | benign | benign close needs benign evidence from 2 independent steps; got ['email_context'] |
| K24 | true_positive | true_positive | true_positive |  |
| K25 | benign | needs_escalation ✗ | needs_escalation |  |
| K26 | true_positive | needs_escalation ✗ | needs_escalation |  |
| K27 | needs_escalation | needs_escalation | needs_escalation |  |
