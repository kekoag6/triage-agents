# Triage run run-20261202T231713434708Z-h4-stub

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 32 (labels: {'true_positive': 11, 'benign': 11, 'needs_escalation': 10})

| metric | value |
|---|---|
| strict accuracy | 62.5% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 62.5% |
| escalation recall | 80.0% |
| true-positive recall | 72.7% |
| benign recall (auto-close rate on benign) | 36.4% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 56.2% |
| forced needs_human_review | 2 |
| evidence recall (label rows cited) | 41.7% |

## Confusion (label -> final)

- true_positive -> true_positive: 8
- true_positive -> needs_escalation: 3
- benign -> benign: 4
- benign -> needs_escalation: 5
- benign -> needs_human_review: 2
- needs_escalation -> true_positive: 2
- needs_escalation -> needs_escalation: 8

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| R01 | true_positive | true_positive | true_positive |  |
| R02 | benign | benign | benign |  |
| R03 | true_positive | true_positive | true_positive |  |
| R04 | benign | needs_escalation ✗ | needs_escalation |  |
| R05 | needs_escalation | needs_escalation | needs_escalation |  |
| R06 | benign | benign | benign |  |
| R07 | needs_escalation | needs_escalation | needs_escalation |  |
| R08 | true_positive | needs_escalation ✗ | needs_escalation |  |
| R09 | true_positive | true_positive | true_positive |  |
| R10 | benign | benign | benign |  |
| R11 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 203.0.113.145: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised_ |
| R12 | needs_escalation | true_positive ✗ | true_positive |  |
| R13 | true_positive | true_positive | true_positive |  |
| R14 | needs_escalation | true_positive ✗ | true_positive |  |
| R15 | benign | needs_escalation ✗ | needs_escalation |  |
| R16 | true_positive | true_positive | true_positive |  |
| R17 | benign | needs_escalation ✗ | needs_escalation |  |
| R18 | true_positive | true_positive | true_positive |  |
| R19 | needs_escalation | needs_escalation | needs_escalation |  |
| R20 | needs_escalation | needs_escalation | needs_escalation |  |
| R21 | benign | benign | benign |  |
| R22 | true_positive | needs_escalation ✗ | needs_escalation |  |
| R23 | needs_escalation | needs_escalation | needs_escalation |  |
| R24 | needs_escalation | needs_escalation | needs_escalation |  |
| R25 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_network:conn_to_known_cdn', 'ip_rep |
| R26 | needs_escalation | needs_escalation | needs_escalation |  |
| R27 | true_positive | true_positive | true_positive |  |
| R28 | benign | needs_escalation ✗ | needs_escalation |  |
| R29 | true_positive | needs_escalation ✗ | needs_escalation |  |
| R30 | benign | needs_escalation ✗ | needs_escalation |  |
| R31 | true_positive | true_positive | true_positive |  |
| R32 | needs_escalation | needs_escalation | needs_escalation |  |
