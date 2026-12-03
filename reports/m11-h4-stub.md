# Triage run run-20261203T203458155734Z-bac2-h4

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 32 (labels: {'true_positive': 11, 'benign': 11, 'needs_escalation': 10})

| metric | value |
|---|---|
| strict accuracy | 71.9% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 78.1% |
| escalation recall | 90.0% |
| true-positive recall | 100.0% |
| benign recall (auto-close rate on benign) | 45.5% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 46.9% |
| forced needs_human_review | 3 |
| evidence recall (label rows cited) | 43.7% |

## Confusion (label -> final)

- true_positive -> true_positive: 11
- benign -> benign: 5
- benign -> needs_escalation: 5
- benign -> needs_human_review: 1
- needs_escalation -> true_positive: 1
- needs_escalation -> needs_escalation: 7
- needs_escalation -> needs_human_review: 2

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
| R08 | true_positive | true_positive | true_positive |  |
| R09 | true_positive | true_positive | true_positive |  |
| R10 | benign | benign | benign |  |
| R11 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 203.0.113.145: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised_ |
| R12 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 203.0.113.145: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:known_pentest_ |
| R13 | true_positive | true_positive | true_positive |  |
| R14 | needs_escalation | true_positive ✗ | true_positive |  |
| R15 | benign | needs_escalation ✗ | needs_escalation |  |
| R16 | true_positive | true_positive | true_positive |  |
| R17 | benign | needs_escalation ✗ | needs_escalation |  |
| R18 | true_positive | true_positive | true_positive |  |
| R19 | needs_escalation | needs_escalation | needs_escalation |  |
| R20 | needs_escalation | needs_escalation | needs_escalation |  |
| R21 | benign | benign | benign |  |
| R22 | true_positive | true_positive | true_positive |  |
| R23 | needs_escalation | needs_human_review ~ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| R24 | needs_escalation | needs_escalation | needs_escalation |  |
| R25 | benign | benign | benign |  |
| R26 | needs_escalation | needs_escalation | needs_escalation |  |
| R27 | true_positive | true_positive | true_positive |  |
| R28 | benign | needs_escalation ✗ | needs_escalation |  |
| R29 | true_positive | true_positive | true_positive |  |
| R30 | benign | needs_escalation ✗ | needs_escalation |  |
| R31 | true_positive | true_positive | true_positive |  |
| R32 | needs_escalation | needs_escalation | needs_escalation |  |
