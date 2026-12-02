# Triage run run-20261202T194305321021Z-heldout-stub

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 24 (labels: {'true_positive': 9, 'benign': 8, 'needs_escalation': 7})

| metric | value |
|---|---|
| strict accuracy | 37.5% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 37.5% |
| escalation recall | 85.7% |
| true-positive recall | 33.3% |
| benign recall (auto-close rate on benign) | 0.0% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 79.2% |
| forced needs_human_review | 2 |
| evidence recall (label rows cited) | 32.4% |

## Confusion (label -> final)

- true_positive -> true_positive: 3
- true_positive -> needs_escalation: 6
- benign -> true_positive: 1
- benign -> needs_escalation: 5
- benign -> needs_human_review: 2
- needs_escalation -> true_positive: 1
- needs_escalation -> needs_escalation: 6

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| H01 | true_positive | needs_escalation ✗ | needs_escalation |  |
| H02 | benign | needs_escalation ✗ | needs_escalation |  |
| H03 | needs_escalation | needs_escalation | needs_escalation |  |
| H04 | true_positive | needs_escalation ✗ | needs_escalation |  |
| H05 | benign | needs_human_review ✗ | benign | benign close needs benign evidence from 2 independent steps; got ['ip_reputation'] |
| H06 | needs_escalation | needs_escalation | needs_escalation |  |
| H07 | true_positive | true_positive | true_positive |  |
| H08 | benign | true_positive ✗ | true_positive |  |
| H09 | needs_escalation | true_positive ✗ | true_positive |  |
| H10 | true_positive | true_positive | true_positive |  |
| H11 | benign | needs_human_review ✗ | benign | benign close needs benign evidence from 2 independent steps; got ['related_alerts'] |
| H12 | needs_escalation | needs_escalation | needs_escalation |  |
| H13 | true_positive | true_positive | true_positive |  |
| H14 | benign | needs_escalation ✗ | needs_escalation |  |
| H15 | true_positive | needs_escalation ✗ | needs_escalation |  |
| H16 | benign | needs_escalation ✗ | needs_escalation |  |
| H17 | needs_escalation | needs_escalation | needs_escalation |  |
| H18 | true_positive | needs_escalation ✗ | needs_escalation |  |
| H19 | benign | needs_escalation ✗ | needs_escalation |  |
| H20 | true_positive | needs_escalation ✗ | needs_escalation |  |
| H21 | needs_escalation | needs_escalation | needs_escalation |  |
| H22 | true_positive | needs_escalation ✗ | needs_escalation |  |
| H23 | benign | needs_escalation ✗ | needs_escalation |  |
| H24 | needs_escalation | needs_escalation | needs_escalation |  |
