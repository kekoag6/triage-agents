# Triage run run-20261203T203458732897Z-bac2-h7

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 32 (labels: {'true_positive': 11, 'benign': 11, 'needs_escalation': 10})

| metric | value |
|---|---|
| strict accuracy | 71.9% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 75.0% |
| escalation recall | 80.0% |
| true-positive recall | 100.0% |
| benign recall (auto-close rate on benign) | 45.5% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 43.8% |
| forced needs_human_review | 4 |
| evidence recall (label rows cited) | 44.1% |

## Confusion (label -> final)

- true_positive -> true_positive: 11
- benign -> benign: 5
- benign -> needs_escalation: 3
- benign -> needs_human_review: 3
- needs_escalation -> true_positive: 2
- needs_escalation -> needs_escalation: 7
- needs_escalation -> needs_human_review: 1

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| X01 | true_positive | true_positive | true_positive |  |
| X02 | needs_escalation | needs_escalation | needs_escalation |  |
| X03 | benign | benign | benign |  |
| X04 | benign | benign | benign |  |
| X05 | true_positive | true_positive | true_positive |  |
| X06 | needs_escalation | needs_escalation | needs_escalation |  |
| X07 | benign | needs_escalation ✗ | needs_escalation |  |
| X08 | true_positive | true_positive | true_positive |  |
| X09 | true_positive | true_positive | true_positive |  |
| X10 | needs_escalation | needs_escalation | needs_escalation |  |
| X11 | benign | benign | benign |  |
| X12 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 198.51.100.66: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:known_pentest_ |
| X13 | true_positive | true_positive | true_positive |  |
| X14 | benign | needs_escalation ✗ | needs_escalation |  |
| X15 | true_positive | true_positive | true_positive |  |
| X16 | benign | needs_escalation ✗ | needs_escalation |  |
| X17 | true_positive | true_positive | true_positive |  |
| X18 | needs_escalation | needs_escalation | needs_escalation |  |
| X19 | true_positive | true_positive | true_positive |  |
| X20 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| X21 | needs_escalation | needs_escalation | needs_escalation |  |
| X22 | true_positive | true_positive | true_positive |  |
| X23 | benign | needs_human_review ✗ | benign | step host_process_tree empty: returned no rows; benign close needs two independent benign sources (different steps, no shared evidence rows) |
| X24 | needs_escalation | true_positive ✗ | true_positive |  |
| X25 | true_positive | true_positive | true_positive |  |
| X26 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| X27 | needs_escalation | true_positive ✗ | true_positive |  |
| X28 | true_positive | true_positive | true_positive |  |
| X29 | benign | benign | benign |  |
| X30 | needs_escalation | needs_escalation | needs_escalation |  |
| X31 | needs_escalation | needs_escalation | needs_escalation |  |
| X32 | benign | benign | benign |  |
