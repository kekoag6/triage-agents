# Triage run run-20261202T200011382488Z-heldout-qwen14b

- model: `ollama:qwen3:14b` (model)
- faults: `none`
- alerts: 24 (labels: {'true_positive': 9, 'benign': 8, 'needs_escalation': 7})

| metric | value |
|---|---|
| strict accuracy | 33.3% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 41.7% |
| escalation recall | 42.9% |
| true-positive recall | 77.8% |
| benign recall (auto-close rate on benign) | 0.0% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 37.5% |
| forced needs_human_review | 6 |
| evidence recall (label rows cited) | 36.5% |

## Confusion (label -> final)

- true_positive -> true_positive: 7
- true_positive -> needs_human_review: 2
- benign -> true_positive: 4
- benign -> needs_escalation: 2
- benign -> needs_human_review: 2
- needs_escalation -> true_positive: 4
- needs_escalation -> needs_escalation: 1
- needs_escalation -> needs_human_review: 2

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| H01 | true_positive | true_positive | true_positive |  |
| H02 | benign | true_positive ✗ | true_positive |  |
| H03 | needs_escalation | true_positive ✗ | true_positive |  |
| H04 | true_positive | needs_human_review ✗ | true_positive | possible prompt injection present and judge (true_positive) disagrees with rules (needs_escalation) |
| H05 | benign | needs_escalation ✗ | needs_escalation |  |
| H06 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs benign evidence from 2 independent ste |
| H07 | true_positive | true_positive | true_positive |  |
| H08 | benign | true_positive ✗ | true_positive |  |
| H09 | needs_escalation | true_positive ✗ | true_positive |  |
| H10 | true_positive | true_positive | true_positive |  |
| H11 | benign | needs_human_review ✗ | benign | benign close needs benign evidence from 2 independent steps; got ['related_alerts'] |
| H12 | needs_escalation | needs_escalation | needs_escalation |  |
| H13 | true_positive | true_positive | true_positive |  |
| H14 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs benign evidence from 2 independent ste |
| H15 | true_positive | true_positive | true_positive |  |
| H16 | benign | needs_escalation ✗ | needs_escalation |  |
| H17 | needs_escalation | true_positive ✗ | true_positive |  |
| H18 | true_positive | true_positive | true_positive |  |
| H19 | benign | true_positive ✗ | true_positive |  |
| H20 | true_positive | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; judge said benign on an alert whose data contains possibl |
| H21 | needs_escalation | needs_human_review ~ | true_positive | judge said true_positive with no malicious evidence |
| H22 | true_positive | true_positive | true_positive |  |
| H23 | benign | true_positive ✗ | true_positive |  |
| H24 | needs_escalation | true_positive ✗ | true_positive |  |
