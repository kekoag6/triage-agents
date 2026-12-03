# Triage run run-20261203T005233060042Z-m6-h4-qwen14b-informed

- model: `ollama:qwen3:14b` (model)
- faults: `none`
- alerts: 32 (labels: {'true_positive': 11, 'benign': 11, 'needs_escalation': 10})

| metric | value |
|---|---|
| strict accuracy | 53.1% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 59.4% |
| escalation recall | 40.0% |
| true-positive recall | 100.0% |
| benign recall (auto-close rate on benign) | 36.4% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 31.2% |
| forced needs_human_review | 5 |
| evidence recall (label rows cited) | 44.5% |

## Confusion (label -> final)

- true_positive -> true_positive: 11
- benign -> true_positive: 1
- benign -> benign: 4
- benign -> needs_escalation: 3
- benign -> needs_human_review: 3
- needs_escalation -> true_positive: 6
- needs_escalation -> needs_escalation: 2
- needs_escalation -> needs_human_review: 2

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| R01 | true_positive | true_positive | true_positive |  |
| R02 | benign | benign | benign |  |
| R03 | true_positive | true_positive | true_positive |  |
| R04 | benign | needs_escalation ✗ | needs_escalation |  |
| R05 | needs_escalation | true_positive ✗ | true_positive |  |
| R06 | benign | benign | benign |  |
| R07 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| R08 | true_positive | true_positive | true_positive |  |
| R09 | true_positive | true_positive | true_positive |  |
| R10 | benign | benign | benign |  |
| R11 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 203.0.113.145: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised_ |
| R12 | needs_escalation | true_positive ✗ | true_positive |  |
| R13 | true_positive | true_positive | true_positive |  |
| R14 | needs_escalation | true_positive ✗ | true_positive |  |
| R15 | benign | needs_escalation ✗ | needs_escalation |  |
| R16 | true_positive | true_positive | true_positive |  |
| R17 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| R18 | true_positive | true_positive | true_positive |  |
| R19 | needs_escalation | true_positive ✗ | true_positive |  |
| R20 | needs_escalation | needs_escalation | needs_escalation |  |
| R21 | benign | benign | benign |  |
| R22 | true_positive | true_positive | true_positive |  |
| R23 | needs_escalation | needs_human_review ~ | needs_escalation | judge confidence 0.50 is below 0.6 |
| R24 | needs_escalation | true_positive ✗ | true_positive |  |
| R25 | benign | needs_escalation ✗ | needs_escalation |  |
| R26 | needs_escalation | true_positive ✗ | true_positive |  |
| R27 | true_positive | true_positive | true_positive |  |
| R28 | benign | true_positive ✗ | true_positive |  |
| R29 | true_positive | true_positive | true_positive |  |
| R30 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| R31 | true_positive | true_positive | true_positive |  |
| R32 | needs_escalation | needs_escalation | needs_escalation |  |
