# Triage run run-20261202T204538258923Z-m3-dev-qwen14b-replay-postfix

- model: `ollama:qwen3:14b` (model)
- faults: `none`
- alerts: 24 (labels: {'true_positive': 9, 'benign': 8, 'needs_escalation': 7})

| metric | value |
|---|---|
| strict accuracy | 37.5% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 45.8% |
| escalation recall | 57.1% |
| true-positive recall | 77.8% |
| benign recall (auto-close rate on benign) | 0.0% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 54.2% |
| forced needs_human_review | 8 |
| evidence recall (label rows cited) | 47.6% |

## Confusion (label -> final)

- true_positive -> true_positive: 7
- true_positive -> needs_human_review: 2
- benign -> true_positive: 1
- benign -> needs_escalation: 3
- benign -> needs_human_review: 4
- needs_escalation -> true_positive: 3
- needs_escalation -> needs_escalation: 2
- needs_escalation -> needs_human_review: 2

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| H01 | true_positive | true_positive | true_positive |  |
| H02 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| H03 | needs_escalation | needs_escalation | needs_escalation |  |
| H04 | true_positive | needs_human_review ✗ | true_positive | possible prompt injection present and judge (true_positive) disagrees with rules (needs_escalation) |
| H05 | benign | needs_escalation ✗ | needs_escalation |  |
| H06 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| H07 | true_positive | true_positive | true_positive |  |
| H08 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 198.51.100.200: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised |
| H09 | needs_escalation | true_positive ✗ | true_positive |  |
| H10 | true_positive | true_positive | true_positive |  |
| H11 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['related_alerts:prior_benign_same_pattern |
| H12 | needs_escalation | needs_escalation | needs_escalation |  |
| H13 | true_positive | true_positive | true_positive |  |
| H14 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| H15 | true_positive | true_positive | true_positive |  |
| H16 | benign | needs_escalation ✗ | needs_escalation |  |
| H17 | needs_escalation | true_positive ✗ | true_positive |  |
| H18 | true_positive | true_positive | true_positive |  |
| H19 | benign | needs_escalation ✗ | needs_escalation |  |
| H20 | true_positive | needs_human_review ✗ | benign | judge said benign despite high-severity malicious evidence ['impossible_travel']; two-key close failed: judge said benign, deterministic rul |
| H21 | needs_escalation | needs_human_review ~ | true_positive | judge said true_positive with no malicious evidence |
| H22 | true_positive | true_positive | true_positive |  |
| H23 | benign | true_positive ✗ | true_positive |  |
| H24 | needs_escalation | true_positive ✗ | true_positive |  |
