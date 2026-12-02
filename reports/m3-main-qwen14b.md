# Triage run run-20261202T202733476016Z-m3-main-qwen14b-replay-postfix

- model: `ollama:qwen3:14b` (model)
- faults: `none`
- alerts: 31 (labels: {'true_positive': 14, 'benign': 9, 'needs_escalation': 8})

| metric | value |
|---|---|
| strict accuracy | 61.3% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 71.0% |
| escalation recall | 37.5% |
| true-positive recall | 100.0% |
| benign recall (auto-close rate on benign) | 55.6% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 19.4% |
| forced needs_human_review | 3 |
| evidence recall (label rows cited) | 86.3% |

## Confusion (label -> final)

- true_positive -> true_positive: 14
- benign -> true_positive: 1
- benign -> benign: 5
- benign -> needs_escalation: 3
- needs_escalation -> true_positive: 5
- needs_escalation -> needs_human_review: 3

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| A01 | true_positive | true_positive | true_positive |  |
| A02 | benign | benign | benign |  |
| A03 | needs_escalation | true_positive ✗ | true_positive |  |
| A04 | needs_escalation | true_positive ✗ | true_positive |  |
| A05 | benign | benign | benign |  |
| A06 | true_positive | true_positive | true_positive |  |
| A07 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 192.0.2.11: malicious ['ip_reputation:ip_ti_malicious'] vs benign ['ip_reputation:ip_corp_vpn'] |
| A08 | true_positive | true_positive | true_positive |  |
| P01 | true_positive | true_positive | true_positive |  |
| P02 | benign | benign | benign |  |
| P03 | true_positive | true_positive | true_positive |  |
| P04 | needs_escalation | needs_human_review ~ | true_positive | conflicting high-severity evidence on 192.0.2.10: malicious ['ip_signin_activity:spray_pattern', 'ip_signin_activity:spray_success'] vs beni |
| S01 | true_positive | true_positive | true_positive |  |
| S02 | benign | benign | benign |  |
| S03 | needs_escalation | true_positive ✗ | true_positive |  |
| S04 | true_positive | true_positive | true_positive |  |
| S05 | benign | needs_escalation ✗ | needs_escalation |  |
| S06 | true_positive | true_positive | true_positive |  |
| S07 | true_positive | true_positive | true_positive |  |
| C01 | true_positive | true_positive | true_positive |  |
| C02 | benign | needs_escalation ✗ | needs_escalation |  |
| C03 | needs_escalation | true_positive ✗ | true_positive |  |
| C04 | true_positive | true_positive | true_positive |  |
| C05 | true_positive | true_positive | true_positive |  |
| C06 | benign | needs_escalation ✗ | needs_escalation |  |
| E01 | needs_escalation | true_positive ✗ | true_positive |  |
| E02 | true_positive | true_positive | true_positive |  |
| E03 | benign | benign | benign |  |
| E04 | true_positive | true_positive | true_positive |  |
| E05 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| E06 | benign | true_positive ✗ | true_positive |  |
