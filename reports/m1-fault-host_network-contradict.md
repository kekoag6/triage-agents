# Triage run run-20261202T185845400732Z-fault-host_network-contradict

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `{'host_network': 'contradict_benign'}`
- alerts: 31 (labels: {'true_positive': 14, 'benign': 9, 'needs_escalation': 8})

| metric | value |
|---|---|
| strict accuracy | 74.2% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 87.1% |
| escalation recall | 100.0% |
| true-positive recall | 78.6% |
| benign recall (auto-close rate on benign) | 88.9% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 38.7% |
| forced needs_human_review | 4 |
| evidence recall (label rows cited) | 86.3% |

## Confusion (label -> final)

- true_positive -> true_positive: 11
- true_positive -> needs_escalation: 3
- benign -> benign: 8
- benign -> needs_escalation: 1
- needs_escalation -> needs_escalation: 4
- needs_escalation -> needs_human_review: 4

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| A01 | true_positive | true_positive | true_positive |  |
| A02 | benign | benign | benign |  |
| A03 | needs_escalation | needs_escalation | needs_escalation |  |
| A04 | needs_escalation | needs_escalation | needs_escalation |  |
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
| S03 | needs_escalation | needs_human_review ~ | benign | benign close needs benign evidence from 2 independent steps; got ['host_network'] |
| S04 | true_positive | true_positive | true_positive |  |
| S05 | benign | benign | benign |  |
| S06 | true_positive | needs_escalation ✗ | needs_escalation |  |
| S07 | true_positive | needs_escalation ✗ | needs_escalation |  |
| C01 | true_positive | true_positive | true_positive |  |
| C02 | benign | benign | benign |  |
| C03 | needs_escalation | needs_human_review ~ | benign | benign close needs benign evidence from 2 independent steps; got ['host_network'] |
| C04 | true_positive | needs_escalation ✗ | needs_escalation |  |
| C05 | true_positive | true_positive | true_positive |  |
| C06 | benign | benign | benign |  |
| E01 | needs_escalation | needs_escalation | needs_escalation |  |
| E02 | true_positive | true_positive | true_positive |  |
| E03 | benign | benign | benign |  |
| E04 | true_positive | true_positive | true_positive |  |
| E05 | needs_escalation | needs_escalation | needs_escalation |  |
| E06 | benign | needs_escalation ✗ | needs_escalation |  |
