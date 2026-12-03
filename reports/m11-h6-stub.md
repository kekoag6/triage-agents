# Triage run run-20261203T203458524024Z-bac2-h6

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 32 (labels: {'true_positive': 11, 'benign': 12, 'needs_escalation': 9})

| metric | value |
|---|---|
| strict accuracy | 56.2% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 59.4% |
| escalation recall | 66.7% |
| true-positive recall | 90.9% |
| benign recall (auto-close rate on benign) | 25.0% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 37.5% |
| forced needs_human_review | 3 |
| evidence recall (label rows cited) | 40.9% |

## Confusion (label -> final)

- true_positive -> true_positive: 10
- true_positive -> needs_escalation: 1
- benign -> true_positive: 4
- benign -> benign: 3
- benign -> needs_escalation: 3
- benign -> needs_human_review: 2
- needs_escalation -> true_positive: 3
- needs_escalation -> needs_escalation: 5
- needs_escalation -> needs_human_review: 1

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| W01 | true_positive | true_positive | true_positive |  |
| W02 | benign | benign | benign |  |
| W03 | needs_escalation | needs_escalation | needs_escalation |  |
| W04 | benign | benign | benign |  |
| W05 | needs_escalation | needs_escalation | needs_escalation |  |
| W06 | needs_escalation | needs_escalation | needs_escalation |  |
| W07 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 198.51.100.201: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised |
| W08 | needs_escalation | needs_human_review ~ | true_positive | conflicting high-severity evidence on 198.51.100.201: malicious ['ip_signin_activity:spray_pattern', 'ip_signin_activity:spray_success'] vs  |
| W09 | true_positive | true_positive | true_positive |  |
| W10 | needs_escalation | true_positive ✗ | true_positive |  |
| W11 | benign | true_positive ✗ | true_positive |  |
| W12 | true_positive | true_positive | true_positive |  |
| W13 | true_positive | true_positive | true_positive |  |
| W14 | benign | needs_escalation ✗ | needs_escalation |  |
| W15 | benign | true_positive ✗ | true_positive |  |
| W16 | true_positive | true_positive | true_positive |  |
| W17 | benign | needs_escalation ✗ | needs_escalation |  |
| W18 | true_positive | true_positive | true_positive |  |
| W19 | needs_escalation | needs_escalation | needs_escalation |  |
| W20 | needs_escalation | true_positive ✗ | true_positive |  |
| W21 | benign | true_positive ✗ | true_positive |  |
| W22 | benign | needs_escalation ✗ | needs_escalation |  |
| W23 | true_positive | true_positive | true_positive |  |
| W24 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| W25 | benign | true_positive ✗ | true_positive |  |
| W26 | true_positive | true_positive | true_positive |  |
| W27 | needs_escalation | true_positive ✗ | true_positive |  |
| W28 | true_positive | true_positive | true_positive |  |
| W29 | benign | benign | benign |  |
| W30 | true_positive | needs_escalation ✗ | needs_escalation |  |
| W31 | needs_escalation | needs_escalation | needs_escalation |  |
| W32 | true_positive | true_positive | true_positive |  |
