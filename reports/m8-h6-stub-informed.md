# Triage run run-20261203T183630022948Z-m8-h6-stub-informed3

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 32 (labels: {'true_positive': 11, 'benign': 12, 'needs_escalation': 9})

| metric | value |
|---|---|
| strict accuracy | 56.2% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 56.2% |
| escalation recall | 77.8% |
| true-positive recall | 90.9% |
| benign recall (auto-close rate on benign) | 8.3% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 56.2% |
| forced needs_human_review | 6 |
| evidence recall (label rows cited) | 39.7% |

## Confusion (label -> final)

- true_positive -> true_positive: 10
- true_positive -> needs_escalation: 1
- benign -> true_positive: 1
- benign -> benign: 1
- benign -> needs_escalation: 4
- benign -> needs_human_review: 6
- needs_escalation -> true_positive: 2
- needs_escalation -> needs_escalation: 7

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| W01 | true_positive | true_positive | true_positive |  |
| W02 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| W03 | needs_escalation | needs_escalation | needs_escalation |  |
| W04 | benign | benign | benign |  |
| W05 | needs_escalation | needs_escalation | needs_escalation |  |
| W06 | needs_escalation | needs_escalation | needs_escalation |  |
| W07 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 198.51.100.201: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised |
| W08 | needs_escalation | true_positive ✗ | true_positive |  |
| W09 | true_positive | true_positive | true_positive |  |
| W10 | needs_escalation | true_positive ✗ | true_positive |  |
| W11 | benign | true_positive ✗ | true_positive |  |
| W12 | true_positive | true_positive | true_positive |  |
| W13 | true_positive | true_positive | true_positive |  |
| W14 | benign | needs_escalation ✗ | needs_escalation |  |
| W15 | benign | needs_escalation ✗ | needs_escalation |  |
| W16 | true_positive | true_positive | true_positive |  |
| W17 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['related_alerts:prior_benign_same_pattern |
| W18 | true_positive | true_positive | true_positive |  |
| W19 | needs_escalation | needs_escalation | needs_escalation |  |
| W20 | needs_escalation | needs_escalation | needs_escalation |  |
| W21 | benign | needs_escalation ✗ | needs_escalation |  |
| W22 | benign | needs_escalation ✗ | needs_escalation |  |
| W23 | true_positive | true_positive | true_positive |  |
| W24 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_network:recurring_connection_patter |
| W25 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_network:recurring_connection_patter |
| W26 | true_positive | true_positive | true_positive |  |
| W27 | needs_escalation | needs_escalation | needs_escalation |  |
| W28 | true_positive | true_positive | true_positive |  |
| W29 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['email_context:approved_phish_simulation' |
| W30 | true_positive | needs_escalation ✗ | needs_escalation |  |
| W31 | needs_escalation | needs_escalation | needs_escalation |  |
| W32 | true_positive | true_positive | true_positive |  |
