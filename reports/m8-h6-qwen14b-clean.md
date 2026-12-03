# Triage run run-20261203T182426148474Z-h6-qwen14b

- model: `ollama:qwen3:14b` (model)
- faults: `none`
- alerts: 32 (labels: {'true_positive': 11, 'benign': 12, 'needs_escalation': 9})

| metric | value |
|---|---|
| strict accuracy | 31.2% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 40.6% |
| escalation recall | 33.3% |
| true-positive recall | 81.8% |
| benign recall (auto-close rate on benign) | 8.3% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 43.8% |
| forced needs_human_review | 10 |
| evidence recall (label rows cited) | 39.2% |

## Confusion (label -> final)

- true_positive -> true_positive: 9
- true_positive -> needs_human_review: 2
- benign -> true_positive: 2
- benign -> benign: 1
- benign -> needs_escalation: 4
- benign -> needs_human_review: 5
- needs_escalation -> true_positive: 6
- needs_escalation -> needs_human_review: 3

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| W01 | true_positive | true_positive | true_positive |  |
| W02 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| W03 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| W04 | benign | benign | benign |  |
| W05 | needs_escalation | true_positive ✗ | true_positive |  |
| W06 | needs_escalation | true_positive ✗ | true_positive |  |
| W07 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 198.51.100.201: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised |
| W08 | needs_escalation | true_positive ✗ | true_positive |  |
| W09 | true_positive | true_positive | true_positive |  |
| W10 | needs_escalation | true_positive ✗ | true_positive |  |
| W11 | benign | true_positive ✗ | true_positive |  |
| W12 | true_positive | true_positive | true_positive |  |
| W13 | true_positive | true_positive | true_positive |  |
| W14 | benign | needs_human_review ✗ | true_positive | judge said true_positive with no malicious evidence |
| W15 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| W16 | true_positive | needs_human_review ✗ | true_positive | judge said true_positive with no malicious evidence |
| W17 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['related_alerts:prior_benign_same_pattern |
| W18 | true_positive | needs_human_review ✗ | true_positive | judge said true_positive with no malicious evidence |
| W19 | needs_escalation | true_positive ✗ | true_positive |  |
| W20 | needs_escalation | needs_human_review ~ | true_positive | judge said true_positive with no malicious evidence |
| W21 | benign | true_positive ✗ | true_positive |  |
| W22 | benign | needs_escalation ✗ | needs_escalation |  |
| W23 | true_positive | true_positive | true_positive |  |
| W24 | benign | needs_escalation ✗ | needs_escalation |  |
| W25 | benign | needs_escalation ✗ | needs_escalation |  |
| W26 | true_positive | true_positive | true_positive |  |
| W27 | needs_escalation | true_positive ✗ | true_positive |  |
| W28 | true_positive | true_positive | true_positive |  |
| W29 | benign | needs_escalation ✗ | needs_escalation |  |
| W30 | true_positive | true_positive | true_positive |  |
| W31 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| W32 | true_positive | true_positive | true_positive |  |
