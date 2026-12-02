# Triage run run-20261202T214806413615Z-h3-qwen14b

- model: `ollama:qwen3:14b` (model)
- faults: `none`
- alerts: 29 (labels: {'true_positive': 11, 'benign': 9, 'needs_escalation': 9})

| metric | value |
|---|---|
| strict accuracy | 34.5% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 55.2% |
| escalation recall | 77.8% |
| true-positive recall | 72.7% |
| benign recall (auto-close rate on benign) | 11.1% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 58.6% |
| forced needs_human_review | 13 |
| evidence recall (label rows cited) | 39.1% |

## Confusion (label -> final)

- true_positive -> true_positive: 8
- true_positive -> needs_escalation: 2
- true_positive -> needs_human_review: 1
- benign -> true_positive: 1
- benign -> benign: 1
- benign -> needs_escalation: 1
- benign -> needs_human_review: 6
- needs_escalation -> true_positive: 2
- needs_escalation -> needs_escalation: 1
- needs_escalation -> needs_human_review: 6

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| Q01 | true_positive | true_positive | true_positive |  |
| Q02 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| Q03 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| Q04 | true_positive | true_positive | true_positive |  |
| Q05 | benign | benign | benign |  |
| Q06 | needs_escalation | needs_human_review ~ | true_positive | judge said true_positive with no malicious evidence |
| Q07 | true_positive | needs_escalation ✗ | needs_escalation |  |
| Q08 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 198.51.100.236: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised |
| Q09 | needs_escalation | true_positive ✗ | true_positive |  |
| Q10 | true_positive | true_positive | true_positive |  |
| Q11 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 198.51.100.236: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised |
| Q12 | true_positive | needs_escalation ✗ | needs_escalation |  |
| Q13 | benign | needs_escalation ✗ | needs_escalation |  |
| Q14 | needs_escalation | needs_human_review ~ | true_positive | judge said true_positive with no malicious evidence |
| Q15 | true_positive | needs_human_review ✗ | true_positive | judge said true_positive with no malicious evidence |
| Q16 | benign | needs_human_review ✗ | benign | step host_network empty: returned no rows; two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close n |
| Q17 | needs_escalation | needs_escalation | needs_escalation |  |
| Q18 | true_positive | true_positive | true_positive |  |
| Q19 | benign | needs_human_review ✗ | needs_escalation | step host_process_tree empty: returned no rows; judge confidence 0.50 is below 0.6 |
| Q20 | needs_escalation | true_positive ✗ | true_positive |  |
| Q21 | true_positive | true_positive | true_positive |  |
| Q22 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_authorised_pentest'] |
| Q23 | needs_escalation | needs_human_review ~ | true_positive | step host_process_tree empty: returned no rows |
| Q24 | true_positive | true_positive | true_positive |  |
| Q25 | benign | true_positive ✗ | true_positive |  |
| Q26 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| Q27 | true_positive | true_positive | true_positive |  |
| Q28 | true_positive | true_positive | true_positive |  |
| Q29 | needs_escalation | needs_human_review ~ | true_positive | judge said true_positive with no malicious evidence |
