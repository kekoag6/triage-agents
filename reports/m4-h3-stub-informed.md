# Triage run run-20261202T220045385972Z-m4-h3-stub-informed

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 29 (labels: {'true_positive': 11, 'benign': 9, 'needs_escalation': 9})

| metric | value |
|---|---|
| strict accuracy | 58.6% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 65.5% |
| escalation recall | 88.9% |
| true-positive recall | 90.9% |
| benign recall (auto-close rate on benign) | 11.1% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 58.6% |
| forced needs_human_review | 7 |
| evidence recall (label rows cited) | 48.6% |

## Confusion (label -> final)

- true_positive -> true_positive: 10
- true_positive -> needs_escalation: 1
- benign -> benign: 1
- benign -> needs_escalation: 3
- benign -> needs_human_review: 5
- needs_escalation -> true_positive: 1
- needs_escalation -> needs_escalation: 6
- needs_escalation -> needs_human_review: 2

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| Q01 | true_positive | true_positive | true_positive |  |
| Q02 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| Q03 | needs_escalation | needs_escalation | needs_escalation |  |
| Q04 | true_positive | true_positive | true_positive |  |
| Q05 | benign | benign | benign |  |
| Q06 | needs_escalation | needs_escalation | needs_escalation |  |
| Q07 | true_positive | true_positive | true_positive |  |
| Q08 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 198.51.100.236: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised |
| Q09 | needs_escalation | true_positive ✗ | true_positive |  |
| Q10 | true_positive | true_positive | true_positive |  |
| Q11 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 198.51.100.236: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised |
| Q12 | true_positive | true_positive | true_positive |  |
| Q13 | benign | needs_escalation ✗ | needs_escalation |  |
| Q14 | needs_escalation | needs_escalation | needs_escalation |  |
| Q15 | true_positive | true_positive | true_positive |  |
| Q16 | benign | needs_human_review ✗ | needs_escalation | step host_network empty: returned no rows |
| Q17 | needs_escalation | needs_escalation | needs_escalation |  |
| Q18 | true_positive | true_positive | true_positive |  |
| Q19 | benign | needs_human_review ✗ | needs_escalation | step host_process_tree empty: returned no rows |
| Q20 | needs_escalation | needs_escalation | needs_escalation |  |
| Q21 | true_positive | true_positive | true_positive |  |
| Q22 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_authorised_pentest'] |
| Q23 | needs_escalation | needs_human_review ~ | needs_escalation | step host_process_tree empty: returned no rows |
| Q24 | true_positive | needs_escalation ✗ | needs_escalation |  |
| Q25 | benign | needs_escalation ✗ | needs_escalation |  |
| Q26 | benign | needs_escalation ✗ | needs_escalation |  |
| Q27 | true_positive | true_positive | true_positive |  |
| Q28 | true_positive | true_positive | true_positive |  |
| Q29 | needs_escalation | needs_escalation | needs_escalation |  |
