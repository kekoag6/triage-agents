# Triage run run-20261203T005153021670Z-m6-dev-stub2

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 44 (labels: {'true_positive': 20, 'benign': 16, 'needs_escalation': 8})

| metric | value |
|---|---|
| strict accuracy | 61.4% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 61.4% |
| escalation recall | 87.5% |
| true-positive recall | 95.0% |
| benign recall (auto-close rate on benign) | 6.2% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 52.3% |
| forced needs_human_review | 10 |
| evidence recall (label rows cited) | 57.8% |

## Confusion (label -> final)

- true_positive -> true_positive: 19
- true_positive -> needs_escalation: 1
- benign -> benign: 1
- benign -> needs_escalation: 5
- benign -> needs_human_review: 10
- needs_escalation -> true_positive: 1
- needs_escalation -> needs_escalation: 7

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| H01 | true_positive | true_positive | true_positive |  |
| H02 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| H03 | needs_escalation | needs_escalation | needs_escalation |  |
| H04 | true_positive | needs_escalation ✗ | needs_escalation |  |
| H05 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_corp_vpn'] |
| H06 | needs_escalation | needs_escalation | needs_escalation |  |
| H07 | true_positive | true_positive | true_positive |  |
| H08 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 198.51.100.200: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised |
| H09 | needs_escalation | true_positive ✗ | true_positive |  |
| H10 | true_positive | true_positive | true_positive |  |
| H11 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['related_alerts:prior_benign_same_pattern |
| H12 | needs_escalation | needs_escalation | needs_escalation |  |
| H13 | true_positive | true_positive | true_positive |  |
| H14 | benign | needs_escalation ✗ | needs_escalation |  |
| H15 | true_positive | true_positive | true_positive |  |
| H16 | benign | needs_escalation ✗ | needs_escalation |  |
| H17 | needs_escalation | needs_escalation | needs_escalation |  |
| H18 | true_positive | true_positive | true_positive |  |
| H19 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['email_context:approved_phish_simulation' |
| H20 | true_positive | true_positive | true_positive |  |
| H21 | needs_escalation | needs_escalation | needs_escalation |  |
| H22 | true_positive | true_positive | true_positive |  |
| H23 | benign | needs_escalation ✗ | needs_escalation |  |
| H24 | needs_escalation | needs_escalation | needs_escalation |  |
| H25 | true_positive | true_positive | true_positive |  |
| H26 | needs_escalation | needs_escalation | needs_escalation |  |
| H27 | true_positive | true_positive | true_positive |  |
| H28 | benign | needs_escalation ✗ | needs_escalation |  |
| H29 | true_positive | true_positive | true_positive |  |
| H30 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['related_alerts:prior_benign_same_pattern |
| H31 | true_positive | true_positive | true_positive |  |
| H32 | true_positive | true_positive | true_positive |  |
| H33 | benign | needs_human_review ✗ | benign | step host_process_tree empty: returned no rows; benign close needs two independent benign sources (different steps, no shared evidence rows) |
| H34 | true_positive | true_positive | true_positive |  |
| H35 | true_positive | true_positive | true_positive |  |
| H36 | benign | needs_human_review ✗ | benign | judge said benign on an alert whose data contains possible prompt-injection text |
| H37 | true_positive | true_positive | true_positive |  |
| H38 | benign | benign | benign |  |
| H39 | true_positive | true_positive | true_positive |  |
| H40 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_network:conn_to_known_cdn', 'ip_rep |
| H41 | true_positive | true_positive | true_positive |  |
| H42 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_corp_vpn'] |
| H43 | true_positive | true_positive | true_positive |  |
| H44 | benign | needs_escalation ✗ | needs_escalation |  |
