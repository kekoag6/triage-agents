# Triage run run-20261202T203516201887Z-m3-h2-stub-replay-postfix

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 27 (labels: {'true_positive': 10, 'benign': 9, 'needs_escalation': 8})

| metric | value |
|---|---|
| strict accuracy | 48.1% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 51.9% |
| escalation recall | 75.0% |
| true-positive recall | 70.0% |
| benign recall (auto-close rate on benign) | 11.1% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 63.0% |
| forced needs_human_review | 7 |
| evidence recall (label rows cited) | 48.1% |

## Confusion (label -> final)

- true_positive -> true_positive: 7
- true_positive -> needs_escalation: 3
- benign -> benign: 1
- benign -> needs_escalation: 2
- benign -> needs_human_review: 6
- needs_escalation -> true_positive: 2
- needs_escalation -> needs_escalation: 5
- needs_escalation -> needs_human_review: 1

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| K01 | true_positive | true_positive | true_positive |  |
| K02 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| K03 | needs_escalation | needs_escalation | needs_escalation |  |
| K04 | true_positive | true_positive | true_positive |  |
| K05 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_authorised_pentest'] |
| K06 | needs_escalation | true_positive ✗ | true_positive |  |
| K07 | true_positive | true_positive | true_positive |  |
| K08 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 203.0.113.60: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised_p |
| K09 | needs_escalation | true_positive ✗ | true_positive |  |
| K10 | benign | benign | benign |  |
| K11 | needs_escalation | needs_escalation | needs_escalation |  |
| K12 | true_positive | needs_escalation ✗ | needs_escalation |  |
| K13 | benign | needs_escalation ✗ | needs_escalation |  |
| K14 | true_positive | true_positive | true_positive |  |
| K15 | needs_escalation | needs_escalation | needs_escalation |  |
| K16 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['related_alerts:prior_benign_same_pattern |
| K17 | true_positive | true_positive | true_positive |  |
| K18 | true_positive | true_positive | true_positive |  |
| K19 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_corp_vpn'] |
| K20 | needs_escalation | needs_human_review ~ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_network:conn_to_known_cdn', 'ip_rep |
| K21 | needs_escalation | needs_escalation | needs_escalation |  |
| K22 | true_positive | needs_escalation ✗ | needs_escalation |  |
| K23 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['email_context:approved_phish_simulation' |
| K24 | true_positive | true_positive | true_positive |  |
| K25 | benign | needs_escalation ✗ | needs_escalation |  |
| K26 | true_positive | needs_escalation ✗ | needs_escalation |  |
| K27 | needs_escalation | needs_escalation | needs_escalation |  |
