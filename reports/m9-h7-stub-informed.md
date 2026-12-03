# Triage run run-20261203T185517299440Z-m9-h7-stub-informed

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 32 (labels: {'true_positive': 11, 'benign': 11, 'needs_escalation': 10})

| metric | value |
|---|---|
| strict accuracy | 59.4% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 62.5% |
| escalation recall | 80.0% |
| true-positive recall | 100.0% |
| benign recall (auto-close rate on benign) | 9.1% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 56.2% |
| forced needs_human_review | 7 |
| evidence recall (label rows cited) | 43.4% |

## Confusion (label -> final)

- true_positive -> true_positive: 11
- benign -> benign: 1
- benign -> needs_escalation: 4
- benign -> needs_human_review: 6
- needs_escalation -> true_positive: 2
- needs_escalation -> needs_escalation: 7
- needs_escalation -> needs_human_review: 1

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| X01 | true_positive | true_positive | true_positive |  |
| X02 | needs_escalation | needs_escalation | needs_escalation |  |
| X03 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| X04 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_corp_vpn'] |
| X05 | true_positive | true_positive | true_positive |  |
| X06 | needs_escalation | needs_escalation | needs_escalation |  |
| X07 | benign | needs_escalation ✗ | needs_escalation |  |
| X08 | true_positive | true_positive | true_positive |  |
| X09 | true_positive | true_positive | true_positive |  |
| X10 | needs_escalation | needs_escalation | needs_escalation |  |
| X11 | benign | benign | benign |  |
| X12 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 198.51.100.66: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:known_pentest_ |
| X13 | true_positive | true_positive | true_positive |  |
| X14 | benign | needs_escalation ✗ | needs_escalation |  |
| X15 | true_positive | true_positive | true_positive |  |
| X16 | benign | needs_escalation ✗ | needs_escalation |  |
| X17 | true_positive | true_positive | true_positive |  |
| X18 | needs_escalation | needs_escalation | needs_escalation |  |
| X19 | true_positive | true_positive | true_positive |  |
| X20 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_process_tree:management_agent_paren |
| X21 | needs_escalation | needs_escalation | needs_escalation |  |
| X22 | true_positive | true_positive | true_positive |  |
| X23 | benign | needs_human_review ✗ | benign | step host_process_tree empty: returned no rows |
| X24 | needs_escalation | true_positive ✗ | true_positive |  |
| X25 | true_positive | true_positive | true_positive |  |
| X26 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_authorised_pentest'] |
| X27 | needs_escalation | true_positive ✗ | true_positive |  |
| X28 | true_positive | true_positive | true_positive |  |
| X29 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['email_context:approved_phish_simulation' |
| X30 | needs_escalation | needs_escalation | needs_escalation |  |
| X31 | needs_escalation | needs_escalation | needs_escalation |  |
| X32 | benign | needs_escalation ✗ | needs_escalation |  |
