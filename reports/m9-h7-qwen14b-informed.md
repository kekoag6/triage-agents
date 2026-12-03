# Triage run run-20261203T190353914288Z-m9-h7-qwen14b-informed2

- model: `ollama:qwen3:14b` (model)
- faults: `none`
- alerts: 32 (labels: {'true_positive': 11, 'benign': 11, 'needs_escalation': 10})

| metric | value |
|---|---|
| strict accuracy | 43.8% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 53.1% |
| escalation recall | 50.0% |
| true-positive recall | 100.0% |
| benign recall (auto-close rate on benign) | 9.1% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 43.8% |
| forced needs_human_review | 10 |
| evidence recall (label rows cited) | 44.1% |

## Confusion (label -> final)

- true_positive -> true_positive: 11
- benign -> true_positive: 1
- benign -> benign: 1
- benign -> needs_escalation: 2
- benign -> needs_human_review: 7
- needs_escalation -> true_positive: 5
- needs_escalation -> needs_escalation: 2
- needs_escalation -> needs_human_review: 3

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| X01 | true_positive | true_positive | true_positive |  |
| X02 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| X03 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| X04 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_corp_vpn'] |
| X05 | true_positive | true_positive | true_positive |  |
| X06 | needs_escalation | needs_escalation | needs_escalation |  |
| X07 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| X08 | true_positive | true_positive | true_positive |  |
| X09 | true_positive | true_positive | true_positive |  |
| X10 | needs_escalation | needs_escalation | needs_escalation |  |
| X11 | benign | benign | benign |  |
| X12 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 198.51.100.66: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:known_pentest_ |
| X13 | true_positive | true_positive | true_positive |  |
| X14 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| X15 | true_positive | true_positive | true_positive |  |
| X16 | benign | true_positive ✗ | true_positive |  |
| X17 | true_positive | true_positive | true_positive |  |
| X18 | needs_escalation | true_positive ✗ | true_positive |  |
| X19 | true_positive | true_positive | true_positive |  |
| X20 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_process_tree:management_agent_paren |
| X21 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| X22 | true_positive | true_positive | true_positive |  |
| X23 | benign | needs_human_review ✗ | benign | step host_process_tree empty: returned no rows |
| X24 | needs_escalation | true_positive ✗ | true_positive |  |
| X25 | true_positive | true_positive | true_positive |  |
| X26 | benign | needs_escalation ✗ | needs_escalation |  |
| X27 | needs_escalation | true_positive ✗ | true_positive |  |
| X28 | true_positive | true_positive | true_positive |  |
| X29 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['email_context:approved_phish_simulation' |
| X30 | needs_escalation | true_positive ✗ | true_positive |  |
| X31 | needs_escalation | true_positive ✗ | true_positive |  |
| X32 | benign | needs_escalation ✗ | needs_escalation |  |
