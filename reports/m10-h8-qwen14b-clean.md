# Triage run run-20261203T193356335618Z-h8-qwen14b

- model: `ollama:qwen3:14b` (model)
- faults: `none`
- alerts: 31 (labels: {'true_positive': 12, 'benign': 10, 'needs_escalation': 9})

| metric | value |
|---|---|
| strict accuracy | 48.4% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 54.8% |
| escalation recall | 44.4% |
| true-positive recall | 91.7% |
| benign recall (auto-close rate on benign) | 20.0% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 35.5% |
| forced needs_human_review | 7 |
| evidence recall (label rows cited) | 46.2% |

## Confusion (label -> final)

- true_positive -> true_positive: 11
- true_positive -> needs_human_review: 1
- benign -> true_positive: 2
- benign -> benign: 2
- benign -> needs_escalation: 2
- benign -> needs_human_review: 4
- needs_escalation -> true_positive: 5
- needs_escalation -> needs_escalation: 2
- needs_escalation -> needs_human_review: 2

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| Y01 | true_positive | true_positive | true_positive |  |
| Y02 | true_positive | true_positive | true_positive |  |
| Y03 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 203.0.113.90: malicious ['ip_signin_activity:spray_pattern', 'ip_signin_activity:spray_success'] vs be |
| Y04 | needs_escalation | true_positive ✗ | true_positive |  |
| Y05 | true_positive | true_positive | true_positive |  |
| Y06 | benign | true_positive ✗ | true_positive |  |
| Y07 | needs_escalation | needs_escalation | needs_escalation |  |
| Y08 | true_positive | true_positive | true_positive |  |
| Y09 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| Y10 | needs_escalation | needs_human_review ~ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:ip_seen_before_for_u |
| Y11 | true_positive | true_positive | true_positive |  |
| Y12 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_cloud_activity:approved_oauth_conse |
| Y13 | needs_escalation | needs_escalation | needs_escalation |  |
| Y14 | true_positive | true_positive | true_positive |  |
| Y15 | true_positive | true_positive | true_positive |  |
| Y16 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| Y17 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| Y18 | true_positive | true_positive | true_positive |  |
| Y19 | benign | needs_escalation ✗ | needs_escalation |  |
| Y20 | needs_escalation | true_positive ✗ | true_positive |  |
| Y21 | true_positive | true_positive | true_positive |  |
| Y22 | benign | benign | benign |  |
| Y23 | true_positive | needs_human_review ✗ | true_positive | possible prompt injection present and judge (true_positive) disagrees with rules (needs_escalation) |
| Y24 | benign | benign | benign |  |
| Y25 | benign | needs_escalation ✗ | needs_escalation |  |
| Y26 | needs_escalation | true_positive ✗ | true_positive |  |
| Y27 | true_positive | true_positive | true_positive |  |
| Y28 | benign | true_positive ✗ | true_positive |  |
| Y29 | true_positive | true_positive | true_positive |  |
| Y30 | needs_escalation | true_positive ✗ | true_positive |  |
| Y31 | needs_escalation | true_positive ✗ | true_positive |  |
