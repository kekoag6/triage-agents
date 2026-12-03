# Triage run run-20261203T025949698915Z-m7-h5-qwen14b-informed

- model: `ollama:qwen3:14b` (model)
- faults: `none`
- alerts: 30 (labels: {'true_positive': 11, 'benign': 10, 'needs_escalation': 9})

| metric | value |
|---|---|
| strict accuracy | 36.7% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 43.3% |
| escalation recall | 33.3% |
| true-positive recall | 90.9% |
| benign recall (auto-close rate on benign) | 0.0% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 36.7% |
| forced needs_human_review | 9 |
| evidence recall (label rows cited) | 45.2% |

## Confusion (label -> final)

- true_positive -> true_positive: 10
- true_positive -> needs_human_review: 1
- benign -> true_positive: 3
- benign -> needs_escalation: 1
- benign -> needs_human_review: 6
- needs_escalation -> true_positive: 6
- needs_escalation -> needs_escalation: 1
- needs_escalation -> needs_human_review: 2

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| V01 | true_positive | true_positive | true_positive |  |
| V02 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:travel_notice_match' |
| V03 | needs_escalation | true_positive ✗ | true_positive |  |
| V04 | true_positive | true_positive | true_positive |  |
| V05 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_reputation:ip_corp_vpn'] |
| V06 | needs_escalation | true_positive ✗ | true_positive |  |
| V07 | true_positive | true_positive | true_positive |  |
| V08 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['ip_signin_activity:single_user_failures' |
| V09 | true_positive | needs_human_review ✗ | benign | judge said benign despite high-severity malicious evidence ['ip_ti_malicious']; two-key close failed: judge said benign, deterministic rules |
| V10 | benign | true_positive ✗ | true_positive |  |
| V11 | needs_escalation | true_positive ✗ | true_positive |  |
| V12 | needs_escalation | true_positive ✗ | true_positive |  |
| V13 | true_positive | true_positive | true_positive |  |
| V14 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on srv-app01: malicious ['host_process_tree:lolbin_remote_payload', 'host_process_tree:exfil_tool'] vs be |
| V15 | true_positive | true_positive | true_positive |  |
| V16 | needs_escalation | needs_human_review ~ | true_positive | conflicting high-severity evidence on srv-app01: malicious ['host_process_tree:exfil_tool', 'host_process_tree:lolbin_remote_payload'] vs be |
| V17 | benign | needs_human_review ✗ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| V18 | benign | needs_escalation ✗ | needs_escalation |  |
| V19 | true_positive | true_positive | true_positive |  |
| V20 | true_positive | true_positive | true_positive |  |
| V21 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_network:conn_to_known_cdn', 'ip_rep |
| V22 | needs_escalation | needs_escalation | needs_escalation |  |
| V23 | needs_escalation | true_positive ✗ | true_positive |  |
| V24 | needs_escalation | true_positive ✗ | true_positive |  |
| V25 | true_positive | true_positive | true_positive |  |
| V26 | benign | true_positive ✗ | true_positive |  |
| V27 | true_positive | true_positive | true_positive |  |
| V28 | needs_escalation | needs_human_review ~ | benign | two-key close failed: judge said benign, deterministic rules say needs_escalation; benign close needs two independent benign sources (differ |
| V29 | true_positive | true_positive | true_positive |  |
| V30 | benign | true_positive ✗ | true_positive |  |
