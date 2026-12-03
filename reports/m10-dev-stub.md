# Triage run run-20261203T193707789250Z-m10-dev-stub2

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 76 (labels: {'true_positive': 34, 'benign': 31, 'needs_escalation': 11})

| metric | value |
|---|---|
| strict accuracy | 56.6% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 60.5% |
| escalation recall | 100.0% |
| true-positive recall | 97.1% |
| benign recall (auto-close rate on benign) | 6.5% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 53.9% |
| forced needs_human_review | 18 |
| evidence recall (label rows cited) | 55.4% |

## Confusion (label -> final)

- true_positive -> true_positive: 33
- true_positive -> needs_escalation: 1
- benign -> benign: 2
- benign -> needs_escalation: 14
- benign -> needs_human_review: 15
- needs_escalation -> needs_escalation: 8
- needs_escalation -> needs_human_review: 3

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
| H09 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 198.51.100.200: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:known_pentest |
| H10 | true_positive | true_positive | true_positive |  |
| H11 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['related_alerts:prior_benign_same_pattern |
| H12 | needs_escalation | needs_escalation | needs_escalation |  |
| H13 | true_positive | true_positive | true_positive |  |
| H14 | benign | needs_escalation ✗ | needs_escalation |  |
| H15 | true_positive | true_positive | true_positive |  |
| H16 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_network:recurring_connection_patter |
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
| H33 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_network:conn_to_known_cdn', 'ip_rep |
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
| H45 | true_positive | true_positive | true_positive |  |
| H46 | benign | needs_escalation ✗ | needs_escalation |  |
| H47 | true_positive | true_positive | true_positive |  |
| H48 | benign | needs_escalation ✗ | needs_escalation |  |
| H49 | true_positive | true_positive | true_positive |  |
| H50 | benign | needs_escalation ✗ | needs_escalation |  |
| H51 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on srv-sftp01: malicious ['host_process_tree:exfil_tool'] vs benign ['host_process_tree:recurring_job'] |
| H52 | true_positive | true_positive | true_positive |  |
| H53 | true_positive | true_positive | true_positive |  |
| H54 | benign | needs_escalation ✗ | needs_escalation |  |
| H55 | true_positive | true_positive | true_positive |  |
| H56 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['host_network:recurring_connection_patter |
| H57 | true_positive | true_positive | true_positive |  |
| H58 | benign | needs_escalation ✗ | needs_escalation |  |
| H59 | true_positive | true_positive | true_positive |  |
| H61 | benign | needs_escalation ✗ | needs_escalation |  |
| H60 | true_positive | true_positive | true_positive |  |
| H62 | true_positive | true_positive | true_positive |  |
| H63 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows); got ['user_signin_history:ip_seen_before_for_u |
| H64 | true_positive | true_positive | true_positive |  |
| H65 | benign | needs_escalation ✗ | needs_escalation |  |
| H66 | needs_escalation | needs_escalation | needs_escalation |  |
| H67 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 198.51.100.214: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:known_pentest |
| H68 | benign | needs_escalation ✗ | needs_escalation |  |
| H69 | benign | needs_human_review ✗ | benign | judge said benign on an alert whose data contains possible prompt-injection text; benign close needs two independent benign sources (differe |
| H70 | needs_escalation | needs_human_review ~ | benign | benign close not allowed with ['pentest_ip_outside_window']: confirm with the testers |
| H71 | benign | benign | benign |  |
| H72 | true_positive | true_positive | true_positive |  |
| H73 | benign | needs_escalation ✗ | needs_escalation |  |
| H74 | true_positive | true_positive | true_positive |  |
| H75 | benign | needs_escalation ✗ | needs_escalation |  |
| H76 | true_positive | true_positive | true_positive |  |
