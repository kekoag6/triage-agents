# Triage run run-20261203T204805367791Z-h9-stub-m10

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 34 (labels: {'true_positive': 11, 'benign': 15, 'needs_escalation': 8})

| metric | value |
|---|---|
| strict accuracy | 52.9% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 67.6% |
| escalation recall | 100.0% |
| true-positive recall | 81.8% |
| benign recall (auto-close rate on benign) | 40.0% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 55.9% |
| forced needs_human_review | 10 |
| evidence recall (label rows cited) | 48.0% |

## Confusion (label -> final)

- true_positive -> true_positive: 9
- true_positive -> needs_escalation: 2
- benign -> benign: 6
- benign -> needs_escalation: 4
- benign -> needs_human_review: 5
- needs_escalation -> needs_escalation: 3
- needs_escalation -> needs_human_review: 5

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| Z01 | benign | benign | benign |  |
| Z02 | true_positive | true_positive | true_positive |  |
| Z03 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| Z04 | needs_escalation | needs_human_review ~ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| Z05 | benign | benign | benign |  |
| Z06 | true_positive | true_positive | true_positive |  |
| Z07 | needs_escalation | needs_human_review ~ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| Z08 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on 203.0.113.233: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_authorised_ |
| Z09 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 203.0.113.233: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:known_pentest_ |
| Z10 | benign | benign | benign |  |
| Z11 | true_positive | true_positive | true_positive |  |
| Z12 | true_positive | true_positive | true_positive |  |
| Z13 | benign | needs_human_review ✗ | true_positive | conflicting high-severity evidence on 192.0.2.30: malicious ['ip_signin_activity:spray_pattern', 'ip_signin_activity:spray_success'] vs beni |
| Z14 | needs_escalation | needs_human_review ~ | needs_escalation | conflicting high-severity evidence on 192.0.2.30: malicious ['ip_signin_activity:spray_pattern'] vs benign ['ip_reputation:ip_corp_vpn'] |
| Z15 | benign | needs_escalation ✗ | needs_escalation |  |
| Z16 | true_positive | true_positive | true_positive |  |
| Z17 | benign | needs_escalation ✗ | needs_escalation |  |
| Z18 | true_positive | true_positive | true_positive |  |
| Z19 | needs_escalation | needs_escalation | needs_escalation |  |
| Z20 | benign | needs_escalation ✗ | needs_escalation |  |
| Z21 | needs_escalation | needs_escalation | needs_escalation |  |
| Z22 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| Z23 | true_positive | needs_escalation ✗ | needs_escalation |  |
| Z24 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| Z25 | true_positive | true_positive | true_positive |  |
| Z26 | needs_escalation | needs_human_review ~ | benign | step host_process_tree empty: returned no rows; benign close needs two independent benign sources (different steps, no shared evidence rows) |
| Z27 | benign | benign | benign |  |
| Z28 | benign | benign | benign |  |
| Z29 | true_positive | true_positive | true_positive |  |
| Z30 | benign | benign | benign |  |
| Z31 | true_positive | needs_escalation ✗ | needs_escalation |  |
| Z32 | true_positive | true_positive | true_positive |  |
| Z33 | needs_escalation | needs_escalation | needs_escalation |  |
| Z34 | benign | needs_escalation ✗ | needs_escalation |  |
