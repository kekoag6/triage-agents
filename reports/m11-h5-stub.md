# Triage run run-20261203T203458323703Z-bac2-h5

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `none`
- alerts: 30 (labels: {'true_positive': 11, 'benign': 10, 'needs_escalation': 9})

| metric | value |
|---|---|
| strict accuracy | 60.0% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 66.7% |
| escalation recall | 66.7% |
| true-positive recall | 100.0% |
| benign recall (auto-close rate on benign) | 30.0% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 40.0% |
| forced needs_human_review | 4 |
| evidence recall (label rows cited) | 45.2% |

## Confusion (label -> final)

- true_positive -> true_positive: 11
- benign -> true_positive: 1
- benign -> benign: 3
- benign -> needs_escalation: 4
- benign -> needs_human_review: 2
- needs_escalation -> true_positive: 3
- needs_escalation -> needs_escalation: 4
- needs_escalation -> needs_human_review: 2

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| V01 | true_positive | true_positive | true_positive |  |
| V02 | benign | benign | benign |  |
| V03 | needs_escalation | true_positive ✗ | true_positive |  |
| V04 | true_positive | true_positive | true_positive |  |
| V05 | benign | benign | benign |  |
| V06 | needs_escalation | needs_escalation | needs_escalation |  |
| V07 | true_positive | true_positive | true_positive |  |
| V08 | benign | needs_human_review ✗ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| V09 | true_positive | true_positive | true_positive |  |
| V10 | benign | true_positive ✗ | true_positive |  |
| V11 | needs_escalation | true_positive ✗ | true_positive |  |
| V12 | needs_escalation | true_positive ✗ | true_positive |  |
| V13 | true_positive | true_positive | true_positive |  |
| V14 | benign | needs_human_review ✗ | needs_escalation | conflicting high-severity evidence on srv-app01: malicious ['host_process_tree:lolbin_remote_payload', 'host_process_tree:exfil_tool'] vs be |
| V15 | true_positive | true_positive | true_positive |  |
| V16 | needs_escalation | needs_human_review ~ | true_positive | conflicting high-severity evidence on srv-app01: malicious ['host_process_tree:exfil_tool', 'host_process_tree:lolbin_remote_payload'] vs be |
| V17 | benign | needs_escalation ✗ | needs_escalation |  |
| V18 | benign | needs_escalation ✗ | needs_escalation |  |
| V19 | true_positive | true_positive | true_positive |  |
| V20 | true_positive | true_positive | true_positive |  |
| V21 | benign | benign | benign |  |
| V22 | needs_escalation | needs_human_review ~ | benign | benign close needs two independent benign sources (different steps, no shared evidence rows), or one verified allow-list fact with no unexpl |
| V23 | needs_escalation | needs_escalation | needs_escalation |  |
| V24 | needs_escalation | needs_escalation | needs_escalation |  |
| V25 | true_positive | true_positive | true_positive |  |
| V26 | benign | needs_escalation ✗ | needs_escalation |  |
| V27 | true_positive | true_positive | true_positive |  |
| V28 | needs_escalation | needs_escalation | needs_escalation |  |
| V29 | true_positive | true_positive | true_positive |  |
| V30 | benign | needs_escalation ✗ | needs_escalation |  |
