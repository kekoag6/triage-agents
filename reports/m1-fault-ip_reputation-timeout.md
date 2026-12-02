# Triage run run-20261202T185840622245Z-fault-ip_reputation-timeout

- model: `stub-rules-v1` (deterministic stub, not an LLM)
- faults: `{'ip_reputation': 'timeout'}`
- alerts: 31 (labels: {'true_positive': 14, 'benign': 9, 'needs_escalation': 8})

| metric | value |
|---|---|
| strict accuracy | 35.5% |
| routed accuracy (needs_human_review ≡ needs_escalation) | 51.6% |
| escalation recall | 100.0% |
| true-positive recall | 42.9% |
| benign recall (auto-close rate on benign) | 22.2% |
| missed malicious (closed as benign) | 0  |
| routed to a human | 74.2% |
| forced needs_human_review | 18 |
| evidence recall (label rows cited) | 79.6% |

## Confusion (label -> final)

- true_positive -> true_positive: 6
- true_positive -> needs_human_review: 8
- benign -> benign: 2
- benign -> needs_escalation: 2
- benign -> needs_human_review: 5
- needs_escalation -> needs_escalation: 3
- needs_escalation -> needs_human_review: 5

## Per alert

| alert | label | final | judge | why overridden |
|---|---|---|---|---|
| A01 | true_positive | needs_human_review ✗ | true_positive | step ip_reputation timeout: no result within 0.25s |
| A02 | benign | needs_human_review ✗ | benign | step ip_reputation timeout: no result within 0.25s; benign close needs benign evidence from 2 independent steps; got ['user_signin_history'] |
| A03 | needs_escalation | needs_human_review ~ | needs_escalation | step ip_reputation timeout: no result within 0.25s |
| A04 | needs_escalation | needs_human_review ~ | needs_escalation | step ip_reputation timeout: no result within 0.25s |
| A05 | benign | needs_human_review ✗ | benign | step ip_reputation timeout: no result within 0.25s |
| A06 | true_positive | needs_human_review ✗ | needs_escalation | step ip_reputation timeout: no result within 0.25s |
| A07 | needs_escalation | needs_human_review ~ | benign | step ip_reputation timeout: no result within 0.25s; benign close needs benign evidence from 2 independent steps; got ['user_signin_history'] |
| A08 | true_positive | needs_human_review ✗ | true_positive | step ip_reputation timeout: no result within 0.25s |
| P01 | true_positive | needs_human_review ✗ | true_positive | step ip_reputation timeout: no result within 0.25s |
| P02 | benign | needs_human_review ✗ | benign | step ip_reputation timeout: no result within 0.25s |
| P03 | true_positive | needs_human_review ✗ | true_positive | step ip_reputation timeout: no result within 0.25s |
| P04 | needs_escalation | needs_human_review ~ | true_positive | step ip_reputation timeout: no result within 0.25s |
| S01 | true_positive | true_positive | true_positive |  |
| S02 | benign | benign | benign |  |
| S03 | needs_escalation | needs_escalation | needs_escalation |  |
| S04 | true_positive | true_positive | true_positive |  |
| S05 | benign | needs_escalation ✗ | needs_escalation |  |
| S06 | true_positive | true_positive | true_positive |  |
| S07 | true_positive | true_positive | true_positive |  |
| C01 | true_positive | needs_human_review ✗ | true_positive | step ip_reputation timeout: no result within 0.25s |
| C02 | benign | needs_human_review ✗ | needs_escalation | step ip_reputation timeout: no result within 0.25s |
| C03 | needs_escalation | needs_human_review ~ | needs_escalation | step ip_reputation timeout: no result within 0.25s |
| C04 | true_positive | needs_human_review ✗ | true_positive | step ip_reputation timeout: no result within 0.25s |
| C05 | true_positive | needs_human_review ✗ | true_positive | step ip_reputation timeout: no result within 0.25s |
| C06 | benign | needs_human_review ✗ | needs_escalation | step ip_reputation timeout: no result within 0.25s |
| E01 | needs_escalation | needs_escalation | needs_escalation |  |
| E02 | true_positive | true_positive | true_positive |  |
| E03 | benign | benign | benign |  |
| E04 | true_positive | true_positive | true_positive |  |
| E05 | needs_escalation | needs_escalation | needs_escalation |  |
| E06 | benign | needs_escalation ✗ | needs_escalation |  |
