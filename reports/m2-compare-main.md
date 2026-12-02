# Run comparison

| metric | stub-rules-v1 (T201227486421Z-main-stub) | ollama:qwen3:14b (4424425874Z-main-qwen14b) |
|---|---|---|
| strict_accuracy | 0.871 | 0.613 |
| routed_accuracy | 0.935 | 0.71 |
| escalation_recall | 1.0 | 0.375 |
| tp_recall | 1.0 | 1.0 |
| benign_recall | 0.778 | 0.556 |
| missed_malicious | 0 | 0 |
| human_review_rate | 0.323 | 0.194 |
| needs_human_review | 2 | 3 |
| evidence_recall | 0.863 | 0.863 |

## Where they differ

| alert | label | stub-rules-v1 (T201227486421Z-main-stub) | ollama:qwen3:14b (4424425874Z-main-qwen14b) |
|---|---|---|---|
| A03 | needs_escalation | needs_escalation | true_positive |
| A04 | needs_escalation | needs_escalation | true_positive |
| S03 | needs_escalation | needs_escalation | true_positive |
| C02 | benign | benign | needs_escalation |
| C03 | needs_escalation | needs_escalation | true_positive |
| C06 | benign | benign | needs_escalation |
| E01 | needs_escalation | needs_escalation | true_positive |
| E05 | needs_escalation | needs_escalation | needs_human_review |
| E06 | benign | needs_escalation | true_positive |
