# Run comparison

| metric | stub-rules-v1 (02T214806232759Z-h3-stub) | ollama:qwen3:14b (214806413615Z-h3-qwen14b) |
|---|---|---|
| strict_accuracy | 0.379 | 0.345 |
| routed_accuracy | 0.448 | 0.552 |
| escalation_recall | 0.889 | 0.778 |
| tp_recall | 0.364 | 0.727 |
| benign_recall | 0.111 | 0.111 |
| missed_malicious | 0 | 0 |
| human_review_rate | 0.793 | 0.586 |
| needs_human_review | 7 | 13 |
| evidence_recall | 0.384 | 0.391 |

## Where they differ

| alert | label | stub-rules-v1 (02T214806232759Z-h3-stub) | ollama:qwen3:14b (214806413615Z-h3-qwen14b) |
|---|---|---|---|
| Q01 | true_positive | needs_escalation | true_positive |
| Q03 | needs_escalation | needs_escalation | needs_human_review |
| Q04 | true_positive | needs_escalation | true_positive |
| Q06 | needs_escalation | needs_escalation | needs_human_review |
| Q14 | needs_escalation | needs_escalation | needs_human_review |
| Q15 | true_positive | needs_escalation | needs_human_review |
| Q20 | needs_escalation | needs_escalation | true_positive |
| Q24 | true_positive | needs_escalation | true_positive |
| Q25 | benign | needs_escalation | true_positive |
| Q26 | benign | needs_escalation | needs_human_review |
| Q27 | true_positive | needs_escalation | true_positive |
| Q29 | needs_escalation | needs_escalation | needs_human_review |
