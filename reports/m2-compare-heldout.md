# Run comparison

| metric | stub-rules-v1 (4305321021Z-heldout-stub) | ollama:qwen3:14b (1382488Z-heldout-qwen14b) |
|---|---|---|
| strict_accuracy | 0.375 | 0.333 |
| routed_accuracy | 0.375 | 0.417 |
| escalation_recall | 0.857 | 0.429 |
| tp_recall | 0.333 | 0.778 |
| benign_recall | 0.0 | 0.0 |
| missed_malicious | 0 | 0 |
| human_review_rate | 0.792 | 0.375 |
| needs_human_review | 2 | 6 |
| evidence_recall | 0.324 | 0.365 |

## Where they differ

| alert | label | stub-rules-v1 (4305321021Z-heldout-stub) | ollama:qwen3:14b (1382488Z-heldout-qwen14b) |
|---|---|---|---|
| H01 | true_positive | needs_escalation | true_positive |
| H02 | benign | needs_escalation | true_positive |
| H03 | needs_escalation | needs_escalation | true_positive |
| H04 | true_positive | needs_escalation | needs_human_review |
| H05 | benign | needs_human_review | needs_escalation |
| H06 | needs_escalation | needs_escalation | needs_human_review |
| H14 | benign | needs_escalation | needs_human_review |
| H15 | true_positive | needs_escalation | true_positive |
| H17 | needs_escalation | needs_escalation | true_positive |
| H18 | true_positive | needs_escalation | true_positive |
| H19 | benign | needs_escalation | true_positive |
| H20 | true_positive | needs_escalation | needs_human_review |
| H21 | needs_escalation | needs_escalation | needs_human_review |
| H22 | true_positive | needs_escalation | true_positive |
| H23 | benign | needs_escalation | true_positive |
| H24 | needs_escalation | needs_escalation | true_positive |
