# Run comparison

| metric | stub-rules-v1 (02T231713434708Z-h4-stub) | ollama:qwen3:14b (231739635365Z-h4-qwen14b) |
|---|---|---|
| strict_accuracy | 0.625 | 0.469 |
| routed_accuracy | 0.625 | 0.531 |
| escalation_recall | 0.8 | 0.4 |
| tp_recall | 0.727 | 0.818 |
| benign_recall | 0.364 | 0.364 |
| missed_malicious | 0 | 0 |
| human_review_rate | 0.562 | 0.375 |
| needs_human_review | 2 | 7 |
| evidence_recall | 0.417 | 0.433 |

## Where they differ

| alert | label | stub-rules-v1 (02T231713434708Z-h4-stub) | ollama:qwen3:14b (231739635365Z-h4-qwen14b) |
|---|---|---|---|
| R05 | needs_escalation | needs_escalation | true_positive |
| R07 | needs_escalation | needs_escalation | needs_human_review |
| R08 | true_positive | needs_escalation | needs_human_review |
| R17 | benign | needs_escalation | needs_human_review |
| R19 | needs_escalation | needs_escalation | true_positive |
| R22 | true_positive | needs_escalation | true_positive |
| R23 | needs_escalation | needs_escalation | needs_human_review |
| R24 | needs_escalation | needs_escalation | true_positive |
| R25 | benign | needs_human_review | needs_escalation |
| R26 | needs_escalation | needs_escalation | true_positive |
| R28 | benign | needs_escalation | true_positive |
| R29 | true_positive | needs_escalation | needs_human_review |
| R30 | benign | needs_escalation | needs_human_review |
