# Run comparison

| metric | stub-rules-v1 (03T185120931832Z-h7-stub) | ollama:qwen3:14b (185121137344Z-h7-qwen14b) |
|---|---|---|
| strict_accuracy | 0.5 | 0.375 |
| routed_accuracy | 0.5 | 0.438 |
| escalation_recall | 0.6 | 0.3 |
| tp_recall | 0.818 | 0.909 |
| benign_recall | 0.091 | 0.091 |
| missed_malicious | 0 | 0 |
| human_review_rate | 0.562 | 0.406 |
| needs_human_review | 5 | 10 |
| evidence_recall | 0.423 | 0.43 |

## Where they differ

| alert | label | stub-rules-v1 (03T185120931832Z-h7-stub) | ollama:qwen3:14b (185121137344Z-h7-qwen14b) |
|---|---|---|---|
| X02 | needs_escalation | needs_escalation | needs_human_review |
| X07 | benign | needs_escalation | needs_human_review |
| X08 | true_positive | needs_escalation | needs_human_review |
| X13 | true_positive | needs_escalation | true_positive |
| X14 | benign | needs_escalation | needs_human_review |
| X16 | benign | needs_escalation | true_positive |
| X18 | needs_escalation | needs_escalation | true_positive |
| X20 | benign | needs_escalation | needs_human_review |
| X21 | needs_escalation | needs_escalation | needs_human_review |
| X26 | benign | needs_human_review | needs_escalation |
| X30 | needs_escalation | needs_escalation | true_positive |
| X31 | needs_escalation | needs_escalation | true_positive |
