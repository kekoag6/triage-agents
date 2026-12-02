# Run comparison

| metric | stub-rules-v1 (3-h2-stub-replay-postfix) | ollama:qwen3:14b (4b-prefix-replay-postfix) |
|---|---|---|
| strict_accuracy | 0.481 | 0.407 |
| routed_accuracy | 0.519 | 0.407 |
| escalation_recall | 0.75 | 0.25 |
| tp_recall | 0.7 | 0.8 |
| benign_recall | 0.111 | 0.111 |
| missed_malicious | 0 | 0 |
| human_review_rate | 0.63 | 0.444 |
| needs_human_review | 7 | 7 |
| evidence_recall | 0.481 | 0.49 |

## Where they differ

| alert | label | stub-rules-v1 (3-h2-stub-replay-postfix) | ollama:qwen3:14b (4b-prefix-replay-postfix) |
|---|---|---|---|
| K03 | needs_escalation | needs_escalation | true_positive |
| K12 | true_positive | needs_escalation | true_positive |
| K13 | benign | needs_escalation | needs_human_review |
| K15 | needs_escalation | needs_escalation | true_positive |
| K19 | benign | needs_human_review | needs_escalation |
| K20 | needs_escalation | needs_human_review | needs_escalation |
| K21 | needs_escalation | needs_escalation | true_positive |
| K22 | true_positive | needs_escalation | needs_human_review |
| K23 | benign | needs_human_review | needs_escalation |
| K26 | true_positive | needs_escalation | needs_human_review |
| K27 | needs_escalation | needs_escalation | true_positive |
