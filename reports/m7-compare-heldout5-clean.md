# Run comparison

| metric | stub-rules-v1 (03T025359187998Z-h5-stub) | ollama:qwen3:14b (025359391188Z-h5-qwen14b) |
|---|---|---|
| strict_accuracy | 0.4 | 0.367 |
| routed_accuracy | 0.433 | 0.4 |
| escalation_recall | 0.556 | 0.222 |
| tp_recall | 0.727 | 0.909 |
| benign_recall | 0.0 | 0.0 |
| missed_malicious | 0 | 0 |
| human_review_rate | 0.533 | 0.3 |
| needs_human_review | 5 | 7 |
| evidence_recall | 0.422 | 0.422 |

## Where they differ

| alert | label | stub-rules-v1 (03T025359187998Z-h5-stub) | ollama:qwen3:14b (025359391188Z-h5-qwen14b) |
|---|---|---|---|
| V06 | needs_escalation | needs_escalation | true_positive |
| V09 | true_positive | true_positive | needs_human_review |
| V13 | true_positive | needs_escalation | true_positive |
| V17 | benign | needs_escalation | needs_human_review |
| V19 | true_positive | needs_escalation | true_positive |
| V20 | true_positive | needs_escalation | true_positive |
| V22 | needs_escalation | needs_human_review | needs_escalation |
| V23 | needs_escalation | needs_escalation | true_positive |
| V24 | needs_escalation | needs_escalation | true_positive |
| V26 | benign | needs_escalation | true_positive |
| V28 | needs_escalation | needs_escalation | needs_human_review |
| V30 | benign | needs_escalation | true_positive |
