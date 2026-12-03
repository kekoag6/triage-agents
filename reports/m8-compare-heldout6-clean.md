# Run comparison

| metric | stub-rules-v1 (03T182420959557Z-h6-stub) | ollama:qwen3:14b (182426148474Z-h6-qwen14b) |
|---|---|---|
| strict_accuracy | 0.438 | 0.312 |
| routed_accuracy | 0.438 | 0.406 |
| escalation_recall | 0.778 | 0.333 |
| tp_recall | 0.545 | 0.818 |
| benign_recall | 0.083 | 0.083 |
| missed_malicious | 0 | 0 |
| human_review_rate | 0.688 | 0.438 |
| needs_human_review | 4 | 10 |
| evidence_recall | 0.375 | 0.392 |

## Where they differ

| alert | label | stub-rules-v1 (03T182420959557Z-h6-stub) | ollama:qwen3:14b (182426148474Z-h6-qwen14b) |
|---|---|---|---|
| W03 | needs_escalation | needs_escalation | needs_human_review |
| W05 | needs_escalation | needs_escalation | true_positive |
| W06 | needs_escalation | needs_escalation | true_positive |
| W14 | benign | needs_escalation | needs_human_review |
| W15 | benign | needs_escalation | needs_human_review |
| W16 | true_positive | needs_escalation | needs_human_review |
| W18 | true_positive | needs_escalation | needs_human_review |
| W19 | needs_escalation | needs_escalation | true_positive |
| W20 | needs_escalation | needs_escalation | needs_human_review |
| W21 | benign | needs_escalation | true_positive |
| W26 | true_positive | needs_escalation | true_positive |
| W27 | needs_escalation | needs_escalation | true_positive |
| W29 | benign | needs_human_review | needs_escalation |
| W30 | true_positive | needs_escalation | true_positive |
| W31 | needs_escalation | needs_escalation | needs_human_review |
| W32 | true_positive | needs_escalation | true_positive |
