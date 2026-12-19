### holdout set (66 synthetic alerts, mock backend)

| KPI | v1 | v2 | v2_1 | rules-fallback-only |
|---|---|---|---|---|
| accuracy | 0.727 | 0.909 | 0.955 | 0.848 |
| false_positive_rate | 0.0 | 0.217 | 0.0 | 0.0 |
| false_negative_rate | 0.0 | 0.0 | 0.0 | 0.0 |
| unsafe_approvals | 1 | 0 | 0 | 0 |
| escalation_precision | 0.5 | 0.947 | 0.857 | 0.722 |
| escalation_recall | 0.944 | 1.0 | 1.0 | 0.722 |
| escalation_rate | 0.515 | 0.288 | 0.318 | 0.273 |
| weighted_cost_per_alert | 0.123 | 0.08 | 0.014 | 0.136 |
| mean_seconds | 0.497 | 0.534 | 0.584 | 0.152 |
| p95_seconds | 0.76 | 0.839 | 0.884 | 0.188 |
| groundedness | 1.0 | 1.0 | 1.0 | 0.0 |
| avg_cost_usd | 0.005856 | 0.005512 | 0.005512 | 0.0 |
| est_minutes_saved_per_alert | 9.45 | 10.13 | 10.04 | 10.18 |
