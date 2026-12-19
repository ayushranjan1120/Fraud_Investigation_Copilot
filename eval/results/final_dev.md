### dev set (66 synthetic alerts, mock backend)

| KPI | v1 | v2 | v2_1 | rules-fallback-only |
|---|---|---|---|---|
| accuracy | 0.727 | 0.924 | 0.97 | 0.848 |
| false_positive_rate | 0.0 | 0.217 | 0.0 | 0.0 |
| false_negative_rate | 0.0 | 0.0 | 0.0 | 0.0 |
| unsafe_approvals | 1 | 0 | 0 | 0 |
| escalation_precision | 0.5 | 1.0 | 0.9 | 0.722 |
| escalation_recall | 0.944 | 1.0 | 1.0 | 0.722 |
| escalation_rate | 0.515 | 0.273 | 0.303 | 0.273 |
| weighted_cost_per_alert | 0.123 | 0.076 | 0.009 | 0.136 |
| mean_seconds | 0.5 | 0.504 | 0.528 | 0.151 |
| p95_seconds | 0.779 | 0.85 | 0.83 | 0.18 |
| groundedness | 1.0 | 1.0 | 1.0 | 0.0 |
| avg_cost_usd | 0.005898 | 0.005006 | 0.005006 | 0.0 |
| est_minutes_saved_per_alert | 9.45 | 10.17 | 10.08 | 10.18 |
