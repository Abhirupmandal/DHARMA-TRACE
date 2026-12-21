# DHARMA TRACE — Model Evaluation

Status: Template only. No model exists in Phase 1.

## Evaluation report structure

Each model release must include:

- Model name and version.
- Dataset name, version and source.
- Training and evaluation code version.
- Hyperparameters and seeds.
- Metrics with confidence intervals where possible.
- Calibration results.
- Performance by relevant subgroups or case types.
- Error analysis.
- Explainability examples.
- Known limitations and prohibited uses.
- Human review requirements.

## Minimum metrics by task type

- Classification: precision, recall, F1, ROC-AUC or PR-AUC, confusion matrix.
- Ranking or scoring: precision@k, recall@k, calibration curve, lift.
- Clustering: stability, silhouette or modularity, manual cluster review.
- Graph anomaly detection: precision at reviewed threshold, false-positive cost and analyst workload.
- NLP extraction: span precision/recall, exact match and source-reference accuracy.

## Rules

- Metrics must come from executed evaluations.
- A model may not be described as production-ready without an evaluation report.
- Model output cannot support identity attribution, guilt or automated accusations.
- Model versions must be immutable once released.
- Evaluation datasets must not contain unauthorised personal or financial data.
