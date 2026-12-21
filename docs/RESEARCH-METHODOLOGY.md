# DHARMA TRACE — Research Methodology

Status: Methodology only. No models are trained or evaluated in Phase 1.

## Principles

- Use only synthetic data or lawfully available public intelligence for development.
- Keep observed facts, inferred relationships, hypotheses and assessments separate.
- Preserve provenance and confidence limitations in every finding.
- Require human review before any finding affects a report or decision.
- Never claim that a model identifies a criminal or proves guilt.

## Required research artifacts

- Problem statement and lawful purpose.
- Dataset description, source and licence.
- Feature and graph construction method.
- Model version, code version, hyperparameters and random seeds.
- Evaluation protocol and metrics.
- Calibration method and results.
- Error analysis and failure cases.
- Fairness and bias review where appropriate.
- Explainability method and examples.
- Limitations and prohibited uses.
- Human review requirements.

## Reproducibility

- Pin dependencies and record environment details.
- Store data and model artifacts with content hashes.
- Record random seeds and deterministic settings.
- Publish evaluation reports with the model version.
- Do not report metrics that were not computed from a documented evaluation.

## NLP and multimodal safety

- Treat extracted evidence text as untrusted data.
- Separate instructions from content.
- Validate model output before it is used.
- Preserve source references for every extracted claim.
- Test for prompt injection and hidden instructions in evidence.
