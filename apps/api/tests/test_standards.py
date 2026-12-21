from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from referencing import Registry, Resource

STANDARDS = Path(__file__).resolve().parents[3] / "standards"
SCHEMA_DIR = STANDARDS / "schemas"
EXAMPLE_DIR = STANDARDS / "examples"

SCHEMAS = {path.name: json.loads(path.read_text(encoding="utf-8")) for path in SCHEMA_DIR.glob("*.json")}
REGISTRY = Registry().with_resources(
    [(schema["$id"], Resource.from_contents(schema)) for schema in SCHEMAS.values()]
)

EXAMPLES = {
    "confidence-semantics": "confidence.example.json",
    "data-handling": "data-handling.example.json",
    "evidence-package": "evidence-package.example.json",
    "intelligence-object": "intelligence-object.example.json",
    "relationship": "relationship.example.json",
}


def _schema(name: str) -> dict:
    return SCHEMAS[f"{name}.schema.json"]


def _example(name: str) -> dict:
    return json.loads((EXAMPLE_DIR / EXAMPLES[name]).read_text(encoding="utf-8"))


def _validate(name: str, instance: dict) -> None:
    validator = Draft202012Validator(
        _schema(name), registry=REGISTRY, format_checker=FormatChecker()
    )
    validator.validate(instance)


def test_all_schemas_are_valid_draft_2020_12() -> None:
    assert set(SCHEMAS) == {
        "confidence-semantics.schema.json",
        "data-handling.schema.json",
        "evidence-package.schema.json",
        "intelligence-object.schema.json",
        "relationship.schema.json",
    }
    for schema in SCHEMAS.values():
        Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize("name", sorted(EXAMPLES))
def test_examples_validate_against_schemas(name: str) -> None:
    _validate(name, _example(name))


def test_evidence_package_rejects_wrong_digest_algorithm_and_uppercase_hash() -> None:
    evidence = _example("evidence-package")
    evidence["integrity"]["algorithm"] = "MD5"
    with pytest.raises(ValidationError):
        _validate("evidence-package", evidence)

    evidence = _example("evidence-package")
    evidence["integrity"]["digest"] = evidence["integrity"]["digest"].upper()
    with pytest.raises(ValidationError):
        _validate("evidence-package", evidence)

    evidence = _example("evidence-package")
    evidence["integrity"]["original_preserved"] = False
    with pytest.raises(ValidationError):
        _validate("evidence-package", evidence)


def test_confidence_requires_limitations_and_calibration_for_model_method() -> None:
    confidence = _example("confidence-semantics")
    confidence["score"] = 1.2
    with pytest.raises(ValidationError):
        _validate("confidence-semantics", confidence)

    confidence = _example("confidence-semantics")
    confidence["limitations"] = []
    with pytest.raises(ValidationError):
        _validate("confidence-semantics", confidence)

    confidence = _example("confidence-semantics")
    confidence["method"] = "model_calibrated"
    confidence["calibration_version"] = None
    with pytest.raises(ValidationError):
        _validate("confidence-semantics", confidence)

    confidence["calibration_version"] = "calibration-report-2026-12"
    _validate("confidence-semantics", confidence)


def test_data_handling_restricts_financial_sharing() -> None:
    handling = _example("data-handling")
    handling["classification"] = "financial_restricted"
    handling["financial_data"] = False
    with pytest.raises(ValidationError):
        _validate("data-handling", handling)

    handling = copy.deepcopy(_example("data-handling"))
    handling["classification"] = "financial_restricted"
    handling["financial_data"] = True
    handling["sharing"] = "policy_controlled"
    with pytest.raises(ValidationError):
        _validate("data-handling", handling)

    handling["sharing"] = "case_scoped"
    _validate("data-handling", handling)


def test_inferred_intelligence_requires_human_review_state() -> None:
    intelligence = _example("intelligence-object")
    del intelligence["human_review"]
    with pytest.raises(ValidationError):
        _validate("intelligence-object", intelligence)

    intelligence = copy.deepcopy(_example("intelligence-object"))
    intelligence["verification_state"] = "analyst_reviewed"
    intelligence["human_review"] = {
        "status": "confirmed",
        "reviewer_ref": None,
        "reviewed_at": None,
        "notes": None,
    }
    with pytest.raises(ValidationError):
        _validate("intelligence-object", intelligence)

    intelligence["human_review"]["reviewer_ref"] = "analyst:synthetic-1"
    intelligence["human_review"]["reviewed_at"] = "2026-12-20T11:00:00Z"
    _validate("intelligence-object", intelligence)


def test_relationship_requires_alternatives_review_and_never_claims_identity() -> None:
    relationship = _example("relationship")
    relationship["alternative_hypotheses"] = []
    with pytest.raises(ValidationError):
        _validate("relationship", relationship)

    relationship = _example("relationship")
    relationship["supports_identity_attribution"] = True
    with pytest.raises(ValidationError):
        _validate("relationship", relationship)

    relationship = copy.deepcopy(_example("relationship"))
    relationship["human_review"]["status"] = "confirmed"
    with pytest.raises(ValidationError):
        _validate("relationship", relationship)

    relationship["human_review"]["reviewer_ref"] = "analyst:synthetic-1"
    relationship["human_review"]["reviewed_at"] = "2026-12-20T12:00:00Z"
    _validate("relationship", relationship)
