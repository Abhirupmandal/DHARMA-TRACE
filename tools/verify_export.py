#!/usr/bin/env python3
"""Verify a DHARMA TRACE controlled evidence export package offline.

This tool uses only the Python standard library and never contacts the server.
It checks the package against itself: original bytes against the recorded
SHA-256 digest, package hash, signature (when the signing key is supplied) and
the full custody hash chain, including the exported event.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import sys
import zipfile
from pathlib import Path
from typing import Any

EXPORT_VERSION = 1
MANIFEST_NAME = "manifest.json"
ORIGINAL_NAME = "original.bin"
SIGNING_KEY_ID = "export-hmac-sha256-v1"
SIGNATURE_CONTEXT = b"dharma-trace:export-package:v1:"
GENESIS_HASH = "0" * 64


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_package_hash(manifest: dict[str, Any]) -> str:
    payload = {
        key: value
        for key, value in manifest.items()
        if key not in {"package_hash", "signature"}
    }
    return _sha256_hex(_canonical(payload).encode("utf-8"))


def compute_signature(key: bytes, package_hash: str) -> str:
    return hmac.new(
        key,
        SIGNATURE_CONTEXT + package_hash.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def compute_custody_event_hash(event: dict[str, Any]) -> str:
    payload = {
        "tenant_id": event["tenant_id"],
        "evidence_id": event["evidence_id"],
        "sequence": event["sequence"],
        "occurred_at": event["occurred_at"],
        "event_type": event["event_type"],
        "actor_user_id": event["actor_user_id"],
        "details": event["details"],
        "prev_hash": event["prev_hash"],
    }
    return hashlib.sha256(
        (event["prev_hash"] + "\n" + _canonical(payload)).encode("utf-8")
    ).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        char in "0123456789abcdef" for char in value
    )


def _manifest_has_required_fields(manifest: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    required = {
        "version",
        "package_id",
        "exported_at",
        "exported_by_user_id",
        "tenant_id",
        "confirmation_method",
        "signing_key_id",
        "evidence",
        "original",
        "custody_head",
        "custody_events",
        "package_hash",
        "signature",
    }
    missing = sorted(key for key in required if key not in manifest)
    if missing:
        problems.append(f"missing fields: {', '.join(missing)}")
        return problems
    if manifest.get("version") != EXPORT_VERSION:
        problems.append("unsupported manifest version")
    if manifest.get("signing_key_id") != SIGNING_KEY_ID:
        problems.append("unknown signing key id")
    if not _is_hex64(manifest.get("package_hash")):
        problems.append("package_hash is not a SHA-256 hex digest")
    if not _is_hex64(manifest.get("signature")):
        problems.append("signature is not a hex digest")
    evidence = manifest.get("evidence")
    if not isinstance(evidence, dict):
        problems.append("evidence is not an object")
    else:
        for field in ("id", "sha256_digest", "size_bytes"):
            if field not in evidence:
                problems.append(f"evidence.{field} is missing")
        if "sha256_digest" in evidence and not _is_hex64(evidence["sha256_digest"]):
            problems.append("evidence.sha256_digest is not a SHA-256 hex digest")
    original = manifest.get("original")
    if not isinstance(original, dict):
        problems.append("original is not an object")
    else:
        if original.get("path") != ORIGINAL_NAME:
            problems.append("original.path is not original.bin")
        if not _is_hex64(original.get("sha256")):
            problems.append("original.sha256 is not a SHA-256 hex digest")
    head = manifest.get("custody_head")
    if not isinstance(head, dict):
        problems.append("custody_head is not an object")
    elif not _is_hex64(head.get("hash")):
        problems.append("custody_head.hash is not a SHA-256 hex digest")
    events = manifest.get("custody_events")
    if not isinstance(events, list) or not events:
        problems.append("custody_events is not a non-empty list")
    return problems


def _verify_custody(manifest: dict[str, Any]) -> list[dict[str, str]]:
    """Recompute the custody chain and return integrity issues."""

    problems: list[dict[str, str]] = []
    events = manifest["custody_events"]
    tenant_id = manifest.get("tenant_id")
    evidence_id = manifest["evidence"]["id"]
    previous_hash = GENESIS_HASH
    expected_sequence = 1
    for index, event in enumerate(events, start=1):
        if not isinstance(event, dict):
            problems.append({"code": "custody_chain_invalid", "detail": f"event {index} is not an object"})
            return problems
        required = (
            "tenant_id",
            "evidence_id",
            "sequence",
            "event_type",
            "actor_user_id",
            "occurred_at",
            "details",
            "prev_hash",
            "event_hash",
        )
        if any(field not in event for field in required):
            problems.append(
                {"code": "custody_chain_invalid", "detail": f"event {index} is missing fields"}
            )
            return problems
        if event["sequence"] != expected_sequence:
            problems.append(
                {
                    "code": "custody_chain_invalid",
                    "detail": f"event sequence {event['sequence']} is out of order",
                }
            )
            return problems
        if event["prev_hash"] != previous_hash:
            problems.append(
                {
                    "code": "custody_chain_invalid",
                    "detail": f"event {event['sequence']} does not link to the previous hash",
                }
            )
            return problems
        if event["tenant_id"] != tenant_id or event["evidence_id"] != evidence_id:
            problems.append(
                {
                    "code": "custody_chain_invalid",
                    "detail": f"event {event['sequence']} belongs to another record",
                }
            )
            return problems
        try:
            recomputed = compute_custody_event_hash(event)
        except (KeyError, TypeError, ValueError):
            problems.append(
                {"code": "custody_chain_invalid", "detail": "event could not be hashed"}
            )
            return problems
        if not hmac.compare_digest(recomputed, event["event_hash"]):
            problems.append(
                {
                    "code": "custody_chain_invalid",
                    "detail": f"event {event['sequence']} hash does not match its content",
                }
            )
            return problems
        previous_hash = event["event_hash"]
        expected_sequence += 1

    last = events[-1]
    head = manifest["custody_head"]
    if head.get("sequence") != last["sequence"] or not hmac.compare_digest(
        str(head.get("hash", "")), last["event_hash"]
    ):
        problems.append(
            {"code": "custody_head_mismatch", "detail": "custody head does not match the last event"}
        )
        return problems

    details = last.get("details") if isinstance(last.get("details"), dict) else {}
    evidence = manifest["evidence"]
    exported_ok = (
        last.get("event_type") == "exported"
        and details.get("package_id") == manifest.get("package_id")
        and details.get("sha256") == evidence.get("sha256_digest")
        and details.get("size_bytes") == evidence.get("size_bytes")
        and last.get("actor_user_id") == manifest.get("exported_by_user_id")
        and details.get("confirmation_method") == manifest.get("confirmation_method")
    )
    if not exported_ok:
        problems.append(
            {
                "code": "export_event_mismatch",
                "detail": "last custody event is not the exported event for this package",
            }
        )
    return problems


def verify_package(
    path: str | Path,
    *,
    key: bytes | None = None,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    issues: list[dict[str, str]] = []

    def record(name: str, ok: bool, detail: str | None = None) -> bool:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            issues.append({"code": name, "detail": detail or name})
        return ok

    report: dict[str, Any] = {
        "valid": False,
        "package": str(path),
        "package_id": None,
        "evidence_id": None,
        "sha256": None,
        "size_bytes": None,
        "exported_at": None,
        "custody_event_count": 0,
        "signature_verified": None,
        "checks": checks,
        "issues": issues,
    }
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        record("package_unreadable", False, f"cannot open package: {exc}")
        return report

    with archive:
        names = archive.namelist()
        allowed = {MANIFEST_NAME, ORIGINAL_NAME}
        record(
            "package_entries",
            len(names) == len(set(names)) and set(names) == allowed,
            "package must contain exactly manifest.json and original.bin",
        )
        if not allowed.issubset(set(names)):
            return report
        try:
            manifest = json.loads(archive.read(MANIFEST_NAME).decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            record("manifest_invalid", False, f"cannot read manifest: {exc}")
            return report
        original = archive.read(ORIGINAL_NAME)

    if not isinstance(manifest, dict):
        record("manifest_invalid", False, "manifest is not a JSON object")
        return report
    problems = _manifest_has_required_fields(manifest)
    if not record("manifest_valid", not problems, "; ".join(problems) or "manifest format is valid"):
        return report

    evidence = manifest["evidence"]
    report.update(
        {
            "package_id": manifest["package_id"],
            "evidence_id": evidence["id"],
            "sha256": evidence["sha256_digest"],
            "size_bytes": evidence["size_bytes"],
            "exported_at": manifest["exported_at"],
            "custody_event_count": len(manifest["custody_events"]),
        }
    )

    recomputed_hash = compute_package_hash(manifest)
    record(
        "package_hash_matches",
        hmac.compare_digest(recomputed_hash, manifest["package_hash"]),
        "package hash matches the manifest" if hmac.compare_digest(
            recomputed_hash, manifest["package_hash"]
        ) else "manifest was changed after the package hash was written",
    )

    original_sha = _sha256_hex(original)
    record(
        "original_size_matches",
        len(original) == evidence["size_bytes"] == manifest["original"]["size_bytes"],
        f"original size is {len(original)} bytes",
    )
    record(
        "original_hash_matches",
        hmac.compare_digest(original_sha, evidence["sha256_digest"])
        and hmac.compare_digest(original_sha, manifest["original"]["sha256"]),
        f"original SHA-256 is {original_sha}",
    )

    custody_problems = _verify_custody(manifest)
    checks.append(
        {
            "name": "custody_chain_valid",
            "ok": not custody_problems,
            "detail": "custody chain and exported event verified"
            if not custody_problems
            else custody_problems[0]["detail"],
        }
    )
    issues.extend(custody_problems)

    if expected_sha256 is not None:
        wanted = expected_sha256.strip().lower()
        record(
            "expected_sha256_matches",
            hmac.compare_digest(original_sha, wanted),
            "original digest matches the expected digest",
        )

    if key is not None:
        expected_signature = compute_signature(key, manifest["package_hash"])
        signature_ok = hmac.compare_digest(expected_signature, manifest["signature"])
        report["signature_verified"] = signature_ok
        record(
            "signature_valid",
            signature_ok,
            "package signature matches the supplied key" if signature_ok
            else "package signature does not match the supplied key",
        )

    report["valid"] = not issues
    return report


def _decode_key(value: str) -> bytes:
    try:
        decoded = base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("signing key must be base64 encoded") from exc
    if len(decoded) != 32:
        raise ValueError("signing key must decode to exactly 32 bytes")
    return decoded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a DHARMA TRACE evidence export package without the server."
    )
    parser.add_argument("package", type=Path, help="Exported .zip package")
    parser.add_argument(
        "--key",
        help="Base64 encoded 32-byte signing key (same value as DHARMA_CHECKPOINT_KEY)",
    )
    parser.add_argument("--key-file", type=Path, help="File that contains the base64 signing key")
    parser.add_argument(
        "--expect-sha256",
        help="Expected SHA-256 of the evidence original, from an independent source",
    )
    args = parser.parse_args(argv)

    key_bytes: bytes | None = None
    try:
        if args.key and args.key_file:
            parser.error("use either --key or --key-file, not both")
        raw_key = args.key
        if args.key_file is not None:
            raw_key = args.key_file.read_text(encoding="utf-8")
        if raw_key:
            key_bytes = _decode_key(raw_key)
    except (OSError, ValueError) as exc:
        print(json.dumps({"valid": False, "error": str(exc)}))
        return 2

    report = verify_package(
        args.package, key=key_bytes, expected_sha256=args.expect_sha256
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
