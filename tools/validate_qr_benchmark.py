"""Validate saved benchmark payloads using the application's UnifiedDecoder.

Complete payloads must parse as Bitcoin data. Accepted animated fragments count
as validated too, with their incomplete status and limited validation scope recorded.
"""

import argparse
import base64
import json
import os
from collections import Counter
from functools import lru_cache
from pathlib import Path

import bdkpython as bdk

from bitcoin_qr_tools.unified_decoder import BBQRCollector, SpecterDIYCollector, URCollector, UnifiedDecoder


@lru_cache(maxsize=None)
def validate_payload(encoded: str) -> dict:
    try:
        text = base64.b64decode(encoded, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return {"status": "unrecognized", "reason": "not valid UTF-8"}

    partial = None
    for network in (
        bdk.Network.BITCOIN,
        bdk.Network.TESTNET,
        bdk.Network.TESTNET4,
        bdk.Network.REGTEST,
        bdk.Network.SIGNET,
    ):
        try:
            decoder = UnifiedDecoder(network)
            decoder.add(text)
            collector = decoder.last_used_collector
            if not decoder.is_complete():
                if isinstance(collector, URCollector):
                    fountain = collector.decoder.fountain_decoder
                    if fountain.processed_parts_count:
                        group = (
                            collector.decoder.expected_type,
                            fountain.expected_checksum,
                            fountain.expected_message_len,
                            fountain.expected_part_count(),
                            fountain.expected_fragment_len,
                        )
                        partial = {
                            "status": "validated",
                            "completeness": "incomplete_fragment",
                            "validation_scope": "fragment",
                            "collector": "URCollector",
                            "sequence_id": ":".join(str(value) for value in group),
                        }
                elif isinstance(collector, (BBQRCollector, SpecterDIYCollector)):
                    partial = {
                        "status": "validated",
                        "completeness": "incomplete_fragment",
                        "validation_scope": "fragment",
                        "collector": type(collector).__name__,
                    }
                continue
            data = decoder.get_complete_data()
            if data is not None:
                return {
                    "status": "validated",
                    "completeness": "complete",
                    "validation_scope": "bitcoin_data",
                    "data_type": data.data_type.name,
                    "network": network.name,
                }
        except Exception:
            continue
    return partial or {"status": "unrecognized"}


def validate_sequences(results: list[dict]) -> list[dict]:
    groups: dict[str, list[str]] = {}
    for item in results:
        validation = item["validation"]
        sequence_id = validation.get("sequence_id")
        if sequence_id:
            groups.setdefault(sequence_id, []).append(item["selected_base64"])

    summaries = []
    for sequence_id, payloads in groups.items():
        unique_payloads = list(dict.fromkeys(payloads))
        summary = {
            "sequence_id": sequence_id,
            "images": len(payloads),
            "unique_fragments": len(unique_payloads),
            "status": "incomplete",
        }
        for network in (
            bdk.Network.BITCOIN,
            bdk.Network.TESTNET,
            bdk.Network.TESTNET4,
            bdk.Network.REGTEST,
            bdk.Network.SIGNET,
        ):
            try:
                decoder = UnifiedDecoder(network)
                for payload in unique_payloads:
                    decoder.add(base64.b64decode(payload).decode("utf-8"))
                    if decoder.is_complete():
                        data = decoder.get_complete_data()
                        if data is not None:
                            summary.update(
                                status="validated", data_type=data.data_type.name, network=network.name
                            )
                        break
            except Exception:
                continue
            if summary["status"] == "validated":
                break
        if summary["status"] == "validated":
            for item in results:
                if item["validation"].get("sequence_id") == sequence_id:
                    item["validation"]["sequence_validated"] = True
        summaries.append(summary)
    return summaries


def validate_report(source: Path, destination: Path) -> None:
    report = json.loads(source.read_text(encoding="utf-8"))
    for item in report["results"]:
        payload = item.get("selected_base64")
        # Sequence validation adds per-report state; do not mutate cached payload results.
        item["validation"] = dict(validate_payload(payload)) if payload else {"status": "not_detected"}
        item["candidate_validations"] = [
            dict(validate_payload(value)) for value in item.get("candidates_base64", [])
        ]
    report["sequences"] = validate_sequences(report["results"])
    counts = Counter(item["validation"]["status"] for item in report["results"])
    counts["fragments_from_validated_sequences"] = sum(
        bool(item["validation"].get("sequence_validated")) for item in report["results"]
    )
    counts["validated_incomplete_fragments"] = sum(
        item["validation"].get("completeness") == "incomplete_fragment" for item in report["results"]
    )
    counts["validated_complete_payloads"] = sum(
        item["validation"].get("completeness") == "complete" for item in report["results"]
    )
    report["validation_summary"] = dict(counts)
    report["candidate_validation_summary"] = dict(
        Counter(
            validation["status"] for item in report["results"] for validation in item["candidate_validations"]
        )
    )
    report["validation_note"] = (
        "Validated includes complete Bitcoin data parsed by UnifiedDecoder and accepted animated fragments. "
        "Incomplete fragments validate only their structure; they do not verify the complete Bitcoin data. "
        "Unrecognized payloads may still be valid non-Bitcoin QR data."
    )
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")
    print(f"{source.name}: {dict(counts)} -> {destination}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path)
    parser.add_argument("--suffix", default="_validated")
    args = parser.parse_args()
    for source in args.reports:
        validate_report(source, source.with_name(f"{source.stem}{args.suffix}.json"))


if __name__ == "__main__":
    main()
