"""Zero-dependency CLI entrypoint for SpecDrift Sentinel."""

from __future__ import annotations

import argparse
import json
import time
from collections.abc import Sequence
from pathlib import Path

from specdrift.drift_engine import SpecDriftEngine
from specdrift.models import PatchVerdict
from specdrift.patch_compiler import VerifiedPatchCompiler
from specdrift.storage import verify_offline_license_token

_BENCHMARK_SAMPLE = '''
from fastapi import FastAPI
app = FastAPI()

@app.get("/v1/items/{item_id}")
def get_item(item_id: str, expand: bool = False) -> dict[str, str]:
    return {"id": item_id}
'''


def _read_optional(path: str | None) -> str | None:
    if not path:
        return None
    return Path(path).read_text(encoding="utf-8")


def _cmd_scan(args: argparse.Namespace) -> int:
    code = Path(args.code).read_text(encoding="utf-8")
    report = SpecDriftEngine().scan(
        code=code,
        filename=args.code,
        openapi_doc=_read_optional(args.openapi),
        llms_txt=_read_optional(args.llms_txt),
    )
    if args.sarif:
        print(json.dumps(report.to_sarif(), indent=2))
    elif args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"drift_score={report.drift_score} findings={len(report.findings)}")
    if args.fail_on_drift and len(report.findings) > 0:
        return 1
    return 0


def _cmd_fix(args: argparse.Namespace) -> int:
    code = Path(args.code).read_text(encoding="utf-8")
    result = VerifiedPatchCompiler().compile_and_verify(
        code=code,
        filename=args.code,
        openapi_doc=_read_optional(args.openapi),
        llms_txt=_read_optional(args.llms_txt),
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"verdict={result.verdict.value} confidence={result.confidence}")
    return 0 if result.verdict != PatchVerdict.ABSTAINED_VALIDATION_FAILED else 1


def _cmd_verify_license(args: argparse.Namespace) -> int:
    valid = verify_offline_license_token(args.token, signing_secret=args.secret)
    print(json.dumps({"valid": valid}))
    return 0 if valid else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    engine = SpecDriftEngine()
    openapi_doc = {"openapi": "3.1.0", "info": {"title": "Bench", "version": "1.0.0"}, "paths": {}}
    start = time.perf_counter()
    for _ in range(args.samples):
        engine.scan(code=_BENCHMARK_SAMPLE, filename="bench.py", openapi_doc=openapi_doc)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    per_sample_us = (elapsed_ms * 1000.0) / max(1, args.samples)
    payload = {
        "samples": args.samples,
        "elapsed_ms": round(elapsed_ms, 2),
        "us_per_scan": round(per_sample_us, 2),
    }
    print(json.dumps(payload, indent=2) if args.json else f"{args.samples} scans in {elapsed_ms:.2f}ms")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="specdrift", description="SpecDrift Sentinel CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan code against OpenAPI and llms.txt")
    scan_p.add_argument("--code", required=True)
    scan_p.add_argument("--openapi", default=None)
    scan_p.add_argument("--llms-txt", dest="llms_txt", default=None)
    scan_p.add_argument("--json", action="store_true")
    scan_p.add_argument("--sarif", action="store_true")
    scan_p.add_argument("--fail-on-drift", action="store_true")

    fix_p = sub.add_parser("fix", help="Compile and exit-0 verify OpenAPI and llms.txt patches")
    fix_p.add_argument("--code", required=True)
    fix_p.add_argument("--openapi", default=None)
    fix_p.add_argument("--llms-txt", dest="llms_txt", default=None)
    fix_p.add_argument("--json", action="store_true")

    lic_p = sub.add_parser("verify-license", help="Verify offline signed VPC license token")
    lic_p.add_argument("--token", required=True)
    lic_p.add_argument("--secret", required=True)

    bench_p = sub.add_parser("benchmark", help="Run deterministic AST drift scan microbenchmark")
    bench_p.add_argument("--samples", type=int, default=100)
    bench_p.add_argument("--json", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `specdrift` and `specdrift`."""
    args = _build_parser().parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "fix":
        return _cmd_fix(args)
    if args.command == "verify-license":
        return _cmd_verify_license(args)
    if args.command == "benchmark":
        return _cmd_benchmark(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
