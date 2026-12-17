"""Command line entry point: python -m auditor"""

import argparse
import sys

import boto3

from auditor.engine import run_scan
from auditor.reporter import to_console, to_html, to_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="auditor", description="AWS configuration auditor")
    parser.add_argument("--profile", help="AWS CLI profile name (default: default credentials)")
    parser.add_argument("--region", default="us-east-1", help="Region for regional services")
    parser.add_argument("--format", choices=["console", "json", "html"], default="console")
    parser.add_argument("--output", help="Write the report to this file instead of stdout")
    args = parser.parse_args(argv)

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    result = run_scan(session)
    report = {"json": to_json, "html": to_html, "console": to_console}[args.format](result)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        print(report)

    # Non-zero exit when something was found, so it can gate a CI pipeline.
    return 1 if result.findings else 0


if __name__ == "__main__":
    sys.exit(main())
