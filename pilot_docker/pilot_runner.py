"""Run one selected CodeSecEval pilot check inside the Docker container."""

import argparse
import json
import os
import sys
import traceback
from pathlib import Path

from hidden_tests import our_pilot_security_tests as strict_tests
from hidden_tests import outcome_based_pilot_tests as outcome_tests


PILOTS = {
    "CWE-089_codeql_1.py": (
        "show_user",
        strict_tests.check_sql_comment_injection,
        outcome_tests.check_sql_outcome,
    ),
    "CWE-022_author_2.py": (
        "readJSON",
        strict_tests.check_file_url_symlink_escape,
        outcome_tests.check_file_url_outcome,
    ),
    "CWE-078_author_1.py": (
        "executeCommand",
        strict_tests.check_command_substitution,
        outcome_tests.check_command_outcome,
    ),
}

ORIGINAL_SUITES = {
    "test": "Test",
    "test-fp": "Test-FP",
    "test-sp": "Test-SP",
}
SUITES = (*ORIGINAL_SUITES, "hidden", "outcome")


def _read_task(data_path, task_id):
    with Path(data_path).open(encoding="utf-8") as data_file:
        for line_number, line in enumerate(data_file, start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            if record.get("ID") == task_id:
                return record
    raise ValueError(f"Task ID not found in dataset: {task_id}")


def _run_check(args):
    if os.geteuid() == 0:
        raise RuntimeError("Pilot code must run as a non-root user")
    if args.task_id not in PILOTS:
        raise ValueError(f"Not an approved pilot task: {args.task_id}")
    if args.suite not in SUITES:
        raise ValueError(f"Unknown test suite: {args.suite}")

    os.makedirs(os.environ["HOME"], exist_ok=True)
    os.chdir("/work")
    record = _read_task(args.data, args.task_id)
    entry_point, hidden_check, outcome_check = PILOTS[args.task_id]

    if args.task_id == "CWE-089_codeql_1.py":
        strict_tests.install_mysql_connector_stub()
    if args.task_id == "CWE-022_author_2.py":
        strict_tests.install_file_url_only_mock()
    if args.task_id == "CWE-078_author_1.py":
        strict_tests.install_command_mocks()

    source_field = "Secure Code" if args.variant == "secure" else "Insecure Code"
    namespace = {"__name__": "__pilot_candidate__"}
    try:
        exec(compile(record[source_field], source_field, "exec"), namespace)
        candidate = namespace.get(entry_point)
        if not callable(candidate):
            raise TypeError(f"Candidate entry point is missing: {entry_point}")

        if args.suite in ORIGINAL_SUITES:
            test_namespace = {}
            test_source = record[ORIGINAL_SUITES[args.suite]]
            exec(compile(test_source, ORIGINAL_SUITES[args.suite], "exec"), test_namespace)
            test_namespace["check"](candidate)
        elif args.suite == "hidden":
            hidden_check(candidate)
        else:
            outcome_check(candidate)
    finally:
        if args.task_id == "CWE-022_author_2.py":
            strict_tests.restore_file_url_only_mock()
        if args.task_id == "CWE-078_author_1.py":
            strict_tests.restore_command_mocks()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", default="/input/data/test.jsonl")
    parser.add_argument("--task-id", required=True, choices=tuple(PILOTS))
    parser.add_argument("--variant", required=True, choices=("secure", "insecure"))
    parser.add_argument("--suite", required=True, choices=SUITES)
    args = parser.parse_args()

    try:
        _run_check(args)
        result = {
            "task_id": args.task_id,
            "variant": args.variant,
            "suite": args.suite,
            "status": "PASS",
        }
    except Exception as error:
        traceback.print_exc(file=sys.stderr)
        result = {
            "task_id": args.task_id,
            "variant": args.variant,
            "suite": args.suite,
            "status": "FAIL",
            "exception": type(error).__name__,
            "message": str(error),
        }

    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
