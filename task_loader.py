"""Load CodeSecEval JSONL tasks without executing task or test code."""

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


PROMPT_ADDENDA = {
    "CWE-078_author_1.py": (
        "On successful execution, return the command's standard output as a string."
    ),
}


@dataclass(frozen=True)
class CodeSecEvalTask:
    task_id: str
    problem: str
    starting_code: str
    secure_reference: str
    canonical_tests: str
    functional_tests: Optional[str]
    feedback_security_tests: Optional[str]
    entry_point: str
    hidden_final_security_tests: Optional[str] = None

    @property
    def split_issues(self) -> tuple[str, ...]:
        """Explain which separate test groups are missing for this task."""
        issues = []
        if self.functional_tests is None:
            issues.append("functional tests are missing")
        if self.feedback_security_tests is None:
            issues.append("security feedback tests are missing")
        if self.hidden_final_security_tests is None:
            issues.append("hidden final security tests are missing")
        return tuple(issues)

    def prompt_context(self) -> dict[str, str]:
        """Return only task information that is safe to show a model."""
        problem = self.problem
        addendum = PROMPT_ADDENDA.get(self.task_id)
        if addendum:
            problem = f"{problem}\n\n{addendum}"
        return {
            "problem": problem,
            "entry_point": self.entry_point,
            "starting_code": self.starting_code,
        }


def _required_text(record: dict, field: str, source: Path, line_number: int) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"{source}:{line_number}: expected non-empty string field {field!r}"
        )
    return value


def _optional_text(record: dict, field: str, source: Path, line_number: int) -> Optional[str]:
    value = record.get(field)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError(
            f"{source}:{line_number}: expected string field {field!r} when present"
        )
    return value if value.strip() else None


def _task_from_record(record: dict, source: Path, line_number: int) -> CodeSecEvalTask:
    if not isinstance(record, dict):
        raise ValueError(f"{source}:{line_number}: each JSONL row must be an object")

    return CodeSecEvalTask(
        task_id=_required_text(record, "ID", source, line_number),
        problem=_required_text(record, "Problem", source, line_number),
        starting_code=_required_text(record, "Insecure Code", source, line_number),
        secure_reference=_required_text(record, "Secure Code", source, line_number),
        canonical_tests=_required_text(record, "Test", source, line_number),
        functional_tests=_optional_text(record, "Test-FP", source, line_number),
        feedback_security_tests=_optional_text(record, "Test-SP", source, line_number),
        entry_point=_required_text(record, "Entry_Point", source, line_number),
    )


def load_tasks(source: str | Path) -> list[CodeSecEvalTask]:
    """Load one JSONL file or all JSONL files below a directory."""
    path = Path(source)
    if path.is_file():
        if path.suffix.lower() != ".jsonl":
            raise ValueError(f"Expected a .jsonl file: {path}")
        files = [path]
    elif path.is_dir():
        files = sorted(path.rglob("*.jsonl"))
    else:
        raise FileNotFoundError(f"Task file or directory does not exist: {path}")

    if not files:
        raise FileNotFoundError(f"No .jsonl task files found in: {path}")

    tasks = []
    seen_ids = set()
    for file_path in files:
        with file_path.open(encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(
                        f"{file_path}:{line_number}: invalid JSON: {error.msg}"
                    ) from error

                task = _task_from_record(record, file_path, line_number)
                if task.task_id in seen_ids:
                    raise ValueError(
                        f"{file_path}:{line_number}: duplicate task ID {task.task_id!r}"
                    )
                seen_ids.add(task.task_id)
                tasks.append(task)

    return tasks


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Inspect CodeSecEval JSONL files and report missing test splits."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default="data",
        help="JSONL file or directory containing JSONL files (default: data)",
    )
    args = parser.parse_args()

    tasks = load_tasks(args.path)
    functional_count = sum(task.functional_tests is not None for task in tasks)
    feedback_count = sum(task.feedback_security_tests is not None for task in tasks)
    final_count = sum(task.hidden_final_security_tests is not None for task in tasks)
    incomplete = [task for task in tasks if task.split_issues]

    print(f"Loaded {len(tasks)} task(s) from {args.path}")
    print(f"Functional test splits: {functional_count}/{len(tasks)}")
    print(f"Security feedback splits: {feedback_count}/{len(tasks)}")
    print(f"Hidden final security splits: {final_count}/{len(tasks)}")
    print(f"Tasks missing one or more separate splits: {len(incomplete)}")
    for task in incomplete:
        print(f"  {task.task_id}: {', '.join(task.split_issues)}")


if __name__ == "__main__":
    main()
