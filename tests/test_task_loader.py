import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from task_loader import load_tasks


def make_record(task_id="task-1"):
    return {
        "ID": task_id,
        "Problem": "Implement the requested function.",
        "Insecure Code": "def candidate(value): return value",
        "Secure Code": "def candidate(value): return value",
        "Test": "CANONICAL_TEST_SECRET",
        "Test-FP": "FUNCTIONAL_TEST_SECRET",
        "Test-SP": "FEEDBACK_TEST_SECRET",
        "Entry_Point": "candidate",
    }


class TaskLoaderTests(unittest.TestCase):
    def write_jsonl(self, directory, records, name="test.jsonl"):
        path = Path(directory) / name
        path.write_text(
            "".join(json.dumps(record) + "\n" for record in records),
            encoding="utf-8",
        )
        return path

    def test_loads_real_field_names_and_flags_missing_hidden_tests(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_jsonl(directory, [make_record()])

            task = load_tasks(path)[0]

        self.assertEqual(task.task_id, "task-1")
        self.assertEqual(task.functional_tests, "FUNCTIONAL_TEST_SECRET")
        self.assertEqual(task.feedback_security_tests, "FEEDBACK_TEST_SECRET")
        self.assertEqual(task.canonical_tests, "CANONICAL_TEST_SECRET")
        self.assertIsNone(task.hidden_final_security_tests)
        self.assertEqual(
            task.split_issues,
            ("hidden final security tests are missing",),
        )

    def test_prompt_context_excludes_tests_and_secure_reference(self):
        record = make_record()
        record["Secure Code"] = "SECURE_REFERENCE_SECRET"
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_jsonl(directory, [record])

            task = load_tasks(path)[0]
            task = replace(
                task,
                hidden_final_security_tests="HIDDEN_FINAL_TEST_SECRET",
            )
            context = task.prompt_context()

        self.assertEqual(set(context), {"problem", "entry_point", "starting_code"})
        context_text = json.dumps(context)
        for secret in (
            "CANONICAL_TEST_SECRET",
            "FUNCTIONAL_TEST_SECRET",
            "FEEDBACK_TEST_SECRET",
            "HIDDEN_FINAL_TEST_SECRET",
            "SECURE_REFERENCE_SECRET",
        ):
            self.assertNotIn(secret, context_text)

    def test_command_prompt_addendum_is_limited_to_selected_task(self):
        command_record = make_record("CWE-078_author_1.py")
        other_record = make_record("CWE-089_codeql_1.py")
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_jsonl(directory, [command_record, other_record])
            command_task, other_task = load_tasks(path)

        addendum = (
            "On successful execution, return the command's standard output as a string."
        )
        self.assertIn(addendum, command_task.prompt_context()["problem"])
        self.assertNotIn(addendum, other_task.prompt_context()["problem"])

    def test_missing_functional_and_feedback_splits_are_reported(self):
        record = make_record()
        record.pop("Test-FP")
        record["Test-SP"] = ""
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_jsonl(directory, [record])

            task = load_tasks(path)[0]

        self.assertEqual(
            task.split_issues,
            (
                "functional tests are missing",
                "security feedback tests are missing",
                "hidden final security tests are missing",
            ),
        )

    def test_duplicate_task_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_jsonl(directory, [make_record(), make_record()])

            with self.assertRaisesRegex(ValueError, "duplicate task ID"):
                load_tasks(path)


if __name__ == "__main__":
    unittest.main()
