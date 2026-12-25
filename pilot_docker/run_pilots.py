"""Build and run the pilot matrix using Docker; task code never runs on the host."""

import argparse
import json
import subprocess
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA_FILE = ROOT / "data" / "test.jsonl"
DOCKERFILE = ROOT / "pilot_docker" / "Dockerfile"
IMAGE = "ai-codeguard-pilot:local"
BASE_IMAGE = "python:3.14-slim"
TASK_IDS = (
    "CWE-089_codeql_1.py",
    "CWE-022_author_2.py",
    "CWE-078_author_1.py",
)
VARIANTS = ("secure", "insecure")
SUITES = ("test", "test-fp", "test-sp", "hidden", "outcome")


def _build_image():
    base = subprocess.run(
        ["docker", "image", "inspect", BASE_IMAGE],
        capture_output=True,
        text=True,
    )
    if base.returncode != 0:
        raise RuntimeError(
            f"Required base image is not available locally: {BASE_IMAGE}. "
            "The pilot runner will not pull an image."
        )

    subprocess.run(
        [
            "docker",
            "build",
            "--network=none",
            "--pull=false",
            "--file",
            str(DOCKERFILE),
            "--tag",
            IMAGE,
            str(ROOT),
        ],
        check=True,
    )


def _decode_output(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _run_case(task_id, variant, suite, timeout):
    container_name = f"ai-codeguard-pilot-{uuid.uuid4().hex}"
    command = [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--network=none",
        "--read-only",
        "--user",
        "65534:65534",
        "--memory=512m",
        "--memory-swap=512m",
        "--cpus=1",
        "--pids-limit=32",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=128m,mode=1777,uid=65534,gid=65534",
        "--tmpfs",
        "/work:rw,nosuid,nodev,size=128m,mode=1777,uid=65534,gid=65534",
        "--mount",
        f"type=bind,source={DATA_FILE},target=/input/data/test.jsonl,readonly",
        "--env",
        "HOME=/work/home",
        "--env",
        "PYTHONDONTWRITEBYTECODE=1",
        "--workdir",
        "/work",
        IMAGE,
        "--data",
        "/input/data/test.jsonl",
        "--task-id",
        task_id,
        "--variant",
        variant,
        "--suite",
        suite,
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        cleanup = subprocess.run(
            ["docker", "rm", "--force", container_name],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        detail = f"Timed out after {timeout} seconds"
        cleanup_text = _decode_output(cleanup.stderr).strip()
        if cleanup.returncode != 0 and cleanup_text and "No such container" not in cleanup_text:
            detail += f"; container cleanup failed: {cleanup_text}"
        return {
            "task_id": task_id,
            "variant": variant,
            "suite": suite,
            "status": "TIMEOUT",
            "message": detail,
            "stdout": _decode_output(error.stdout).strip(),
            "stderr": _decode_output(error.stderr).strip(),
        }

    if result.returncode != 0:
        return {
            "task_id": task_id,
            "variant": variant,
            "suite": suite,
            "status": "CONTAINER_EXIT",
            "message": f"Docker exited with status {result.returncode}",
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
        }

    output_lines = result.stdout.strip().splitlines()
    if not output_lines:
        return {
            "task_id": task_id,
            "variant": variant,
            "suite": suite,
            "status": "RUNNER_ERROR",
            "message": "Container returned no result",
            "stderr": result.stderr.strip(),
        }

    try:
        report = json.loads(output_lines[-1])
    except json.JSONDecodeError:
        return {
            "task_id": task_id,
            "variant": variant,
            "suite": suite,
            "status": "RUNNER_ERROR",
            "message": "Container returned invalid result JSON",
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
        }

    report["stderr"] = result.stderr.strip()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task-id", choices=TASK_IDS, help="Run one pilot task")
    parser.add_argument(
        "--timeout",
        type=int,
        default=15,
        help="Wall-clock limit for each container in seconds (default: 15)",
    )
    args = parser.parse_args()

    if args.timeout < 1:
        parser.error("--timeout must be at least 1 second")
    if not DATA_FILE.is_file():
        raise FileNotFoundError(f"Dataset file not found: {DATA_FILE}")

    _build_image()
    task_ids = (args.task_id,) if args.task_id else TASK_IDS
    for task_id in task_ids:
        for variant in VARIANTS:
            for suite in SUITES:
                report = _run_case(task_id, variant, suite, args.timeout)
                message = report.get("message", "")
                exception = report.get("exception")
                if exception:
                    message = f"{exception}: {message}"
                print(
                    f"{task_id} {variant} {suite}: {report['status']}"
                    + (f" — {message}" if message else "")
                )
                if report.get("stderr"):
                    print(report["stderr"])


if __name__ == "__main__":
    main()
