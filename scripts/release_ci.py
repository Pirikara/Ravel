"""Verify the main push that tested the release commit, including its test job."""
import json
import os
import subprocess
import time


def api(route):
    return json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/{route}"],
        text=True, timeout=30))


def check_ci(sha):
    # A PR, a manual run, or another main revision cannot satisfy this check.
    runs = api(f"workflows/ci.yml/runs?event=push&branch=main&head_sha={sha}")
    if runs["total_count"] != 1:
        raise ValueError(f"Expected one main push CI run for {sha}, found {runs['total_count']}")
    run, = runs["workflow_runs"]
    if (run["head_sha"] != sha or run["head_branch"] != "main" or
            run["event"] != "push" or run["path"] != ".github/workflows/ci.yml"):
        raise ValueError("Unexpected main CI run")
    if run["status"] != "completed":
        return None
    if run["conclusion"] != "success":
        raise ValueError(f"Main CI ended with {run['conclusion']}: {run['html_url']}")
    jobs = api(f"runs/{run['id']}/attempts/{run['run_attempt']}/jobs")["jobs"]
    tests = [job for job in jobs if job["name"] == "test"]
    if len(tests) != 1 or tests[0]["head_sha"] != sha or tests[0]["conclusion"] != "success":
        raise ValueError(f"Missing successful test job: {run['html_url']}")
    return run["html_url"]


def main():
    sha = os.environ["GITHUB_SHA"]
    deadline = time.monotonic() + 600
    while True:
        url = check_ci(sha)
        if url:
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
                print(f"Verified [main CI]({url}) and the full SBOM benchmark for `{sha}`.", file=summary)
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Main CI still running for {sha}")
        print(f"Waiting for main CI for {sha}", flush=True)
        time.sleep(15)


if __name__ == "__main__":
    main()
