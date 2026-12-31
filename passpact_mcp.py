"""Optional read-only MCP server (stdio, official SDK 2.x) for one repository, one run and one base commit:

  PYTHON passpact_mcp.py --repo REPOSITORY --run RUN_DIRECTORY --base-sha SHA

The operator sets all three; no tool takes a path. Nothing here runs a job, takes the run lock or writes a file.
"""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

import passpact
from passpact import need


@contextmanager
def refusals():
    """The SDK hides the text of unexpected exceptions, so pass on PassPact's own reasons, but no system paths."""
    try:
        yield
    except passpact.GateError as err:
        raise ToolError(str(err)) from err
    except (OSError, UnicodeError, ValueError, RecursionError) as err:
        raise ToolError("evidence or repository is unreadable") from err


def create_server(repo, root, base_sha):
    server = MCPServer("passpact", version=passpact.VERSION, log_level="WARNING")
    read_only = ToolAnnotations(read_only_hint=True)

    def verified():
        """Check the configured bounds, the release gate and all stored evidence."""
        passpact.safe_dir(repo)
        passpact.safe_dir(root)
        need(not os.path.lexists(root / ".run.lock"), "run currently locked; verify after it finishes")
        manifest, _, ctx, _ = passpact.load_run(root)
        cwd = Path(ctx["workdir"])
        need(cwd.is_absolute() and cwd.is_dir() and cwd.resolve().is_relative_to(repo.resolve()),
             "run does not belong to the configured repository")
        return manifest, ctx, cwd, passpact.report(root, base_sha=base_sha)

    @server.tool(annotations=read_only)
    @refusals()
    def run_verify() -> dict[str, Any]:
        """Verify the stored receipts and recheck the live build, target and base policy. Never runs a job."""
        _, ctx, cwd, state = verified()
        passpact.check_build(ctx, cwd)
        passpact.check_frozen(ctx, cwd, state["manifest_sha256"])
        return {**{k: state[k] for k in ("overall", "authoritative", "counts", "base_sha", "manifest_sha256")},
                "live_recheck": "performed",
                "target_provenance_sha256": state["target_provenance"]["target_provenance_sha256"]}

    @server.tool(annotations=read_only)
    @refusals()
    def get_report() -> dict[str, Any]:
        """Verify the stored evidence and return the full report as JSON and Markdown, without a live recheck."""
        state = verified()[3]
        return {"report": state, "markdown": passpact.markdown(state)}

    @server.tool(annotations=read_only)
    @refusals()
    def get_contract_diff() -> dict[str, Any]:
        """Compare the live protected tests, and the test IDs of each job's latest attempt, with the base commit."""
        manifest, ctx, cwd, state = verified()
        passpact.check_frozen(ctx, cwd, state["manifest_sha256"])
        violations = []
        try:
            passpact.check_policy(cwd, **ctx["base"])
        except passpact.ContractFailure as err:
            violations = err.result["violations"]
        nodes = {}
        for declared, job in zip(manifest["jobs"], state["jobs"]):
            record = job["attempts"][-1].get("tests") if job["attempts"] else None
            nodes[job["id"]] = None
            if record:
                baseline, collected = set(declared["tests"]["node_ids"]), set(record["collected_node_ids"])
                nodes[job["id"]] = {"missing": sorted(baseline - collected), "added": sorted(collected - baseline)}
        return {"base_sha": base_sha, "violations": violations, "node_ids": nodes}

    @server.tool(annotations=read_only)
    @refusals()
    def get_attempt_evidence(job_id: str, attempt: int) -> dict[str, Any]:
        """Return the verified status, metrics, reasons and hashes of one attempt, without log content."""
        # Both values are only looked up in the verified report; no path is built from them.
        attempts = {job["id"]: job["attempts"] for job in verified()[3]["jobs"]}
        need(job_id in attempts, "unknown job")
        need(1 <= attempt <= len(attempts[job_id]), "unknown attempt")
        return {"job_id": job_id, **{k: v for k, v in attempts[job_id][attempt - 1].items() if k != "tests"}}

    return server


def main():
    parser = argparse.ArgumentParser(description="Read-only PassPact MCP server over stdio")
    parser.add_argument("--repo", type=Path, required=True, help="repository that must contain the run's working directory")
    parser.add_argument("--run", type=Path, required=True, help="the one run directory to serve")
    parser.add_argument("--base-sha", required=True, help="trusted base commit the run must be frozen with")
    args = parser.parse_args()
    create_server(args.repo.absolute(), args.run.absolute(), args.base_sha).run()


if __name__ == "__main__":
    main()
