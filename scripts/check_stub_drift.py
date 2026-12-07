#!/usr/bin/env python3
"""The stub must register the same tools as the production server.

This repo is registry metadata plus a sandbox stub. Directories like Glama
evaluate the stub, not production, and score the server on the tool descriptions
they find there. When the two drift, the score is computed against a server that
does not exist: on 2026-08-13 the stub carried eight tools while production
carried nine, missing fingerprint_population_tool, and nothing noticed.

MCP discovery is deliberately ungated on production (initialize, tools/list and
ping need no Bearer token, so registries can list the server), which is what lets
this run in CI with no credential at all.

Compares tool names, and for every tool both sides carry, the parameter names and
which of them are required. Descriptions are prose and drift for good reasons; a
missing tool or a parameter the server would refuse is unambiguous. The live
schemas set additionalProperties to false, so a stub parameter the server lacks
is a call that fails, and a stub missing one hides it from the directories.

    python scripts/check_stub_drift.py            # against production
    python scripts/check_stub_drift.py --url ...  # against another deploy
"""
from __future__ import annotations

import argparse
import ast
import json
import pathlib
import sys
import urllib.request

DEFAULT_URL = "https://mcp.honeylabs.net/mcp"
STUB = pathlib.Path(__file__).resolve().parent.parent / "glama" / "stub_server.py"


Signature = tuple[tuple[str, ...], frozenset[str]]


def stub_signatures(path: pathlib.Path) -> dict[str, Signature]:
    """Functions decorated with @mcp.tool, read without importing: for each, its
    parameter names in order and the ones without a default (required).

    Parsing rather than importing keeps this independent of whether the stub's
    dependencies are installed, and means a stub that fails to import produces a
    clear error here rather than an ImportError halfway through CI.
    """
    tree = ast.parse(path.read_text())
    out: dict[str, Signature] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            attr = getattr(target, "attr", None)
            if attr == "tool":
                a = node.args
                params = [x.arg for x in a.args]
                required = params[: len(params) - len(a.defaults)]
                required += [x.arg for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is None]
                params += [x.arg for x in a.kwonlyargs]
                out[node.name] = (tuple(params), frozenset(required))
    return out


def stub_tools(path: pathlib.Path) -> set[str]:
    return set(stub_signatures(path))


def live_signatures(url: str) -> dict[str, Signature]:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    ).encode()
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            # The server speaks streamable HTTP, so it may answer either shape.
            "Accept": "application/json, text/event-stream",
            "User-Agent": "honeylabs-stub-drift-check/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read().decode()

    # A text/event-stream reply wraps the JSON in `data: ` lines.
    if raw.lstrip().startswith("data:"):
        raw = "".join(
            line[len("data:"):].strip()
            for line in raw.splitlines()
            if line.startswith("data:")
        )
    body = json.loads(raw)
    if "error" in body:
        raise SystemExit(f"tools/list returned an error: {body['error']}")
    out: dict[str, Signature] = {}
    for t in body["result"]["tools"]:
        schema = t.get("inputSchema") or {}
        out[t["name"]] = (tuple(schema.get("properties") or {}),
                          frozenset(schema.get("required") or ()))
    return out


def live_tools(url: str) -> set[str]:
    return set(live_signatures(url))


def parameter_drift(stub: dict[str, Signature], live: dict[str, Signature]) -> list[str]:
    """One line per tool whose parameters or required set differ."""
    lines = []
    for name in sorted(set(stub) & set(live)):
        (s_params, s_req), (l_params, l_req) = stub[name], live[name]
        if set(s_params) != set(l_params):
            gone = sorted(set(l_params) - set(s_params))
            extra = sorted(set(s_params) - set(l_params))
            lines.append(f"{name}: parameters missing from the stub {gone or '-'}, "
                         f"extra in the stub {extra or '-'}")
        elif s_req != l_req:
            lines.append(f"{name}: required in the stub {sorted(s_req)}, "
                         f"required live {sorted(l_req)}")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=DEFAULT_URL)
    args = ap.parse_args()

    stub_sigs = stub_signatures(STUB)
    live_sigs = live_signatures(args.url)
    stub, live = set(stub_sigs), set(live_sigs)

    missing = sorted(live - stub)     # production has it, the stub does not
    extra = sorted(stub - live)       # the stub advertises something that does not exist
    params = parameter_drift(stub_sigs, live_sigs)

    print(f"stub  ({len(stub)}): {', '.join(sorted(stub))}")
    print(f"live  ({len(live)}): {', '.join(sorted(live))}")

    if not missing and not extra and not params:
        print("\nOK: the stub mirrors production, tool names and parameters.")
        return 0

    if missing:
        print(f"\nMISSING from the stub: {', '.join(missing)}")
        print("  Registries score the stub, so a tool absent here is invisible to them.")
    if extra:
        print(f"\nEXTRA in the stub: {', '.join(extra)}")
        print("  The stub advertises a tool production does not serve.")
    if params:
        print("\nPARAMETERS differ:")
        for line in params:
            print(f"  {line}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
