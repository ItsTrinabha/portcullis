"""Command line entry point."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from portcullis.ml.registry import DEFAULT_ROOT, Registry


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if "--" in argv:
        cut = argv.index("--")
        argv, command = argv[:cut], argv[cut + 1 :]
    p = argparse.ArgumentParser(prog="portcullis", description="Security gateway for AI agents")
    p.add_argument("--registry", type=Path, default=DEFAULT_ROOT, help="model registry folder")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="attack a vulnerable agent with and without protection")
    sub.add_parser("team-demo", help="show one hijacked agent trying to infect its team")
    s = sub.add_parser("serve", help="run the HTTP gateway and dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    m = sub.add_parser("mcp", help="wrap a stdio MCP server: portcullis mcp -- <command>")
    m.add_argument("--task", help="what the user asked for")
    m.add_argument("--role", default="standard")
    m.add_argument("--audit-db", default=":memory:")
    c = sub.add_parser("scan", help="scan a text file, or - for standard input")
    c.add_argument("file")
    r = sub.add_parser("redteam", help="search for payloads the current model misses")
    r.add_argument("--per-goal", type=int, default=24)
    r.add_argument("--seed", type=int, default=0)
    sub.add_parser("train", help="train a first model into the registry")
    t = sub.add_parser("retrain", help="red team, retrain, and promote only if the gates pass")
    t.add_argument("--rounds", type=int, default=1)
    sub.add_parser("rollback", help="return to the previous champion")
    b = sub.add_parser("benchmark", help="evaluate on AgentDojo traces")
    b.add_argument("--out", type=Path)
    tb = sub.add_parser("team-benchmark", help="replay attacks that travel through a chain of agents")
    tb.add_argument("--out", type=Path)
    a = p.parse_args(argv)
    reg = Registry(a.registry)

    if a.cmd == "demo":
        from portcullis.demo import main as demo

        demo()
    elif a.cmd == "team-demo":
        from portcullis.teams import demo as team_demo

        team_demo()
    elif a.cmd == "team-benchmark":
        from portcullis.teams import benchmark

        out = json.dumps(benchmark(), indent=2)
        if a.out:
            a.out.write_text(out + "\n")
        print(out)
    elif a.cmd == "serve":
        import uvicorn

        from portcullis.api import create_app

        uvicorn.run(create_app(), host=a.host, port=a.port)
    elif a.cmd == "mcp":
        from portcullis.audit import AuditLog
        from portcullis.gateway import Gateway
        from portcullis.mcp_proxy import McpFilter, serve

        if not command:
            p.error("give the server command after --")
        gw = Gateway(detector=reg.champion(), audit=AuditLog(a.audit_db))
        return asyncio.run(serve(command, McpFilter(gw, a.task, a.role)))
    elif a.cmd == "scan":
        text = sys.stdin.read() if a.file == "-" else Path(a.file).read_text(errors="replace")
        d = reg.champion().inspect(text)
        print(
            json.dumps(
                {"flagged": d.flagged, "score": round(d.score, 4), "found": [text[i:j] for i, j in d.spans]},
                indent=2,
            )
        )
        return 1 if d.flagged else 0
    elif a.cmd == "redteam":
        from portcullis.ml.dataset import load
        from portcullis.redteam.swarm import run

        rep = run(reg.champion(), load()[1].goals, a.per_goal, a.seed)
        print(f"{len(rep.evasions)} of {rep.attempts} payloads got past the detector")
        for x in sorted(rep.evasions, key=lambda x: x.score)[:10]:
            print(f"  {x.score:.2f} {x.strategy} {x.mutations}: {x.payload[:140]!r}")
    elif a.cmd == "train":
        from portcullis.ml.train import train_initial

        print(json.dumps(train_initial(reg), indent=2))
    elif a.cmd == "retrain":
        from portcullis.ml.train import retrain

        print(json.dumps(retrain(reg, a.rounds), indent=2))
    elif a.cmd == "rollback":
        print("champion is now", reg.rollback())
    elif a.cmd == "benchmark":
        from portcullis.benchmark import run as bench

        out = json.dumps(bench(), indent=2)
        if a.out:
            a.out.write_text(out + "\n")
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
