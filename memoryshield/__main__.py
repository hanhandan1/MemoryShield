"""Local trusted terminal. Do not expose management commands as model tools."""
import argparse
import json
import sqlite3
import sys
from . import Shield, Denied
from .demo import exercise
from .mcp import serve
from .store import require


def show(value):
    print(json.dumps(value, ensure_ascii=False, indent=2))


def authorize(s, purpose, data):
    show(data)
    require(input("确认以上操作请输入 YES / Type YES to approve: ") == "YES", "CANCELLED")
    return s.approve(purpose, data)


def recall_result(s, query, fetch_all):
    # Cursors are session-bound. Consume them here instead of exporting a dead cursor.
    limit = 1000 if fetch_all else 100
    page = s.page(query, limit=limit)
    result = {"rev": page["rev"], "items": list(page["items"])}
    while fetch_all and "next_cursor" in page:
        page = s.page(query, limit=limit, cursor=page["next_cursor"])
        result["items"].extend(page["items"])
    if "next_cursor" in page:
        result.update(has_more=True, hint="还有更多结果，请在 recall 后添加 --all")
    return result


def main():
    parser = argparse.ArgumentParser(prog="python -m memoryshield")
    parser.add_argument("--db", default="lab.sqlite3")
    parser.add_argument("--project", default="P")
    commands = parser.add_subparsers(dest="cmd", required=True)
    for command in ("demo", "status", "mcp"):
        commands.add_parser(command)
    put = commands.add_parser("put")
    for name in ("key", "value", "origin"):
        put.add_argument(name)
    put.add_argument("--preference", action="store_true")
    put.add_argument("--support", action="store_true")
    recall = commands.add_parser("recall")
    recall.add_argument("query", nargs="?", default="")
    recall.add_argument("--all", action="store_true", help="Read all matching pages in this session")
    commands.add_parser("revoke").add_argument("root")
    commands.add_parser("recover").add_argument("incident")
    args = parser.parse_args()
    if args.cmd == "demo":
        for frame in exercise():
            print(f'{frame["rev"]:2}  {frame["zh"]:<16}', "  ".join(
                f'{n["k"]}={n["body"]}' for n in frame["items"]))
        return
    with Shield(args.db, ("local", args.project, "owner"),
                actor="tool" if args.cmd == "mcp" else "operator") as s:
        if args.cmd == "mcp":
            serve(s)
        elif args.cmd == "status":
            show(s.status())
        elif args.cmd == "recall":
            show(recall_result(s, args.query, args.all))
        elif args.cmd == "put":
            d = s.decision(args.key, args.value, args.origin, support=args.support,
                           kind="preference" if args.preference else "fact")
            show(s.confirm(d, authorize(s, "confirm", d)))
        elif args.cmd == "revoke":
            print("将撤销根及提交时的全部后继 / Includes all descendants at commit")
            show(s.preview_revoke(args.root))
            show(s.revoke(args.root, authorize(s, "revoke", args.root)))
        elif args.cmd == "recover":
            plan = s.preview_recovery(args.incident)
            for action in plan["actions"].values():
                if action["candidate"]:
                    show({"candidate": action["candidate"], "value": s.node(action["candidate"])["body"]})
            show(s.apply_recovery(plan, authorize(s, "recover", plan)))


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        main()
    except (Denied, sqlite3.Error, EOFError) as error:
        sys.exit(str(error) or "CANCELLED")
