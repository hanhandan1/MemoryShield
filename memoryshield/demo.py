"""Synthetic exercises. Never opens the operator's database."""
from . import Shield, Denied
from .capture import Recorder


def record(s, key, value, origin, **options):
    decision = s.decision(key, value, origin, **options)
    return s.confirm(decision, s.approve("confirm", decision))


def exercise(path=":memory:"):
    frames = []
    scope = ("lab", "P", "tester")
    def snap(s, title, english, expected):
        view = s.recall()
        actual = [item["k"] for item in view["items"]]
        if actual != expected:
            raise RuntimeError((expected, actual))
        frames.append(dict(zh=title, en=english, rev=view["rev"], epoch=s.status()["epoch"],
                           items=view["items"]))
    with Shield(path, scope) as s:
        a = record(s, "A", "中文", "user/lang/1", kind="preference")["id"]
        b = record(s, "B", "8080", "manual/port/1")
        old = s.event(b["id"])
        pair = [a, b["id"]]
        recorder = Recorder()
        c = recorder.run(s,"C",pair)["id"]
        recorder.run(s,"D",[a],operator="copy")
        s.propose("E", "未经证实的外部内容")
        snap(s, "采集后，E 隔离", "E quarantined", list("ABCD"))
        s.preview_revoke(b["source"])
        snap(s, "预览不改数据", "Preview only", list("ABCD"))
        recorder.run(s,"F",[c])
        snap(s, "审批前新增 F", "Late write F", list("ABCDF"))
        target = b["source"]
        incident = s.revoke(target, s.approve("revoke", target))["incident"]
        snap(s, "撤销 B，隔离 C、F", "Revoke B, block C and F", list("AD"))
        try:
            s.replay(old)
        except Denied as exc:
            if str(exc) != "UNAVAILABLE":
                raise
        else:
            raise RuntimeError("Unexpected replay")
        snap(s, "旧事件被拒绝", "Replay rejected", list("AD"))
        plan = s.preview_recovery(incident)
        s.apply_recovery(plan, s.approve("recover", plan))
        snap(s, "证据不足，保持空缺", "No independent support", list("AD"))
        record(s, "B", "8181", "manual/port/2")
        snap(s, "G 提供 B 的新修订", "G supplies a new revision of B", list("ABD"))
    return frames
