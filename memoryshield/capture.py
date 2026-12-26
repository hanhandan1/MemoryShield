"""Independent, signed delivery receipts for the controlled executor.

Only the trusted executor gets this object. No operator accepts a caller-supplied
summary. Only inputs actually delivered by this executor are in scope.
"""
from dataclasses import dataclass
import secrets

from .authority import Authority
from .store import digest, require, valid


@dataclass(frozen=True)
class Delivery:
    ticket: dict
    output: str
    logged: tuple


def _contract(s, key, operands, operator, mode, batch):
    return dict(key=valid(key), revision=s._revision(key,"fact"), operator=operator,
                mode=mode, batch=batch, count=len(operands), inputs=digest(list(operands)))


def schedule(s, planner, key, expected, *, operator="join", mode="digest", batch=None):
    """Use the upstream work order before the transport that can lose inputs."""
    require(type(expected) in (list,tuple) and 1 <= len(expected) <= 256)
    ids = [valid(i) for i in expected]
    require(len(set(ids)) == len(ids), "INVALID_INPUT")
    require(operator in ("copy","join","merge") and mode in ("digest","manifest"))
    require(operator != "copy" or len(ids) == 1)
    if batch is not None:
        valid(batch)
    with s.transaction():
        s.active()
        good = s.eligible(ids)
        for i in ids:
            require(i in good and good[i]["kind"] in ("fact","preference")
                    and good[i]["k"] != key and s.head(good[i]["k"])["current_id"] == i,
                    "UNAVAILABLE")
        return planner.issue(s, "schedule-v1", _contract(s,key,ids,operator,mode,batch))


class Recorder:
    def __init__(self, authority=None, *, planner=None):
        self.authority = authority or Authority(secrets.token_bytes(32))
        require(planner is None or (isinstance(planner,Authority)
                and not self.authority.same_key(planner)), "SEPARATE_KEY_REQUIRED")
        self.planner = planner

    def execute(self, s, key, operands, *, operator="join", mode="digest", batch=None, order=None):
        """Read the actual operands, transform and seal before the edge log is transported."""
        require(operator in ("copy", "join", "merge"))
        require(mode in ("digest", "manifest"))
        require(type(operands) in (list, tuple) and 1 <= len(operands) <= 256)
        valid(key)
        if batch is not None:
            valid(batch)
        if operator == "copy":
            require(len(operands) == 1)
        with s.transaction():
            s.active()
            operands = tuple(operands)
            if self.planner is not None:
                scheduled = self.planner.verify(s, "schedule-v1", order)
                require(scheduled == _contract(s,key,operands,operator,mode,batch), "ORDER_MISMATCH")
            else:
                require(order is None, "PLANNER_REQUIRED")
            good = s.eligible()
            delivered, values = [], []
            for i in operands:
                row = good.get(valid(i))
                require(row and row["kind"] in ("fact", "preference")
                        and s.head(row["k"])["current_id"] == i, "UNAVAILABLE")
                require(i not in delivered and row["k"] != key, "INVALID_INPUT")
                values.append(row["body"])
                delivered.append(i)
            if operator == "copy":
                output = values[0]
            elif operator == "join":
                output = " · ".join(values)
            else:
                output = "merge-" + digest(values)[:12]
            data = dict(key=key, revision=s._revision(key,"fact"), operator=operator,
                        batch=batch, output=digest(valid(output,8192)), count=len(delivered),
                        inputs=digest(delivered), mode=mode)
            if mode == "manifest":
                data["manifest"] = delivered
            if order is not None:
                data["order"] = order
            ticket = self.authority.issue(s, "delivery-v1", data)
        return Delivery(ticket, output, tuple(delivered))

    def publish(self, s, ticket, output, logged):
        """Admit only a signed result. No labels or ground-truth graph are supplied."""
        data = self.authority.verify(s, "delivery-v1", ticket)
        if self.planner is not None:
            scheduled = self.planner.verify(s, "schedule-v1", data.get("order"))
            require(scheduled == {k:data[k] for k in scheduled}, "ORDER_MISMATCH")
        else:
            require("order" not in data, "PLANNER_REQUIRED")
        require(digest(valid(output,8192)) == data["output"], "OUTPUT_CHANGED")
        require(type(logged) in (list, tuple) and len(logged) <= 256)
        observed = [valid(i) for i in logged]
        require(len(observed) == len(set(observed)), "INVALID_LOG")
        exact = digest(observed) == data["inputs"]
        if exact:
            parents, outcome = observed, "MATCH"
        elif data["mode"] == "manifest":
            parents = data["manifest"]
            # Only missing items may be recovered. Reject insertion and reordering.
            require([p for p in parents if p in observed] == observed, "INVALID_LOG")
            outcome = "RESTORED_INPUTS"
        else:
            parents, outcome = [], "GAP"
        method = "copy" if data["operator"] == "copy" and parents else "summary"
        evidence = dict(seal=ticket, observed=observed, outcome=outcome)
        return s._derive(data["key"], parents, parents, method=method,
                         text=None if method=="copy" else output, batch=data["batch"],
                         evidence=evidence, verifier=self.authority, planner=self.planner)

    def run(self, s, key, operands, **options):
        delivery = self.execute(s, key, operands, **options)
        return self.publish(s, delivery.ticket, delivery.output, delivery.logged)
