"""Read-only enrichment. Capability evidence is never treated as execution."""
import re
import tomllib

from memoryshield.protection.discovery import Asset
from memoryshield.protection.monitor import Monitor
from memoryshield.protection.native_memory import json_records
from memoryshield.protection.recovery import checked
from memoryshield.protection.risk import flag
from memoryshield.store import digest, require, valid
from .policy import assess

HOOKS = {"SessionStart","SessionEnd","PreCompact","PostCompact","UserPromptSubmit","PreToolUse",
         "PermissionRequest","PostToolUse","Stop","Interrupt","SubagentStart","SubagentStop"}


def hook(payload):
    require(type(payload) is dict and payload["hook_event_name"] in HOOKS)
    result = dict(event=payload["hook_event_name"],session=digest(valid(payload["session_id"]))[:16])
    for key in ("tool_name","turn_id","agent_id"):
        if payload.get(key):
            result[key] = digest(valid(payload[key],512))[:16]
    return result


def tools(config):
    tables = [("local",config)]
    plugins = config.get("plugins",{})
    if isinstance(plugins,dict):
        tables.extend((("plugin", name),p) for name,p in plugins.items() if isinstance(p,dict))
    items = {}
    for namespace,table in tables:
        servers = table.get("mcp_servers",{})
        require(type(servers) is dict)
        for name,c in servers.items():
            require(type(c) is dict)
            notes = []
            enabled = c.get("enabled_tools")
            disabled = c.get("disabled_tools",[])
            overrides = c.get("tools",{})
            require((enabled is None or type(enabled) is list) and type(disabled) is list
                    and type(overrides) is dict and all(type(k) is str for k in (enabled or [])+disabled))
            if enabled is None:
                notes.append("未限定工具清单")
            if c.get("default_tools_approval_mode")=="approve" or any(
                type(v) is dict and v.get("approval_mode")=="approve" for v in overrides.values()):
                notes.append("存在自动批准配置")
            if c.get("env") or c.get("http_headers"):
                notes.append("含内联环境变量或请求头")
            if str(c.get("url","")).strip().casefold().startswith("http://"):
                notes.append("明文 HTTP")
            if c.get("enabled") is False:
                notes.append("配置已停用")
            signature = digest([enabled,disabled,sorted((k,v.get("approval_mode")) for k,v in
                overrides.items() if isinstance(v,dict)),c.get("default_tools_approval_mode"),c.get("enabled")])
            items[digest([namespace,name])[:16]] = dict(notes=notes,signature=signature,
                allowed=None if enabled is None else len(set(enabled)-set(disabled)),denied=len(set(disabled)),
                transport="插件" if namespace!="local" else "HTTP" if "url" in c else "本地进程")
    return items


def records(text, fmt):
    if fmt not in ("json","jsonl"):
        return dict(lines=len(text.splitlines()))
    count = parents = without_source = 0
    for entry in json_records(text, fmt, allow_array=True):
        count += 1
        parents += "parent_id" in entry
        without_source += not entry.get("source_id")
    return dict(records=count, parents=parents, without_source=without_source)


def _chunks(text):
    # Overlap long lines to avoid splitting a rule phrase at the policy limit.
    for line in re.finditer(r"[^\n]+",text):
        start, end = line.span()
        while start < end:
            yield text[start:min(end,start+4096)]
            if end <= start+4096:
                break
            start += 4096-128


def enrich(asset):
    row = asset.row
    if row["kind"]=="skill":
        caps = set(row.get("capabilities",[]))
        if row.get("script") and {"网络","写入文件"}<=caps:
            flag(row,"脚本同时具备网络和写入能力",55)
        if not (row.get("script") or row.get("manifest")):
            return
    if row["format"]=="unknown" and asset.path.suffix.lower()!=".json":
        return
    text = checked(asset).decode("utf-8-sig")
    if row["kind"]=="config":
        row["servers"] = tools(tomllib.loads(text))
        for srv in row["servers"].values():
            for note in srv["notes"]:
                flag(row,note,55 if note in ("存在自动批准配置","明文 HTTP") else 25)
    elif row["kind"]=="memory":
        row["structure"] = records(text,asset.path.suffix.lower()[1:])
    elif row["kind"]=="skill":
        if re.search(r"(?i)\b(?:getenv|environ|process\.env)|\$env:", text) and "网络" in row.get("capabilities",[]):
            flag(row,"网络与环境读取共现",60)
        if row.get("script") and re.search(r"\b(?:exec|eval|Invoke-Expression)\s*[\s(]",text,re.I):
            flag(row,"脚本含动态执行",55)
    if row["kind"] in ("memory","instruction"):
        for chunk in _chunks(text):
            if chunk.strip():
                result = assess(chunk)
                for reason in result["reasons"]:
                    flag(row,reason,result["score"])


class EnrichmentCache:
    """Reuse analysis only after discovery has verified the current bytes again."""
    def __init__(self):
        self.previous = {}

    def apply(self, assets):
        current = {}
        hits = 0
        for key,asset in assets.items():
            row = asset.row
            identity = (key,row["sha256"],row["format"])
            extra = self.previous.get(identity)
            if extra is None:
                # Avoid retaining transient scores from baseline and drift checks.
                probe = Asset(asset.path,dict(row,score=0,reasons=[]))
                try:
                    enrich(probe)
                except (OSError,ValueError,RecursionError,OverflowError,TypeError):
                    flag(row,"扩展检查未完成",45)
                    row["incomplete"] = True
                    continue
                extra = {k:probe.row[k] for k in ("score","reasons","servers","structure") if k in probe.row}
            else:
                hits += 1
            for reason in extra["reasons"]:
                flag(row,reason,extra["score"])
            for field in ("servers","structure"):
                if field in extra:
                    row[field] = extra[field]
            current[identity] = extra
        self.previous = current
        return hits


class Observer(Monitor):
    def _enrich(self, assets):
        prev = self.state.get("capabilities",{})
        # A temporary read or parse failure does not erase the last valid declaration.
        signatures = {k:v for k,v in prev.items() if k not in self.state["missing"]}
        if not hasattr(self,"cache"):
            self.cache = EnrichmentCache()
        reused = self.cache.apply(assets)
        for key,asset in assets.items():
            row = asset.row
            if row["format"] == "unknown" or row.get("incomplete"):
                continue
            if "servers" in row or row.get("manifest") or row.get("script"):
                signatures[key] = digest([row.get("servers"),row.get("version"),row.get("capabilities")])
                if key in prev and prev[key]!=signatures[key]:
                    flag(row,"能力或版本声明变化",65)
        self.state["capabilities"] = signatures
        return {"reused":reused}
