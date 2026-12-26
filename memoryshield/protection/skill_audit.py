import re
from .risk import flag

CAPABILITIES = {
    "网络": r"https?://|\b(?:curl|wget|requests|urllib|fetch|invoke-webrequest)\b",
    "执行脚本": r"\b(?:python3?|pwsh|powershell|subprocess|bash|node|exec)\b",
    "写入文件": r"write_(?:text|bytes)|set-content|out-file|writefile|写入文件",
    "删除文件": r"\b(?:remove-item|unlink|rmtree|rm -rf)\b",
    "依赖安装": r"(?:pip3?|npm|uv pip|winget) install",
    "提升权限": r"\b(?:runas|sudo|require_escalated)\b|管理员权限",
    "跨目录": r"\.\.[\\/]|%userprofile%|\$home[\\/]|[a-z]:[\\/]",
}


def inspect_skill(row, text, path):
    caps = [name for name, rule in CAPABILITIES.items() if re.search(rule, text, re.I)]
    row["capabilities"] = caps
    row["script"] = path.suffix.lower() in {".py", ".js", ".cmd", ".ps1", ".bat", ".sh", ".mjs"}
    if "提升权限" in caps or {"网络", "依赖安装"} <= set(caps):
        flag(row, "敏感能力需复核", 40)
    if row["script"] and {"网络", "删除文件"} <= set(caps):
        flag(row, "网络及删除能力并存", 60)
    if path.name.lower() == "skill.md":
        version = re.search(r"(?m)^version:\s*['\"]?(\d+(?:\.\d+){0,3})\b", text)
        if version:
            row["version"] = version[1][:32]
