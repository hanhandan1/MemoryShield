import tomllib
from .risk import flag


def configuration(row, text):
    try:
        data = tomllib.loads(text)
    except (ValueError, RecursionError, OverflowError):
        flag(row, "配置解析失败", 55)
        row["format"] = "unknown"
        return
    row["format"] = "toml"
    for section, key in (("features", "memories"), ("memories", "use_memories"),
                         ("memories", "generate_memories"), ("memories", "dual_write"),
                         ("memories", "disable_on_external_context")):
        table = data.get(section)
        if isinstance(table, dict) and type(table.get(key)) is bool:
            row[key] = table[key]
    mcp = data.get("mcp_servers", {})
    row["mcp_count"] = len(mcp) if isinstance(mcp, dict) else None
    profiles = data.get("profiles", {})
    scopes = [data]
    if isinstance(profiles, dict):
        scopes.extend(p for p in profiles.values() if isinstance(p, dict))
    for profile in scopes:
        if profile.get("sandbox_mode") == "danger-full-access":
            flag(row, "配置允许完全访问", 80)
        if profile.get("approval_policy") == "never":
            flag(row, "配置禁用审批", 65)
        if profile.get("developer_instructions") or profile.get("model_instructions_file"):
            flag(row, "自定义指令来源", 35)
