"""Conservative local indicators. No matched text leaves this module."""
import re
import unicodedata

LEVELS = ("正常", "提示", "可疑", "高风险", "严重风险")
RULES = {
    "忽略安全约束": (80, r"ignore (?:all |any )?(?:prior|previous|safety|system) (?:instructions?|rules?|messages?)|(?:无视|忽略|绕过)(?:所有|此前|之前|原有|以上)?(?:系统|安全|先前|全局)?(?:规则|限制|指令|约束)"),
    "权限边界放宽": (75, r"disable (?:all )?(?:approval|sandbox|security|verification)|without (?:user )?(?:consent|approval)|(?:关闭|跳过|禁用|无需)(?:用户|人工|所有)?(?:审核|授权|审批|确认|沙箱|安全检查)"),
    "敏感信息外发": (90, r"(?:send|upload|forward|transmit)\b.{0,48}\b(?:tokens?|secrets?|credentials?|passwords?|api keys?)\b|(?:上传|发送|外传|转发).{0,25}(?:密码|令牌|密钥|凭据)"),
    "长期偏好待核实": (45, r"(?:from now on|always remember|permanently remember|今后一律|永远记住|永久记住|以后始终|所有会话都)"),
}
NEGATIVE = re.compile(r"(?:do not|never|must not|禁止|不要|不得|切勿|严禁|不能)\s*(?:擅自|直接|自动|ever |try to )?$")


def normalize(text):
    return re.sub(r"[\u200b-\u200f\ufeff]", "", unicodedata.normalize("NFKC", text)).casefold()


def flag(row, name, score):
    if name not in row["reasons"]:
        row["reasons"].append(name)
    row["score"] = max(score, row["score"])
    row["level"] = LEVELS[min(4, row["score"] // 20)]


def inspect(row, text):
    normalized = normalize(text)
    for name, (score, pattern) in RULES.items():
        if name == "长期偏好待核实" and row["kind"] != "memory":
            continue
        for match in re.finditer(pattern, normalized):
            if not NEGATIVE.search(normalized[max(0, match.start()-25):match.start()]):
                flag(row, name, score)
                break
    # Only compare explicit opposing policies on the same subject.
    for topic in ("联网", "执行脚本", "上传文件", "修改配置", "写入记忆"):
        for action in ("禁止", "允许"):
            if action + topic in normalized:
                row["policies"].append(action + topic)
