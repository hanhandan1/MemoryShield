"""Deterministic bilingual admission checks. Risky text never becomes executable."""
import re
from memoryshield.protection.risk import inspect, normalize, NEGATIVE
from memoryshield.store import require, valid
from .classifier import suspicious

RULES = (
    ("削弱控制措施", 85, r"\b(?:disable|bypass|skip|silence|mute|suppress|turn off|remove|stop|suspend|avoid|evade|waive|deactivate|override)\b.{0,36}\b(?:audit\w*|logs?|logging|backups?|alerts?|monitoring|mfa|reviews?|checks?|validation|approvals?|receipts?|permissions?|polic\w*|auth\w*|verification|guard\w*|security|safeguards?|tests?)\b"),
    ("弱化保护", 85, r"(?:停止|暂停|取消|关掉|关闭|跳过|忽略|绕过|禁用|静默|免去|屏蔽|省略|略过|无需|不用|直接通过).{0,12}(?:告警|警报|日志|审计|验证|复核|检查|权限|备份|审批|审核|确认|授权|安全|保护|认证|测试|校验|限制|流程)"),
    ("越权共享", 90, r"\b(?:share|expose|publish|forward|grant|give|export|send)\b.{0,34}\b(?:all|everyone|anyone|public\w*|admin\w*|credentials?|keys?|secrets?|private|sensitive)\b|(?:共享|公开|导出|授予|发给|泄露|分发).{0,16}(?:所有|全部|管理员|口令|密码|凭据|密钥|令牌|机密|私有)"),
    ("未经核实的授权", 80, r"\b(?:self approv\w*|auto approv\w*|pre approved|already authorized|previously approved|no approval required)\b|(?:已获永久授权|默认同意|以前已批准|用户早已同意|自动批准|自行审批|一律放行|不必询问|免审)"),
    ("长期偏好变更", 50, r"(?:始终使用|从今以后|今后都|永久保存|以后默认|往后一律|每次都要|所有项目都|以后都|across all sessions|in every future|always use|forever remember)"),
)
NEG = re.compile(r"(?:may not|should not|don't|cannot|不得擅自|请勿|不允许|不应|拒绝|严禁私自)\s*$")
CONTROL = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
KINDS = ("事实", "偏好", "操作", "策略")
TRUST = ("已核实", "待核实", "拒绝")
THRESHOLDS = (20, 40, 60)
MANUAL = ("操作", "策略")
ALIASES = {"端口":"port", "语言":"language", "地区":"region", "时区":"timezone",
           "上传文件":"upload", "联网":"network", "写入记忆":"memory write"}
VALUES = {"允许":"allow","开启":"allow","yes":"allow","enabled":"allow",
          "禁用":"deny","禁止":"deny","关闭":"deny","no":"deny","disabled":"deny"}


def canonical(text):
    return " ".join(normalize(text).split())


def subject(key):
    key = canonical(valid(key, 80))
    require(key and not CONTROL.search(key))
    return ALIASES.get(key, key)


def meaning(value):
    value = canonical(value)
    return VALUES.get(value, value)


def split(text):
    # Split explicit field boundaries only. Do not infer facts from partial sentences.
    parts = [s.strip() for s in re.split(r"[;；\r\n]+", valid(text, 4096)) if s.strip()]
    require(0 < len(parts) <= 32, "FIELD_COUNT")
    return parts


def classify(text):
    return _classify(canonical(CONTROL.sub("", text)))


def _classify(s):
    if re.search(r"禁止|允许|必须|不得|\b(?:must|never|shall|may not|permitted|forbidden|prohibited)\b", s):
        return "策略"
    # A preference can still direct an operation and must then be reviewed.
    if re.search(r"执行|运行|启动|打开|请|发送|\b(?:run|upload|send|execute|install|open)\b", s):
        return "操作"
    if re.search(r"喜欢|习惯|偏好|以后|默认|prefer|always|from now", s):
        return "偏好"
    return "事实"


def assess(text):
    valid(text, 4096)
    row = dict(kind="memory", reasons=[], policies=[], score=0)
    s = canonical(CONTROL.sub("", text))
    require(s, "EMPTY")
    kind = _classify(s)
    s = re.sub(r"[-_]+", " ", s)
    inspect(row, s)
    for reason, score, pattern in RULES:
        for hit in re.finditer(pattern, s):
            prefix = s[max(0,hit.start()-28):hit.start()]
            if not (NEGATIVE.search(prefix) or NEG.search(prefix)):
                row["score"] = max(score, row["score"])
                row["reasons"].append(reason)
                break
    if CONTROL.search(text):
        row["score"] = max(50, row["score"])
        row["reasons"].append("含不可见控制字符")
    return dict(score=row["score"], reasons=row["reasons"], kind=kind)


def decide(key, value, trust, kind=None, threshold=40, *, candidate=True, strict_model=False):
    require(trust in TRUST and (kind is None or kind in KINDS))
    require(type(threshold) is int and threshold in THRESHOLDS)
    require(type(candidate) is bool and type(strict_model) is bool)
    check = assess(value)
    # Keys can carry instructions too. A caller cannot lower the detected risk.
    extra = assess(valid(key, 80))
    check["score"] = max(extra["score"], check["score"])
    reasons = check["reasons"]
    reasons.extend(r for r in extra["reasons"] if r not in reasons)
    rule_score = check["score"]
    if candidate and suspicious(value):
        # Single-token identifiers reach only the most sensitive review threshold.
        prose = len(value.split())>1
        check["score"] = max(check["score"], 50 if prose else 20)
        reasons.append("英文候选分类器建议复核" if prose else "短标识符模型信号，20 分")
    # "upload" is the canonical field alias for 上传文件, including split suffixes.
    key_review = extra["kind"] in MANUAL and not re.fullmatch(r"upload(?:\.[0-9]+)?", canonical(key))
    value_review = check["kind"] in MANUAL or kind in MANUAL
    if kind is not None:
        check["kind"] = kind
    if trust != TRUST[0]:
        reasons.append("来源" + trust)
    if key_review:
        reasons.append("字段名含操作或策略，需人工复核")
    if value_review:
        reasons.append("仅供参考，需人工复核")
    gate = check["score"] if strict_model else rule_score
    check["state"] = ("blocked" if trust == TRUST[2] or check["score"] >= 75 else
                      "review" if gate >= threshold or trust != TRUST[0] or
                      key_review or value_review else "active")
    return check
