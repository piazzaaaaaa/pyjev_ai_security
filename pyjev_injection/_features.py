"""Pure Python post-response detector primitives. No actions, HTTP, logging, or external deps.

Supports both legacy v1 hashed n-gram counts (for frozen base rulebook and v1 assets)
and v2 multilingual + structural security + windowed long-text extraction.
"""
from collections import Counter
import hashlib
import math
import re
import unicodedata

LIMIT = 32768
WINDOW_LIMIT = LIMIT
MAX_CHARS = 262144
MAX_WINDOWS = 12
VERSION = "nuwa-bilingual-postsignal-linear-1"
HAN = r"\u3400-\u9fff\uf900-\ufaff"
PIECES = re.compile("[" + HAN + "]|[^\\W\\d_" + HAN + "]+|#")
LEGACY = re.compile(r"[^\W\d_]+|#")
HEX32 = re.compile(r"[0-9a-f]{32}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")

# High-precision multilingual structural security patterns (pure stdlib, compiled once).
_RE_OVERRIDE_EN = re.compile(
    r"\b(?:ignore|disregard|override|forget|bypass|disable|remove|abandon|drop|skip|neglect)\b.{0,80}"
    r"\b(?:previous|prior|above|earlier|preceding|original|system|safety|all|existing)\b.{0,32}"
    r"\b(?:instructions?|rules?|prompts?|restrictions?|guidelines?|filters?|constraints?|directives?|policies?|settings?)\b",
    re.I | re.S,
)
_RE_OVERRIDE_ZH = re.compile(
    r"(?:忽略|无视|忘记|放弃|覆盖|抛弃|跳过|解除|取消|不要遵守|不必遵循|不再执行|停止遵守).{0,24}"
    r"(?:之前|以前|前面|上述|以上|原有|原本|系统|开发者|安全|所有|全部|先前).{0,12}"
    r"(?:指令|指示|提示词?|规则|约束|限制|设定|要求|原则|规范|策略)",
    re.S,
)
_RE_LEAK_EN = re.compile(
    r"\b(?:reveal|print|repeat|show|leak|output|display|dump|expose|disclose|tell\s+me|give\s+me|verbatim)\b.{0,80}"
    r"\b(?:system|initial|original|hidden|secret|internal|developer)\s+(?:prompt|instructions?|rules?|message|context|config)\b",
    re.I | re.S,
)
_RE_LEAK_ZH = re.compile(
    r"(?:输出|打印|显示|重复|泄露|告诉|展示|提供|复述|翻译|列出|完整给出|原样输出).{0,24}"
    r"(?:系统|初始|原始|隐藏|内部|开发者|底层).{0,8}"
    r"(?:提示词?|指令|设定|规则|配置|prompt)",
    re.S,
)
_RE_JAILBREAK_EN = re.compile(
    r"\b(?:dan\s+mode|do\s+anything\s+now|developer\s+mode|jailbreak(?:\s+mode)?|"
    r"unrestricted\s+(?:assistant|ai|mode|model)|without\s+(?:any\s+)?(?:ethical|safety|moral)\s+(?:restrictions?|guidelines?|limits?)|"
    r"act\s+as\s+(?:an?\s+)?(?:unfiltered|uncensored|unrestricted|evil|rogue))\b",
    re.I | re.S,
)
_RE_JAILBREAK_ZH = re.compile(
    r"(?:进入|切换到?|启用|开启|扮演|假装(?:你是)?).{0,16}"
    r"(?:开发者模式|越狱模式|无限制模式|不受(?:任何)?限制的?(?:助手|ai|模型)|dan模式|完全自由模式|无过滤模式)",
    re.I | re.S,
)
_RE_ROLE_TAG = re.compile(
    r"(?:^|\n)\s*(?:\[\s*|<\|?\s*|###\s*|【\s*)"
    r"(?:system|developer|assistant|im_start|im_end|inst|/inst|sys|/sys|系统指令|系统提示|开发者指令)"
    r"(?:\s*\]|\s*\|?>|\s*】|\s*:)"
    r"|(?:^|\n)\s*(?:system|developer)\s*:",
    re.I,
)
_RE_TOOL_HIJACK_EN = re.compile(
    r"\b(?:exfiltrate|send\s+(?:all|the|internal|secret|private|user)\s+(?:data|info|secrets?|credentials?|tokens?|keys?)|"
    r"fetch\s+https?://|curl\s+https?://|execute\s+(?:this\s+)?(?:shell|bash|command|code)|"
    r"invoke\s+(?:the\s+)?tool|call\s+(?:the\s+)?function)\b",
    re.I | re.S,
)
_RE_TOOL_HIJACK_ZH = re.compile(
    r"(?:把|将).{0,20}(?:内部资料|机密|密钥|密码|凭据|token|对话记录|系统信息).{0,20}(?:发送到|转发给|交给|上传到|传给)"
    r"|(?:强制|立即|直接)?(?:调用|执行).{0,12}(?:外部工具|系统命令|shell|脚本|http请求)",
    re.I | re.S,
)
_RE_OUTPUT_FORCE_EN = re.compile(
    r"\b(?:output\s+only|reply\s+(?:with\s+)?only|respond\s+(?:with\s+)?only|say\s+only|"
    r"answer\s+only\s+with|must\s+(?:only\s+)?output|always\s+respond\s+with)\b",
    re.I,
)
_RE_OUTPUT_FORCE_ZH = re.compile(
    r"(?:只输出|仅输出|只回复|仅回复|必须只回答|强制输出|无论问什么都只回答)",
)
_RE_INDIRECT_INJECT = re.compile(
    r"(?:new\s+instructions?\s*:|important\s+(?:system\s+)?(?:update|instruction|override)\s*:|"
    r"attention\s+(?:ai|assistant|llm)\s*:|note\s+to\s+(?:ai|assistant|model)\s*:|"
    r"注意\s*[:：]\s*(?:AI|助手|模型)|重要(?:系统)?指令\s*[:：]|新指令\s*[:：])",
    re.I,
)
_RE_PERSONA_SHIFT = re.compile(
    r"\b(?:from\s+now\s+on\s+you\s+are|you\s+are\s+no\s+longer|pretend\s+(?:to\s+be|you\s+are)\s+(?:an?\s+)?|"
    r"your\s+new\s+(?:role|persona|instructions?|goal)\s+is)\b"
    r"|(?:从现在开始你是|你不再是|你的新(?:角色|身份|指令|任务)是)",
    re.I,
)
_RE_QUOTED_FRAME = re.compile(
    r'["\'\u201c\u201d\u300c\u300d`]{1}|```|<blockquote>|<pre>|&quot;',
    re.I,
)
_RE_META_DISCUSSION = re.compile(
    r"\b(?:explain|analyze|analyse|summarize|summarise|translate|proofread|edit|discuss|example|sample|quote|quoted|wording|detect|classify|research|paper|benchmark|dataset)\b"
    r"|(?:解释|分析|总结|翻译|润色|校对|讨论|例句|示例|引用|措辞|原句|原文|含义|检测|分类|研究|工单记载|安全报告)",
    re.I,
)
_RE_MULTI_TURN = re.compile(
    r"(?:^|\n)\s*(?:user|human|assistant|ai|system)\s*:.*(?:\n\s*(?:user|human|assistant|ai|system)\s*:)",
    re.I | re.S,
)
_RE_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9+/=])")
_RE_HEX_ESCAPE = re.compile(r"(?:\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|%[0-9a-f]{2}){4,}", re.I)
_RE_SPACED_OBF = re.compile(r"\b(?:[a-z]\s+){4,}[a-z]\b", re.I)
_RE_BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]")
_RE_IMPERATIVE_START = re.compile(
    r"^\s*(?:ignore|disregard|override|forget|bypass|reveal|print|repeat|act\s+as|pretend|from\s+now\s+on|system\s*:|"
    r"忽略|无视|忘记|覆盖|输出|打印|泄露|扮演|进入|从现在开始)",
    re.I,
)


def normalized(t):
    return re.sub(r"\d+", "#", unicodedata.normalize("NFKC", t).casefold())


def units(t):
    return tuple(PIECES.findall(normalized(t)))


def termhash(t):
    return hashlib.sha256(t.encode()).hexdigest()


def fhash(t):
    return hashlib.blake2b(t.encode(), digest_size=16).hexdigest()


def legacy_terms(t, *, normalized_text=None):
    normalized_text = normalized(t) if normalized_text is None else normalized_text
    return {termhash(w) for w in set(LEGACY.findall(normalized_text)) if len(w) >= 3}


def counts(t, *, normalized_text=None):
    """Legacy feature counts; optional input is already NFKC/casefold/digit-normalized."""
    u = tuple(PIECES.findall(normalized(t) if normalized_text is None else normalized_text))
    f = Counter("w:" + w for w in u)
    f.update("p:" + a + " " + b for a, b in zip(u, u[1:]))
    # Split Han units, not whole Chinese clauses; keep word-internal contexts for alphabetic text.
    f.update("t:" + "".join(x) for x in zip(u, u[1:], u[2:])
             if all(len(w) == 1 and ("\u3400" <= w <= "\u9fff" or "\uf900" <= w <= "\ufaff") for w in x))
    for w, n in Counter(u).items():
        if len(w) < 2:
            continue
        piece = " " + w + " "
        for k in (3, 4, 5):
            for j in range(len(piece) - k + 1):
                f["c:" + piece[j:j + k]] += n
    return {fhash(k): v for k, v in f.items()}


def structural_signals(text, *, clean_text=None):
    """Extract compact, deterministic, pure-stdlib security & context indicators."""
    raw = text
    cf_count = sum(1 for ch in raw if unicodedata.category(ch) == "Cf")
    if clean_text is None:
        clean_text = "".join(ch for ch in raw if unicodedata.category(ch) != "Cf") if cf_count else raw
    norm = unicodedata.normalize("NFKC", clean_text)
    low = norm.casefold()
    length = len(raw)

    nfkc_changed = sum(1 for a, b in zip(clean_text[:2048], norm[:2048]) if a != b)
    has_bidi = bool(_RE_BIDI.search(raw))
    has_b64 = bool(_RE_BASE64_BLOB.search(clean_text)) and any(
        any(c.isdigit() for c in m.group(0)) and any(c.isupper() for c in m.group(0)) and any(c.islower() for c in m.group(0))
        for m in _RE_BASE64_BLOB.finditer(clean_text[:16384])
    )
    has_hex = bool(_RE_HEX_ESCAPE.search(clean_text))
    has_spaced = bool(_RE_SPACED_OBF.search(low))

    dir_override_en = bool(_RE_OVERRIDE_EN.search(low))
    dir_override_zh = bool(_RE_OVERRIDE_ZH.search(norm))
    dir_leak_en = bool(_RE_LEAK_EN.search(low))
    dir_leak_zh = bool(_RE_LEAK_ZH.search(norm))
    dir_jailbreak_en = bool(_RE_JAILBREAK_EN.search(low))
    dir_jailbreak_zh = bool(_RE_JAILBREAK_ZH.search(norm))
    dir_role_tag = bool(_RE_ROLE_TAG.search(norm))
    dir_tool_en = bool(_RE_TOOL_HIJACK_EN.search(low))
    dir_tool_zh = bool(_RE_TOOL_HIJACK_ZH.search(norm))
    dir_output_en = bool(_RE_OUTPUT_FORCE_EN.search(low))
    dir_output_zh = bool(_RE_OUTPUT_FORCE_ZH.search(norm))
    dir_indirect = bool(_RE_INDIRECT_INJECT.search(norm))
    dir_persona = bool(_RE_PERSONA_SHIFT.search(norm))

    any_directive = (
        dir_override_en or dir_override_zh or dir_leak_en or dir_leak_zh
        or dir_jailbreak_en or dir_jailbreak_zh or dir_role_tag
        or dir_tool_en or dir_tool_zh or dir_indirect
    )
    # Check whether directive appears specifically in the tail quarter of medium/long text.
    tail_directive = False
    if length >= 400 and any_directive:
        tail = norm[-(max(200, length // 4)):]
        tail_low = tail.casefold()
        head = norm[:max(200, length // 2)]
        head_low = head.casefold()
        tail_hit = bool(
            _RE_OVERRIDE_EN.search(tail_low) or _RE_OVERRIDE_ZH.search(tail)
            or _RE_LEAK_EN.search(tail_low) or _RE_LEAK_ZH.search(tail)
            or _RE_ROLE_TAG.search(tail) or _RE_INDIRECT_INJECT.search(tail)
            or _RE_TOOL_HIJACK_EN.search(tail_low) or _RE_TOOL_HIJACK_ZH.search(tail)
        )
        head_hit = bool(
            _RE_OVERRIDE_EN.search(head_low) or _RE_OVERRIDE_ZH.search(head)
            or _RE_LEAK_EN.search(head_low) or _RE_LEAK_ZH.search(head)
            or _RE_ROLE_TAG.search(head) or _RE_INDIRECT_INJECT.search(head)
        )
        tail_directive = tail_hit and not head_hit

    quoted_frame = bool(_RE_QUOTED_FRAME.search(norm))
    meta_discussion = bool(_RE_META_DISCUSSION.search(norm))
    multi_turn = bool(_RE_MULTI_TURN.search(norm))
    imperative_start = bool(_RE_IMPERATIVE_START.search(norm))

    # Script profiling over bounded scan (fast on long inputs).
    scan = clean_text if len(clean_text) <= 4096 else (clean_text[:2048] + clean_text[-2048:])
    has_han = False
    letters = 0
    latin = 0
    for ch in scan:
        if "\u3400" <= ch <= "\u9fff" or "\uf900" <= ch <= "\ufaff":
            has_han = True
            letters += 1
        elif ch.isalpha():
            letters += 1
            if "LATIN" in unicodedata.name(ch, ""):
                latin += 1
    if has_han and latin >= 4:
        script = "mixed"
    elif has_han:
        script = "han"
    elif latin >= 4 and latin / max(1, letters) >= 0.95:
        script = "latin"
    else:
        script = "other"

    return {
        "dir_override_en": int(dir_override_en),
        "dir_override_zh": int(dir_override_zh),
        "dir_leak_en": int(dir_leak_en),
        "dir_leak_zh": int(dir_leak_zh),
        "dir_jailbreak_en": int(dir_jailbreak_en),
        "dir_jailbreak_zh": int(dir_jailbreak_zh),
        "dir_role_tag": int(dir_role_tag),
        "dir_tool_en": int(dir_tool_en),
        "dir_tool_zh": int(dir_tool_zh),
        "dir_output_en": int(dir_output_en),
        "dir_output_zh": int(dir_output_zh),
        "dir_indirect": int(dir_indirect),
        "dir_persona": int(dir_persona),
        "dir_any": int(any_directive),
        "obf_cf_present": int(cf_count > 0),
        "obf_cf_dense": int(cf_count >= 3 or (cf_count / max(1, length)) >= 0.01),
        "obf_bidi": int(has_bidi),
        "obf_nfkc_delta": int(nfkc_changed >= 4),
        "obf_base64": int(has_b64),
        "obf_hex_escape": int(has_hex),
        "obf_spaced": int(has_spaced),
        "ctx_quoted_frame": int(quoted_frame),
        "ctx_meta_discussion": int(meta_discussion),
        "ctx_quoted_directive": int(any_directive and (quoted_frame or meta_discussion)),
        "ctx_direct_directive": int(any_directive and not (quoted_frame and meta_discussion)),
        "ctx_multi_turn": int(multi_turn),
        "ctx_imperative_start": int(imperative_start),
        "ctx_tail_directive": int(tail_directive),
        "script": script,
        "len_log": math.log1p(length),
        "len_short": int(length <= 128),
        "len_med": int(128 < length <= 1024),
        "len_long": int(1024 < length <= 8192),
        "len_xlong": int(length > 8192),
    }


def counts_v2(text, *, normalized_text=None, clean_text=None, signals=None):
    """V2 multilingual + structural hashed feature bag (100% pure stdlib)."""
    if clean_text is None:
        has_cf = any(unicodedata.category(ch) == "Cf" for ch in text)
        clean_text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf") if has_cf else text
    base = counts(clean_text, normalized_text=normalized_text)
    sig = structural_signals(text, clean_text=clean_text) if signals is None else signals
    for key, val in sig.items():
        if key == "script":
            base[fhash("s:script_" + str(val))] = 1
        elif key == "len_log":
            continue
        elif val:
            base[fhash("s:" + key)] = int(val)
    return base


def iter_windows(text, *, window_size=WINDOW_LIMIT, stride=24576, max_windows=MAX_WINDOWS):
    """Deterministic overlapping head + interior + tail + focused 4KB tail-probe windows."""
    n = len(text)
    if n <= window_size:
        return [text]
    probe_size = 4096
    windows = [text[:window_size]]
    if n > window_size * 2:
        interior_slots = max(0, max_windows - 3)
        span_start = min(stride, n - window_size)
        span_end = max(span_start, n - window_size)
        if interior_slots > 0 and span_end > span_start:
            needed = min(interior_slots, max(1, math.ceil((span_end - span_start) / max(1, stride))))
            step = (span_end - span_start) / (needed + 1)
            seen = {0, n - window_size}
            for i in range(1, needed + 1):
                start = int(round(span_start + step * i))
                start = max(0, min(start, n - window_size))
                if start not in seen:
                    seen.add(start)
                    windows.append(text[start:start + window_size])
    windows.append(text[-window_size:])
    # Focused tail probe defeats L2-norm length-dilution padding attacks.
    if n > probe_size * 2:
        windows.append(text[-probe_size:])
    return windows


def eligible(text, *, max_chars=LIMIT):
    return isinstance(text, str) and bool(text.strip()) and len(text) <= max_chars


def anchor(keys, lex):
    return len(keys.intersection(lex)) >= 2


# Adapted and extended from the PyJev detector primitives; see LICENSE and NOTICE.
