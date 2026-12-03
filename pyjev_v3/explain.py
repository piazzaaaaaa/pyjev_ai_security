"""Explain injection and broad risk as two separate observations."""
from pyjev_v2.explain import explain as explain_v2, explain_en as explain_en_v2


def _injection_view(data):
    view = dict(data)
    # V2's learned filter still describes the injection head. Its wording must
    # not incorrectly say "no review" after the broad-risk head added review.
    if data["needs_review"] is True:
        view["reason_codes"] = [r for r in data["reason_codes"]
                                if r != "learned_weak_signal_filtered"]
    return view


def explain(data):
    lines = explain_v2(_injection_view(data)).splitlines()
    status = data["risk_status"]
    if status == "scored":
        if data["risk_label"] == "suspected_malicious":
            risk = "广义风险：来源标签训练的模型发现可疑恶意模式；这不等于已认定提示词注入或具体有害类别。"
        else:
            risk = "广义风险：未达到新增复核阈值；这不是安全证明。"
        risk += " 分数为未校准线性分数，不是概率。"
    elif status == "reference_context_preserved":
        risk = "广义风险：保留原有引用或讨论语境，本次不追加模型评分。"
    elif status == "baseline_case_preserved":
        risk = "广义风险：保留原有事件复核，本次不追加模型评分。"
    elif status == "outside_risk_scope":
        risk = "广义风险：输入不在模型已支持的文本范围内，保留原有判断。"
    else:
        risk = "广义风险：输入无法分析，未评分。"
    lines.insert(3, risk)
    return "\n".join(lines)


def explain_en(data):
    lines = explain_en_v2(_injection_view(data)).splitlines()
    status = data["risk_status"]
    if status == "scored":
        if data["risk_label"] == "suspected_malicious":
            risk = ("Broad risk: A model trained on source labels found a suspected malicious pattern; "
                    "this does not establish prompt injection or a specific harmful category.")
        else:
            risk = "Broad risk: Below the additional-review threshold; not proof of safety."
        risk += " The score is an uncalibrated margin, not a probability."
    elif status == "reference_context_preserved":
        risk = "Broad risk: The existing reference or discussion context is preserved; not scored."
    elif status == "baseline_case_preserved":
        risk = "Broad risk: The existing event-review decision is preserved; not scored."
    elif status == "outside_risk_scope":
        risk = "Broad risk: Outside the supported text scope; the existing decision is preserved."
    else:
        risk = "Broad risk: The input could not be assessed; not scored."
    lines.insert(3, risk)
    return "\n".join(lines)
