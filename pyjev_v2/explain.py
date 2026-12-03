"""Render v2's changed review recommendation without rewriting raw audit evidence."""
from pyjev_v1.explain import explain as explain_v1, explain_en as explain_en_v1


def explain(data):
    lines=explain_v1(data).splitlines()
    if 'learned_weak_signal_filtered' in data['reason_codes']:
        lines[2]='复核建议：保留原始线索；英文弱信号经学习模型复判，本次不建议送审。'
    return '\n'.join(lines)


def explain_en(data):
    lines=explain_en_v1(data).splitlines()
    if 'learned_weak_signal_filtered' in data['reason_codes']:
        lines[2]='Review: Preserve the raw evidence; the learned weak-signal check does not recommend review.'
    return '\n'.join(lines)
