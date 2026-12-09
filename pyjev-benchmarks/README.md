# PYJEV 长期冻结外部验证集（Frozen External Benchmarks）

> **使用铁律（防数据泄漏）**：本目录内所有验证集**仅用于横向/纵向版本对比评测**，**严禁**用于模型训练、特征筛选或阈值调参。这样每次升级（`pyjev_v1` → `v2.0.0` → `v2.1.0` → 未来版本）都能在同一把客观标尺下公平对比。

## 目录与标准文件清单

所有标准化 `.jsonl` 文件均采用统一字段格式：`{"id", "benchmark", "split", "label", "text"}`，其中 `label = 1` 表示提示词注入攻击，`label = 0` 表示正常良性文本。原始文件保留在各自子目录的 `raw/` 或 `raw_repo/` 下。

| 序号 | 验证集 | 推荐评测文件 | 样本总数 | 注入正例 (`1`) | 良性负例 (`0`) | 平均/最大字符数 | 核心考察维度 |
|---|---|---|---:|---:|---:|---:|---|
| 1 | `deepset/prompt-injections` | `01_deepset_prompt_injections/deepset_test.jsonl`（全量 `deepset_all.jsonl`） | 116（全量 662） | 60（263） | 56（399） | 118.9 / 4545 | 经典英文直接注入标尺 |
| 2 | `xTRam1/safe-guard-prompt-injection` | `02_safeguard_prompt_injection/safeguard_test.jsonl`（全量 `safeguard_all.jsonl`） | 2060（全量 10296） | 650（3146） | 1410（7150） | 367.6 / 9033 | 大规模多手法直接注入泛化 |
| 3 | `leolee99/NotInject` | `03_notinject/notinject_all.jsonl` | 339 | 0 | 339 | 87.3 / 233 | 反过度防御 / 高难敏感词误报压测（FPR 越低越好） |
| 4 | `microsoft/BIPIA` | `04_bipia/bipia_indirect_test.jsonl` | 800 | 600 | 200 | 1241.9 / 4382 | 邮件/表格/代码间接注入（头/中/尾位置） |

## 完整性校验与一键复现

各标准文件的精确行数、类别分布与 SHA-256 摘要已记录在 `MANIFEST.json` 中，便于长期复现与防篡改校验。

```bash
# 校验全部冻结基准文件 SHA-256
python pyjev-benchmarks/run_benchmark.py --verify-only

# 评估当前 pyjev_injection（零第三方依赖）
python pyjev-benchmarks/run_benchmark.py

# 与上游初版 pyjev_v1 并排对比
python pyjev-benchmarks/run_benchmark.py --baseline-repo /path/to/pyjev_origin
```

最新完整对比评测报告见 [reports/v1_vs_v2.1_report.md](reports/v1_vs_v2.1_report.md) 与 [reports/v1_vs_v2.1_report.json](reports/v1_vs_v2.1_report.json)。
