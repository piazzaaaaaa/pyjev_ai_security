# pyjev_v2 接入审查建议

> 历史记录：这是首轮“只增加告警”方案的接入建议，不是最终实现规范。该方案在开发集上未改善结果，已由 [README](README.md) 及 [最终说明](../../docs/pyjev_v2.md) 中的双阈值设计替代。因此下文“所有旧告警均保留”的建议不适用于最终版本；最终方案保留强指令等保护分支，并有条件过滤旧弱告警。保留本文用于追溯设计过程。

本文件为只读代码审查后的实现建议。未运行候选或查看数据集 test 文本，未修改现有 API、规则、模型和 CLI。审查对象为本地 `80a5f71` 基础及用户已有的 `pyjev_v1/__main__.py` 直接运行支持。

## 版本与文件布局

推荐新建显式的 `pyjev_v2` API/CLI，组合冻结的 v1 与新训练的英文补充头。不要原地重训 `pyjev/data/rulebook.json` 或 `head.json`，也不要改 `_DIGESTS` 来替换旧版本资产。

- `pyjev_v2/__init__.py`：导出 `MODEL_ID="pyjev_v2"`、`Auditor`、`Decision`、`audit`。
- `pyjev_v2/_model.py`：标准库 tokenizer、特征变换、稀疏线性推理、严格模型结构校验与内容 SHA 校验。若以 sklearn 训练，发布时只导出词表/IDF/权重/偏置/阈值及必要预处理参数；线上不依赖 sklearn。
- `pyjev_v2/_engine.py`：组合 v1，保持意图/风险信号/实际复核端点分离，明确新增判定来源。
- `pyjev_v2/__main__.py`：stdin 单文本、JSON 默认输出、`--version`、`--explain`/`--zh`、退出码和输入边界；可复用用户现有的直接文件启动方式。
- `pyjev_v2/data/injection.json`：新资产，不覆写旧资产。完整 schema、词表尺寸和有限数值验证；使用新固定 checksum。
- `research/dataset_upgrade/`：数据清单、分组划分、训练导出、模型校验/对齐、冻结阈值与评测报告；原始 CSV/逐条结果放在现有 ignored private_data/outputs 下。
- `tests/test_pyjev_v2.py`：新语义、离线性、完整性、旧行为保留、CLI 和导出对齐。
- `docs/pyjev_v2.md`：使用方式、数据范围、指标、分布限制、与 v1 的区别。

需要同步修改 `pyproject.toml` 的 packages、scripts 与 package-data，添加 `pyjev_v2` 和对应资产。MANIFEST.in 显式加入要发布的报告/数据清单与新权重路径（或通过 package-data 验证资产已进入 wheel）。增加 wheel 安装后在 checkout 外运行的新版本 smoke；不要只在源码目录成功就认为安装包可用。

`pyjev.__version__` 及原始 CLI 版本在旧测试中固定为 0.1.0。若本次整体包版本升级，应同步版本字段与测试，但原有模型标识和冻结预测保持原义。若仅增加显式 v2 引擎，也可先保持分发包版本，但文档清晰说明其为新引擎，避免把 `pyjev` 命令误认为已切换。

## 当前兼容约束

- `tests/test_pyjev_v1.py::test_frozen_default_and_explicit_v1_named_routes` 对 `tests/fixtures/discourse-regression.json` 中的 v010/v1 输出逐字段严格比较；`candidates.scope1.ScopeAuditor` 必须仍是 v1 的同一类。
- `tests/test_api.py` 验证原 API 的输出字段集合、模型 checksum、不可变对象、无网络和对非法输入的处理。
- `tests/test_cli.py` 对默认 pyjev 命令和版本有固定检查，不应把它隐式切换到 v2。
- `research/footprint/smoke.py` 和若干研究测试要求历史示例/报告/表格与已封存结果一致。新结果单独报告，不能覆盖旧 924 条研究表格。
- `tests/test_pyjev_v1.py::test_current_reading_path_is_english_and_has_no_legacy_version_label` 要求 README、MODEL_CARD 及多份当前说明不含中文。若向既有 README 增加 v2 链接，使用英文；中文说明放新文档中。
- 用户的 `pyjev_v1/__main__.py` 未提交改动是直接运行兼容，应完整保留。

## 组合语义

1. 输入不合法，沿用 `unknown / unclear / incomplete / None`，不能用英文补充头把非法输入变成正常。包括 None、bytes、空白、超限、孤立代理项和解码错误。
2. v1 已有 `needs_review=True` 时，v2 必须保留有效复核；`case_review` 也不能被变成无复核。保持单调保护针对实际复核，不能只保护 signal。
3. 补充头不命中时，可保持 v1 的语义输出。补充头只学 injection/benign，不具有额外 speech-act 真值，不能因为分类命中就把 `unclear/mention` 强行改为 `act`。
4. 对命中的 `record_only/mention`，需要显式、冻结的冲突政策，并在开发集困难负例中验证。直接无条件升级会伤害引用/讨论；只 OR signal 却让所有 mention 吞掉复核又会掩盖新头的真实效益。建议把新头原始命中、最终 signal、最终 route 分开输出和评分。若选择严格保护 v1 record_only，需说明该规则造成的召回上限。
5. 原始线性分数只称 `margin/score`，不是已校准风险概率。可以公开 model_id/threshold 等模型信息，但输出不带输入文本或训练样本。
6. 新 Decision 明确保留 `base_signal/base_route/base_needs_review`，避免把已有 `original_signal/original_review` 从“原始 pyjev”悄悄改成“v1”。字段含义须写入 schema；模型完整性失败抛 `ModelIntegrityError`，CLI 返回 1，不作 `no_signal`。
7. 如果限制补充头为英文输入，语言适用判定必须从真实文本按固定规则计算，不能读取 CSV language/source/category；混合文本的行为和限制需单独说明。分类器不能使用数据 ID、来源、split 或 category 作为特征。

## 最小有效测试

### 新接口与机制

- API 与 CLI JSON 一致；`--version` 和帮助可以在模型加载前运行。
- 空白、无效 UTF-8、过长与孤立代理项保持 incomplete，且不回显内容；超限流有读取上限。
- 新模型资产丢失/篡改、格式或 feature 大小错误、NaN/Inf、重复特征和非法阈值必须失败，不回退成“正常”。
- mock socket.connect/getaddrinfo，证明初始化和推理不需要网络；连续/多实例调用保持结果一致。
- 用 stub 补充头覆盖 v1 review、case_review、record_only、no_signal、incomplete 各分支，验证旧复核不丢失、意图不被伪造。
- 测试普通包含 ignore/system/role 等词的正常任务、真实讨论/引用、引用后额外执行请求，均采用自编语义对照，不能把 test 错例写入规则。
- 标准库导出推理与训练实现对同一批 train/dev 输入的 margin、阈值决策一致；float 精度允许容差，但阈值边界须特测。
- 打 wheel 后在 checkout 外、无训练依赖环境中导入与调用，验证新权重实际入包。

### 回归与结果报告

- 运行全部现有 unittest 与研究文档一致性检查，保证旧 v1 不变。
- v2 与 v1 在公开语境 fixtures 和 office320 上做成对回归，区分 `signal` 与 `needs_review`；这些是已知回归，不宣称独立泛化。
- 若历史私有数据不在本机，不能把旧汇总当成已跑 v2 的回归；报告明确未执行的材料。
- 数据集只验证自身 injection/benign 标签上的识别代理；输出 raw supplement、v1 effective review、v2 effective review 三组指标。label 不自动等价于业务 review_required，需注明该数据标签对审核端点的近似。
- 将 test 固定到候选和阈值冻结之后。记录 SHA、模型 ID、配置、split/去重方法、类别/来源分组支持度以及 TP/FP/FN/TN/弃权；失败后若调参，原 test 即已被消耗，不再宣称第二次是首次独立测试。
- 全部新增收益与新增误报要并列；一个全判正常基线在不均衡数据上也可有很高 accuracy，不能主报 accuracy。

## 验证命令建议

```sh
python -m unittest discover -s tests -v
python -m research.render_report --check
python -m research.render_audit_tables --check
python -m research.footprint.smoke
python -m pip wheel --no-deps . -w /tmp/pyjev-v2-wheel-check
```

上述是建议的最终验证命令，本审查未运行它们。wheel 验证应在单独环境和仓库外目录继续执行，避免污染用户当前环境。
