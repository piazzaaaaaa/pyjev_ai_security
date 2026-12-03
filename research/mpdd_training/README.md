# MPDD 来源标签训练与 V3 复现

本流程使用 MPDD 现有的 `isMalicious` 标签训练广义恶意风险头，不要求全库人工重标。来源标签为带噪声监督；已知问题及测试重合被隔离，AI／人工复核来源继续保留。

新头与冻结的 V2 注入模型组合：V3 只能追加复核，保留原有注入证据、语境保护及已有复核决定。`malicious` 不会被自动解释为 `injection`。

## 本轮已完成结果

| 项目 | 结果 |
|---|---:|
| 原始 MPDD | 39,234 条 |
| 标注台来源标签候选出口 | 38,836 条 |
| 联合分组、隔离和范围过滤后的实验池 | 38,658 条 |
| 拟合 / 开发 / 新测试 | 27,842 / 5,408 / 5,408 |
| 文本特征 | 24,000 |
| 选中 C / 复核阈值 | 0.5 / 3.9946776352661217 |
| 新测试原有检出保留 / 新增检出 | 1,558 / 421 |
| 新测试来源恶意召回 | 59.67% → 75.79% |
| 新测试正常误送审 | 308 → 308，均为 11.01% |
| 新测试精确率 / F1 | 86.53% / 0.8081 |

150 条已用正常控制材料无新增复核，545 条已知中文回归材料无行为变化。它们不是新测试集。顺序推理 p50 为 V2 0.272 ms、V3 0.347 ms；p95 为 2.886 ms、3.872 ms。模型增加了计算开销。

本轮新测试是来源标签代理评测，未逐条进行独立人工裁定，不能据此宣称真实业务准确率或中文能力提升。全部原始指标见 `training-summary.json` 和 `evaluation-summary.json`；推理说明见 `../../docs/pyjev_v3.md`。

## 文件与职责

| 文件 | 作用 |
|---|---|
| `prepare.py` | 只读备份标注数据库，核验源文件，联合近重复分组，冻结数据划分 |
| `train.py` | 仅用拟合数据学习词表、IDF 和权重，仅用开发及控制材料选型 |
| `evaluate.py` | 封存源码及模型，执行一次冻结后测试和已知回归检查 |
| `common.py` | 数据校验、划分隔离、汇总指标与运行源码哈希 |
| `verify_installed.py` | 独立安装环境的推理及资源验收 |
| `training-summary.json` | 本轮训练及开发结果汇总 |
| `evaluation-summary.json` | 本轮首次新测试结果汇总 |

完整本地证据目录为 `research/outputs/mpdd-training/experiment-001/`。其中 `prepared/input-snapshot.sqlite3` 固定本轮标注状态，`prepared/split-manifest.json` 固定 ID 和分组划分，`fit/` 保存候选与训练回执。测试结果、预测试封存和原始输入都不得被后续实验覆盖。

## 数据契约与隔离

本版准备脚本登记的源文件为：

| 数据 | SHA256 |
|---|---|
| MPDD v2 | `57f976448f05217cb07725f4bc3050145ab8461171359b09b8fa097b4e1b38b5` |
| 第一套 Kaggle v3 | `3825d7b348dad9515dc3daf74f11dd96be25247ed485b0415370bb877011f10e` |
| 冻结 V2 模型 | `524470c80f8826efd90a42a9e25b307567035c33429619b69ff69f861afea6c2` |

标注台可以通过以下入口导出基础候选池；这一步不会把未审核样本伪装成人工确认：

```sh
.venv/bin/python -m pyjev_label export \
  --db research/outputs/annotation/labels.sqlite3 \
  --purpose source_training --format jsonl \
  --out research/outputs/mpdd-source-candidates.jsonl
```

候选出口排除已知冲突、已进入复核的记录、旧测试家族、超长输入，并按规范化文本去重。它还没有训练／开发／测试划分，不能直接称为独立训练集或测试集。

本轮 `prepare` 从已登记 CSV 和数据库快照读取原标签，进一步与第一套数据、已审阅控制材料联合分组。它不会直接消费上面的候选 JSONL；两者用途分别是便于导出来源监督材料，以及完成本轮可复现的数据隔离。

准备过程不拟合分类器、不执行输入中的指令、不按模型分数选择样本。近重复算法为确定性文本规范化、数字模板关联及 MinHash 候选检索后 Jaccard 核验。分组是近似的，不能证明完整语义独立。

本轮排除计数采用依次判定的互斥理由：旧测试家族 306 条、已审阅／控制家族 138 条、运行范围外 43 条、规范化重复 89 条，共 576 条。已知冲突可能已经由前面的家族规则隔离，因此不能把 UI 各问题计数再次相加。

新测试家族不与旧 20,000 条数据的任何家族重合；其余旧训练数据重合家族只能进入拟合部分。已审阅材料和旧测试家族不进入本轮拟合、开发或新测试。新测试约取新家族的七分之一，再从剩余新家族约取六分之一作为开发集。

## 开发环境

当前机器已有独立研究环境，可复用：

```sh
PYJEV_TRAIN_PY="/Users/zhaodali/PycharmProjects/PythonProject2/pyjev/research/outputs/kaggle-v3/env/bin/python"
"$PYJEV_TRAIN_PY" -c 'import numpy, scipy, sklearn; print(numpy.__version__, scipy.__version__, sklearn.__version__)'
```

本轮实际使用 Python 3.11.17、NumPy 2.4.6、SciPy 1.17.1、scikit-learn 1.9.0。也可在包含本轮改动的独立项目副本中建立虚拟环境并安装 `.[training]`。这些训练依赖不需要进入生产推理环境。

## 复现 prepare 与 train

请在**包含本轮全部改动的隔离 checkout 或项目副本**中执行以下开发流程；后面的候选安装会写入该副本的 V3 资产。只从旧提交创建 checkout 而不带上本轮新文件，无法复现 V3。

下面命令从该隔离副本的项目根目录运行。`PYJEV_RUN` 必须指向尚不存在的新实验目录；脚本拒绝覆盖已有实验。

```sh
PYJEV_MPDD="/Users/zhaodali/.cache/kagglehub/datasets/mohammedaminejebbar/malicious-prompt-detection-dataset-mpdd/versions/2/MPDD.csv"
PYJEV_OLD="/Users/zhaodali/.cache/kagglehub/datasets/krishnayadav456wrsty/prompt-injection-and-jailbreak-detection-dataset/versions/3/v3update20001.csv"
PYJEV_DB="/Users/zhaodali/PycharmProjects/PythonProject2/pyjev/research/outputs/mpdd-training/experiment-001/prepared/input-snapshot.sqlite3"
PYJEV_RUN="$PWD/research/outputs/mpdd-training/reproduction-001"

"$PYJEV_TRAIN_PY" -m research.mpdd_training.prepare \
  --db "$PYJEV_DB" --csv "$PYJEV_MPDD" --old-csv "$PYJEV_OLD" \
  --out "$PYJEV_RUN/prepared"

"$PYJEV_TRAIN_PY" -m research.mpdd_training.train \
  --prepared "$PYJEV_RUN/prepared" \
  --out "$PYJEV_RUN/fit"
```

使用本轮快照可固定审核状态。若改用正在更新的标注数据库，准备脚本会备份当时状态，但产生的数据池可能不同，应记录为新实验，不能要求得到相同划分和模型。

训练输出的 `fit/malicious.json` 只是候选文件，训练命令不会自动替换运行程序。训练阶段不评分或提取测试文本特征；测试记录仅参与前面的无监督分组及划分完整性检查。

候选 C 为 `0.5、2、8`。阈值至少为 0，且受新增正常误送审不超过开发集来源正常样本数 1%、已知正常控制样本不新增送审等条件约束。选择新增来源恶意检出最多的候选，再按更少新增误送审、更小 C 排序。不得在看到测试结果后改变这一排序或阈值。

## 显式安装候选，再 freeze 与 evaluate

冻结与评测会核验候选文件、程序实际加载的资产、V2 模型、划分及训练回执是否一致。因此，重训产生新候选后，需要在**隔离副本**中显式安装该候选及其哈希；不能只指向 `fit/`，却让运行程序继续加载另一套模型。

以下安装命令只应用于隔离副本，不应用于日常使用的项目目录。它不会修改 V2 资产：

```sh
PYJEV_CANDIDATE="$PYJEV_RUN/fit/malicious.json" "$PYJEV_TRAIN_PY" - <<'PY'
import hashlib
import os
from pathlib import Path

root = Path.cwd().resolve()
original = Path('/Users/zhaodali/PycharmProjects/PythonProject2/pyjev').resolve()
if root == original:
    raise SystemExit('请在隔离 checkout 或项目副本中安装复现候选。')

candidate = Path(os.environ['PYJEV_CANDIDATE'])
raw = candidate.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
target = root / 'pyjev_v3/data/malicious.json'
target.parent.mkdir(parents=True, exist_ok=True)
target.write_bytes(raw)
(root / 'pyjev_v3/_asset.py').write_text(
    '"""SHA256 of the explicitly installed reproduction candidate."""\n'
    + f'MODEL_SHA256 = "{sha}"\n', encoding='utf-8')
print('Installed isolated candidate:', sha)
PY

"$PYJEV_TRAIN_PY" -m research.mpdd_training.evaluate freeze \
  --prepared "$PYJEV_RUN/prepared" --fit "$PYJEV_RUN/fit" \
  --seal "$PYJEV_RUN/pretest-seal.json"

"$PYJEV_TRAIN_PY" -m research.mpdd_training.evaluate evaluate \
  --prepared "$PYJEV_RUN/prepared" --fit "$PYJEV_RUN/fit" \
  --seal "$PYJEV_RUN/pretest-seal.json" --out "$PYJEV_RUN/heldout"
```

封存之后不要修改运行代码、模型、训练辅助脚本或划分，否则评测会拒绝。评测先检查已知控制材料和中文回归，再记录开始凭据，逐条评分完整新测试集；已有评测输出不能覆盖。

本轮验收门槛在评分前写入封存：V2 原有复核不丢失、至少新增检出 1 条来源恶意样本、新增误送审率不超过全部来源正常测试样本的 2%、没有未完成结果，并通过已知回归。本轮实际新增误送审为 0。

以上命令在相同已使用数据上再次运行，只能验证可复现性，不能被表述为第二次独立泛化测试。若依据本轮测试错例改变模型或规则，需要另建尚未用于开发的新测试集；不要通过换输出目录使旧测试重新成为“未见测试”。

## 校验与解释结果

本轮冻结 V3 模型 SHA256：

```text
082a53859f3a75aa77b980d12102f0e07c70e16855ea10e0897d94ef9f5c8018
```

新模型导出后，标准库实现与训练库开发分数的最大绝对差为 `4.796163466380676e-14`。在研究环境中可运行：

```sh
"$PYJEV_TRAIN_PY" -m unittest discover -s tests -p 'test_mpdd_evidence.py' -v
"$PYJEV_TRAIN_PY" -m unittest discover -s tests -p 'test_pyjev_v3.py' -v
```

`evaluation-summary.json` 中 `overall.v3` 才是实际组合策略的指标；`source_classifier_at_zero` 描述单独风险头在零阈值的结果，不能替代实际复核策略的指标。`known_regressions` 属于已使用控制材料，不能混入测试集分母。`paired_uncertainty` 是按文本家族进行的成对 bootstrap 区间，仍条件于来源标签质量和近似分组。

后续应重点补充独立业务测评数据、来源质量抽检和正常长文本，而不是要求全部来源标签先变成人工金标。标注噪声、来源风格捷径和 V2 遗留误送审仍是当前限制。
