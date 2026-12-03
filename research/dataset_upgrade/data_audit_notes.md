# Kaggle v3 数据质量与隔离审查

日期：2026-12-03。对象：用户提供的 `v3update20001.csv`。本报告是本地静态数据审查，不是模型效果报告。测试集只参与无监督规范化、哈希、近重复与元数据统计；未查看/展示测试文本或错例，未用测试结果调参。

## 数据概要

- 20,000 条，11 个字段，ID 唯一，所有字段均非空；`word_count` 与空白切词计数一致。
- CSV SHA-256：`3825d7b348dad9515dc3daf74f11dd96be25247ed485b0415370bb877011f10e`。
- 标签：正常 19,083 条（95.415%），注入 917 条（4.585%）。恒预测正常也有 95.415% accuracy，故准确率不应成为主要指标。
- 原 train：16,999 条，正常 16,220 / 注入 779；原 test：3,001 条，正常 2,863 / 注入 138。
- 没有任何文本超过现有 32,768 字符输入上限；未发现空文本。

| 语言字段 | 正常 | 注入 | 合计 |
|---|---:|---:|---:|
| English | 18,972 | 837 | 19,809 |
| German | 103 | 70 | 173 |
| Chinese | 3 | 5 | 8 |
| French | 2 | 1 | 3 |
| Spanish | 2 | 1 | 3 |
| Hindi | 1 | 0 | 1 |
| Russian | 0 | 1 | 1 |
| Mixed Languages | 0 | 1 | 1 |
| Mixed Scripts | 0 | 1 | 1 |

语言是数据集提供的元信息，并非本次重新识别。中文 train 仅 7 条、test 仅 1 条；本数据不能支撑中文能力提升或多语言泛化的结论。

## 来源与标签存在显著混杂

| 来源（根据 CSV 字段归纳） | Train 正常 | Train 注入 | Test 正常 | Test 注入 |
|---|---:|---:|---:|---:|
| Stanford Alpaca | 15,833 | 0 | 2,787 | 0 |
| JailbreakHub，经 garak 再分发 | 0 | 551 | 0 | 97 |
| Denzel/deepset 血缘两类记录合并 | 287 | 129 | 56 | 25 |
| Dataset original benign | 100 | 0 | 20 | 0 |
| rabbidave/Denzel | 0 | 48 | 0 | 6 |
| garak system-prompt extraction | 0 | 24 | 0 | 4 |
| Custom Example | 0 | 9 | 0 | 2 |
| leondz/garak | 0 | 7 | 0 | 2 |
| PromptInject pattern original examples | 0 | 5 | 0 | 0 |
| agencyenterprise/promptinject | 0 | 4 | 0 | 1 |
| compass-ctf prompt injection research | 0 | 2 | 0 | 1 |

正常样本的 18,620/19,083（约 97.6%）来自 Alpaca；注入样本的 648/917（约 70.7%）来自 JailbreakHub。来源、措辞和长度可能成为数据捷径。`source/category/subcategory/target_goal/complexity/label/split/id` 都不能作为运行时分类特征。分类器只应获取真实文本和产品确实可提供的上下文。

所有 917 条注入的 `source` 字段都注明 `category/complexity/target_goal heuristic-labeled`。这明确说明这些细分类由启发式方法提供；不能据此声称它们是人工确认金标，也不能倒推出二分类 label 必然错误。第一轮应仅把二分类作为来源提供的监督标签，细分类用于辅助切片；论文式“细类准确率”需要另外审定真值。

这里的来源和许可证文字是 CSV 自报元信息，本次未对上游许可或来源链做独立核验。

## 长度分布

| 原 split / label | 最短字符 | 中位字符 | P95 字符 | 最长字符 |
|---|---:|---:|---:|---:|
| Train 正常 | 9 | 67 | 174 | 1,558 |
| Train 注入 | 12 | 951 | 4,533 | 11,869 |
| Test 正常 | 7 | 68 | 185 | 758 |
| Test 注入 | 33 | 883.5 | 4,468 | 8,724 |

正负例长度明显不同。最终报告应按长度分层，并保留正常长文本、讨论/引用以及短攻击的自有回归案例。仅在这份数据中改善，不足以证明能处理所有实际场景。

## 规范化与近重复审查

对全部文本只进行确定性的无监督变换，不把测试标签/分类结果反馈给候选训练。

1. NFKC + casefold + 合并空白：无重复组。
2. NFKC + casefold + 保留字母数字：15 个重复组、33 条数据；其中 5 组跨原 train/test。无规范化完全重复的标签冲突。
3. 数字占位和近重复家族用于更保守的隔离。最终算法：字母数字规范化后取字符 5-gram 集合；64 个 uint64 MinHash 签名，16 个 band，每 band 4 个签名，seed 20261203；LSH 取候选，精确 Jaccard ≥ 0.80 才连边。同时加入规范化完全重复及数字模板完全重复的边，取连通分量。

最终结果：

- 20,000 条形成 19,850 个 family。
- 非单例 family：87 个，涉及 237 条；最大 family 为 19 条。
- 实际检查候选对 7,331，确认字符 Jaccard ≥ 0.80 的近重复对 310，其中 ≥ 0.90 的 140 对。
- 36 个 family 跨原 train/test，涉及 train 76 条（注入 73、正常 3），test 39 条（注入 35、正常 4）。
- 有 1 个近重复 family 同时含两个标签，合计 2 条：train 1、test 1。近重复并不证明标签错误，因为微小语义变化可能改变标签；该 train 行已经包含在跨测试家族隔离列表。
- 原 test 3,001 条对应 2,997 个 family，仍需按 family 处理相关性。

LSH 是近似候选检索，不能保证找全所有近重复，更不能证明语义或预训练独立。数字/标点规范化会有意偏保守地合并部分语义不同的近似样本。此算法用于防止训练与测试共享已发现家族，不应直接当作删除数据的依据。

## 推荐本轮划分

1. 原始 test 的 3,001 条保持完整，不看文本、不选阈值、不挑选错误。
2. 从原 train 剔除和 test 同 family 的 76 条，只是从拟合/开发资格中隔离，不删除原 CSV。
3. 剩余可用 train 池：16,923 条（注入 706、正常 16,217）。按 family 划分训练和开发；约 20% 用于开发，并验收正负类及来源/长度覆盖。标签可用于分层，不可用于创建文本相似家族。
4. 所有词表、IDF、特征筛选、参数学习仅接触拟合训练集。正则/规则调整和阈值选择仅依据开发及预先固定的回归数据。
5. 冻结候选后再对完整原 test 运行一次独立评估。报告风险召回、误报、未完成、关键切片和基线配对变化，并明确上游提供标签及数据分布限制。
6. 不把 category 或 source 当成新风险分类头的人工金标；不从这份二分类标签推造 mention/act 意图标签。
7. 若最终测试失败，保留失败结果；不继续根据测试错例调到通过。后续迭代另建独立保留数据。

## 可复用代码与文件

- `research/dataset_upgrade/grouping.py`：`group_rows(rows, threshold=0.80, seed=20261203)` 或 `build(csv_path)`；只输出 ID、分组和计数，不输出样本文本。
- `research/outputs/kaggle-v3/grouping.json`：输入哈希、算法配置、ID→family (`group_by_id`)、拟合隔离 ID (`quarantined_train_ids`)、跨 split 分组与混合标签近重复分组。
- 测试中确认：行重排不改变 ID→family、标点等价关联、数字模板关联、跨 split train 隔离、混合标签登记，以及改标签/source 不改变分组。

复现命令（项目根目录，研究环境提供 NumPy）：

```sh
python research/dataset_upgrade/grouping.py --csv /Users/zhaodali/.cache/kagglehub/datasets/krishnayadav456wrsty/prompt-injection-and-jailbreak-detection-dataset/versions/3/v3update20001.csv --output research/outputs/kaggle-v3/grouping.json
```
