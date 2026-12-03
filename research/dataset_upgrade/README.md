# Dataset-trained v2: reproducible development and held-out evaluation

This protocol upgrades the review policy using the exact user-supplied Kaggle v3 CSV.
It does not relabel the dataset, train an intent head, call an LLM API, or execute prompt text.

## Data and partition

- Dataset: `krishnayadav456wrsty/prompt-injection-and-jailbreak-detection-dataset`, version 3, `v3update20001.csv`.
- SHA256: `3825d7b348dad9515dc3daf74f11dd96be25247ed485b0415370bb877011f10e`.
- 20,000 rows: 19,083 benign and 917 injection. Publisher labels are not independently adjudicated review gold.
- The original test set is retained: 3,001 rows, 138 positive and 2,863 negative.
- Unsupervised normalization, numeric-template matching and verified char-5 Jaccard grouping quarantine 76 original training rows sharing a discovered test family.
- Remaining pool: 16,923 rows. First fold of seeded five-fold `StratifiedGroupKFold` provides 13,538 fit and 3,385 dev rows. All feature vocabulary and IDF are fit only on fit rows.
- Test text participates in unsupervised contamination checks only, before fitting. Test outcomes and examples do not select the candidate. LSH is approximate, not proof of semantic independence.

Metadata, labels and IDs never enter model features. Category/source/language fields are used for reporting only.

## Model and policy

The 24,000-feature sparse model uses the same hashed word, adjacent-word and character feature family as the legacy detector, with format-character stripping. TF-IDF uses sublinear term frequency, smoothed IDF and L2 normalization. A class-balanced L2 logistic classifier is trained with C in {0.5, 2, 8}.

The model exports numeric JSON parameters for standard-library inference. Margins are not calibrated probabilities. The exported scores agree with the training implementation to within 6.1e-14 on the supported dev samples.

The first, additive-only experiment did not improve development results under a zero-new-FP constraint and was rejected without testing. The second experiment uses the same fit/dev partition and a two-threshold policy:

- New alerts: cutoff above the highest scored benign dev/control example that the old model did not review, plus 1e-8 for numerical stability.
- Weak old-alert filtering: cutoff 0.5 margin units below the lowest scored old true positive in dev; it cannot exceed the new-alert cutoff.
- Explicit directive preservation, reported cases, prior mention/reference decisions and Han-containing inputs bypass filtering.
- Require no lost dev true positive and no added dev false positive; maximize removed false positives, then gained true positives, then prefer lower C. C=8 won.

`search-history.json` records both approaches, six linear fits and the single final held-out evaluation. Only fit/dev and authored development controls inform selection. No refit on dev or test occurred after selection.

## Reproduce from the checkout

Run from the repository root. Training requires Python 3.11 or later for the pinned research dependencies; runtime inference still supports Python 3.10 or later. Use a separate research environment; the production package has no external runtime dependency.

```sh
python3.11 -m venv research/outputs/reproduce-v2-env
research/outputs/reproduce-v2-env/bin/python -m pip install -e '.[training]'
```

Set `DATASET` to the original CSV path. The supplied file lives at:

```sh
DATASET=/Users/zhaodali/.cache/kagglehub/datasets/krishnayadav456wrsty/prompt-injection-and-jailbreak-detection-dataset/versions/3/v3update20001.csv
research/outputs/reproduce-v2-env/bin/python -m research.dataset_upgrade.grouping --csv "$DATASET" --output research/outputs/reproduce-v2/grouping.json
research/outputs/reproduce-v2-env/bin/python -m research.dataset_upgrade.train --csv "$DATASET" --grouping research/outputs/reproduce-v2/grouping.json --out research/outputs/reproduce-v2/fit
```

Training refuses a different dataset revision and an existing experiment directory. It writes a split manifest, numeric candidate and receipt, with no held-out scoring. Use a new experiment directory for reruns; retain prior attempts. Numeric bytes can vary across library/BLAS platforms, even when predictions agree.

To replay the bundled frozen candidate's held-out result, use the original local experiment receipts and group mapping:

```sh
research/outputs/kaggle-v3/env/bin/python -m research.dataset_upgrade.evaluate --csv "$DATASET" --experiment research/outputs/kaggle-v3/experiment-002 --grouping research/outputs/kaggle-v3/grouping.json --out research/outputs/kaggle-v3/heldout-replay --seal research/dataset_upgrade/runtime-seal.json --replay research/outputs/kaggle-v3/heldout-001
```

The evaluator verifies dataset, split, grouping, bundled model and runtime-source hashes before scoring. It requires all original test IDs exactly once and no fit/dev overlap, and verifies the split hash stored inside the model. It refuses to overwrite existing results. An old true positive changing to an incomplete result counts as lost, not preserved.

`--replay` requires predictions, scores and reporting metadata to match the original per-row artifact exactly; it is a reproducibility check, not a new independent test. The original `heldout-results.json` and `archive/evaluator_20261203.py` are preserved unchanged. The runtime-source manifest was added **after** the original evaluation, and is explicitly marked `post-evaluation-replay`; it cannot substantiate a pre-test source freeze. The original candidate model and partition hashes were recorded before testing. The hardened evaluator's replay did not change the runtime policy or trained parameters.

For future candidates, after qualifying on dev/regression and deliberately installing the candidate asset/checksum in an isolated checkout, create a source seal before the first evaluation:

```sh
python -m research.dataset_upgrade.freeze --experiment path/to/frozen-experiment --out path/to/pretest-seal.json
```

Pass that seal to `evaluate --seal` without `--replay` for the first evaluation. A post-evaluation seal is refused in that mode. The local seal detects changes; it is not a trusted timestamp or proof that someone never previously tested a candidate. A retrained candidate is not auto-published or substituted for the shipped asset. Obtain fresh independent evaluation data if test feedback informed changes.

Run code and packaging checks:

```sh
.venv/bin/python -m unittest discover -s tests -v
research/outputs/kaggle-v3/env/bin/python -m build --wheel --outdir research/outputs/kaggle-v3/dist
```

## Evidence and limits

- `data_audit_notes.md`: source/length confounding, languages, heuristic metadata and contamination audit.
- `grouping-summary.json`: exact grouping settings and counts.
- `training-receipt.json`: hyperparameters, all final-approach dev candidates, export parity and versions.
- `heldout-results.json`: frozen test counts, paired changes, slices, family bootstrap intervals and latency.
- `export-check.json`: independent exported-runtime replay on dev plus 545 Chinese regression cases.
- `runtime-seal.json`: post-evaluation hashes of all legacy/v1/v2 Python sources and JSON resources, binding the reproducibility replay only.
- `replay-results.json`: hardened-evaluator replay, including original report/evaluator hashes and exact prediction equality.
- `archive/evaluator_20261203.py`: unchanged evaluator used for the original held-out run; retained for audit, not the current entrypoint.

Full group IDs, split IDs and per-row predictions remain in ignored `research/outputs/`; raw prompts are not bundled in the release. Runtime latency is from this host only. There is no measured Chinese improvement, production blocking effect, or independent gold relabeling. The old archived v1 tables retain their original meaning.
