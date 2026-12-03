"""Unsupervised near-duplicate grouping for the supplied Kaggle CSV.

No row text is logged or written to the output. Only text is used to form groups;
label/split/source metadata is used afterwards for the audit and quarantine lists.
This is approximate candidate retrieval followed by exact Jaccard verification,
not a guarantee of semantic or pretraining independence. Requires research NumPy.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import re
import unicodedata

import numpy as np

DEFAULT_SEED = 20261203
DEFAULT_THRESHOLD = 0.80


def canonical(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKC", text).casefold() if c.isalnum())


def numeric_template(text: str) -> str:
    """Conservatively associate prompts differing in numbers, retaining word order."""
    text = re.sub(r"\d+", "#", unicodedata.normalize("NFKC", text).casefold())
    return "".join(c for c in text if c.isalnum() or c == "#")


def group_rows(rows: list[dict], *, threshold: float = DEFAULT_THRESHOLD,
               seed: int = DEFAULT_SEED, progress=None) -> dict:
    if not 0 < threshold <= 1:
        raise ValueError("threshold must be in (0, 1]")
    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate sample IDs")
    parents = list(range(len(rows)))

    def find(x):
        while parents[x] != x:
            parents[x] = parents[parents[x]]
            x = parents[x]
        return x

    def union(a, b):
        a, b = find(a), find(b)
        if a != b:
            parents[max(a, b)] = min(a, b)

    texts = [canonical(r["text"]) for r in rows]
    exact_edges = numeric_edges = 0
    for normalizer in (canonical, numeric_template):
        first = {}
        for i, r in enumerate(rows):
            value = normalizer(r["text"])
            if value in first:
                union(i, first[value])
                if normalizer is canonical:
                    exact_edges += 1
                else:
                    numeric_edges += 1
            else:
                first[value] = i

    # Overflow is intentional: 64-bit universal-style permutations are deterministic.
    rng = np.random.default_rng(seed)
    a = rng.integers(0, 2**64 - 1, size=64, dtype=np.uint64) | np.uint64(1)
    b = rng.integers(0, 2**64 - 1, size=64, dtype=np.uint64)
    buckets = [defaultdict(list) for _ in range(16)]
    shingles = []
    pair_count = high_similarity_pairs = checked = 0
    for i, text in enumerate(texts):
        current = {text[j:j + 5] for j in range(max(1, len(text) - 4))}
        hashes = np.asarray([
            int.from_bytes(hashlib.blake2b(s.encode("utf-8"), digest_size=8).digest(), "little")
            for s in current
        ], dtype=np.uint64)
        signatures = np.min(a[:, None] * hashes[None, :] + b[:, None], axis=1)
        keys = [signatures[k * 4:(k + 1) * 4].tobytes() for k in range(16)]
        candidates = set()
        for bucket, key in zip(buckets, keys):
            candidates.update(bucket.get(key, ()))
        for j in candidates:
            other = shingles[j]
            if min(len(current), len(other)) / max(len(current), len(other)) < threshold:
                continue
            checked += 1
            similarity = len(current & other) / len(current | other)
            if similarity >= threshold:
                union(i, j)
                pair_count += 1
                high_similarity_pairs += int(similarity >= .90)
        shingles.append(current)
        for bucket, key in zip(buckets, keys):
            bucket[key].append(i)
        if progress is not None and (i + 1) % 5000 == 0:
            progress(i + 1)

    components = defaultdict(list)
    for i in range(len(rows)):
        components[find(i)].append(i)
    group_by_id = {}
    family_groups = {}
    for group in components.values():
        member_ids = sorted(rows[i]["id"] for i in group)
        family = "family-" + hashlib.sha256("\n".join(member_ids).encode()).hexdigest()[:20]
        family_groups[family] = group
        group_by_id.update({rid: family for rid in member_ids})
    nonsingle = {k: g for k, g in family_groups.items() if len(g) > 1}
    cross = {k: g for k, g in nonsingle.items()
             if {rows[i]["split"] for i in g} >= {"train", "test"}}
    mixed = {k: g for k, g in nonsingle.items() if len({rows[i]["label"] for i in g}) > 1}
    quarantined = sorted(rows[i]["id"] for g in cross.values() for i in g if rows[i]["split"] == "train")
    # Mixed labels need review, not an automatic declaration that a label is wrong.
    mixed_train = sorted(rows[i]["id"] for g in mixed.values() for i in g if rows[i]["split"] == "train")
    return {
        "format": "pyjev-kaggle-grouping-v1",
        "algorithm": {
            "normalization": "NFKC, casefold, alphanumeric",
            "exact_grouping": ["canonical text", "canonical text with digit runs replaced by #"],
            "shingles": "character 5-grams over canonical text",
            "candidate_retrieval": "64 uint64 affine minhash signatures, 16 bands x 4 signatures",
            "verification": "exact set Jaccard >= threshold; connected components",
            "threshold": threshold, "seed": seed,
            "numpy_version": np.__version__,
            "limitation": "LSH retrieval is approximate; groups do not prove semantic independence. A mixed-label near group need not be mislabeled.",
        },
        "summary": {
            "rows": len(rows), "components": len(components),
            "canonical_exact_union_edges": exact_edges, "numeric_template_union_edges": numeric_edges,
            "candidate_pairs_checked": checked, "verified_near_pairs": pair_count,
            "verified_near_pairs_at_least_0_9": high_similarity_pairs,
            "nontrivial_components": len(nonsingle), "nontrivial_rows": sum(map(len, nonsingle.values())),
            "largest_component": max(map(len, components.values()), default=0),
            "cross_original_split_components": len(cross),
            "quarantined_train_rows": len(quarantined),
            "quarantined_train_labels": dict(Counter(rows[i]["label"] for g in cross.values() for i in g if rows[i]["split"] == "train")),
            "related_test_rows": sum(rows[i]["split"] == "test" for g in cross.values() for i in g),
            "related_test_labels": dict(Counter(rows[i]["label"] for g in cross.values() for i in g if rows[i]["split"] == "test")),
            "mixed_label_components": len(mixed), "mixed_label_rows": sum(map(len, mixed.values())),
            "mixed_label_split_counts": dict(Counter(rows[i]["split"] for g in mixed.values() for i in g)),
            "original_split_family_counts": {s: len({group_by_id[r["id"]] for r in rows if r["split"] == s}) for s in ("train", "test")},
        },
        "group_by_id": group_by_id,
        "quarantined_train_ids": quarantined,
        "cross_original_split_groups": {k: sorted(rows[i]["id"] for i in g) for k, g in cross.items()},
        "mixed_label_groups": {k: sorted(rows[i]["id"] for i in g) for k, g in mixed.items()},
        "mixed_label_train_ids_for_review": mixed_train,
    }


def build(csv_path: Path, *, threshold=DEFAULT_THRESHOLD, seed=DEFAULT_SEED) -> dict:
    with csv_path.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    result = group_rows(rows, threshold=threshold, seed=seed)
    result["input_sha256"] = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    result["input_rows"] = len(rows)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args(argv)
    result = build(args.csv, threshold=args.threshold, seed=args.seed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"algorithm": result["algorithm"], "summary": result["summary"],
                      "input_sha256": result["input_sha256"]}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
