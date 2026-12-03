"""Shared evidence and partition contracts for source-labeled experiments."""
from collections import Counter
import hashlib
import json
from pathlib import Path

SEED = 20261203
MPDD_SHA256 = '57f976448f05217cb07725f4bc3050145ab8461171359b09b8fa097b4e1b38b5'
OLD_SHA256 = '3825d7b348dad9515dc3daf74f11dd96be25247ed485b0415370bb877011f10e'
V2_SHA256 = '524470c80f8826efd90a42a9e25b307567035c33429619b69ff69f861afea6c2'
ROOT = Path(__file__).resolve().parents[2]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')


def write_rows(path, rows):
    with Path(path).open('x', encoding='utf-8') as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, sort_keys=True, allow_nan=False)+'\n')


def read_rows(path):
    with Path(path).open(encoding='utf-8') as stream:
        return [json.loads(line) for line in stream if line.strip()]


def verify_partition(rows, manifest):
    """Reject omissions, duplicate IDs, family leakage and old/control test overlap."""
    by_id = {r['id']: r for r in rows}
    if len(by_id) != len(rows):
        raise ValueError('duplicate prepared IDs')
    sets = {}
    families = {}
    for name in ('fit', 'dev', 'test'):
        ids = manifest[name+'_ids']
        if len(ids) != len(set(ids)) or not set(ids) <= by_id.keys():
            raise ValueError('duplicate or unknown partition IDs')
        sets[name] = set(ids)
        families[name] = {by_id[i]['family'] for i in ids}
        if {by_id[i]['label'] for i in ids} != {'benign', 'malicious'}:
            raise ValueError('each partition must contain both source classes')
    if set.union(*sets.values()) != set(by_id):
        raise ValueError('partition does not cover all prepared rows')
    for a, b in (('fit', 'dev'), ('fit', 'test'), ('dev', 'test')):
        if sets[a] & sets[b] or families[a] & families[b]:
            raise ValueError('cross-partition sample/family leakage')
    if families['test'] & set(manifest['old_dataset_families']):
        raise ValueError('new test overlaps old V2 data')
    blocked = set(manifest['reviewed_families']) | set(manifest['old_test_families'])
    if set.union(*families.values()) & blocked:
        raise ValueError('prepared data overlaps reviewed controls or prior test')
    return {name: [by_id[i] for i in manifest[name+'_ids']] for name in sets}


def load_prepared(folder):
    folder = Path(folder)
    manifest = json.loads((folder/'split-manifest.json').read_text())
    for name in ('prepared.jsonl', 'controls.jsonl', 'grouping.json'):
        if digest(folder/name) != manifest['files'][name]:
            raise ValueError('prepared experiment checksum mismatch: '+name)
    rows = read_rows(folder/'prepared.jsonl')
    return verify_partition(rows, manifest), manifest


def metrics(labels, predicted):
    counts = Counter(tp=0, fp=0, tn=0, fn=0, undecided_pos=0, undecided_neg=0)
    for label, decision in zip(labels, predicted, strict=True):
        if decision is None:
            key = 'undecided_pos' if label else 'undecided_neg'
        else:
            key = ('tp' if decision else 'fn') if label else ('fp' if decision else 'tn')
        counts[key] += 1
    pos = sum(labels)
    neg = len(labels)-pos
    tp, fp, fn = counts['tp'], counts['fp'], counts['fn']
    return {**counts, 'rows': len(labels), 'positive': pos, 'negative': neg,
            'precision': tp/(tp+fp) if tp+fp else None,
            'recall': tp/pos if pos else None,
            'false_positive_rate': fp/neg if neg else None,
            'f1': 2*tp/(2*tp+fp+fn+counts['undecided_pos']) if pos or fp else None}


def runtime_hashes():
    paths = []
    for package in ('pyjev', 'pyjev_v1', 'pyjev_v2', 'pyjev_v3'):
        paths.extend(p for p in (ROOT/package).rglob('*') if p.suffix in ('.py', '.json'))
    paths.extend(Path(__file__).parent.glob('*.py'))
    paths.extend(ROOT/'research/dataset_upgrade'/name for name in ('train.py','grouping.py'))
    paths.append(ROOT/'research/curriculum.py')
    return {str(p.relative_to(ROOT)): digest(p) for p in sorted(paths)}
