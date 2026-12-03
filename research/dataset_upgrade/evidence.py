"""Standard-library evaluation guards; no training libraries or prompt execution."""
from hashlib import sha256
import json
from pathlib import Path


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def paired(rows):
    names = ('tp_retained', 'tp_lost', 'tp_lost_to_abstention', 'tp_gained',
             'fp_retained', 'fp_removed', 'fp_added', 'incomplete_pair')
    counters = dict.fromkeys(names, 0)
    for row in rows:
        y, old, new = row['y'], row['v1'], row['v2']
        if old is None or new is None:
            counters['incomplete_pair'] += 1
        # A formerly detected positive is lost even when the new result abstains.
        if y and old is True:
            counters['tp_retained' if new is True else 'tp_lost'] += 1
            if new is None:
                counters['tp_lost_to_abstention'] += 1
        elif old is None or new is None:
            continue
        elif y and new:
            counters['tp_gained'] += 1
        elif not y and old:
            counters['fp_retained' if new else 'fp_removed'] += 1
        elif not y and new:
            counters['fp_added'] += 1
    return counters


def no_previous_true_positive_lost(rows):
    return not any(row['y'] and row['v1'] is True and row['v2'] is not True
                   for row in rows)


def test_partition(rows, split):
    """Require every original test row exactly once, with no train/dev overlap."""
    by_id = {row['id']: row for row in rows}
    ids = split['test_ids']
    expected = {row['id'] for row in rows if row['split'] == 'test'}
    if (len(by_id) != len(rows) or len(ids) != len(set(ids))
            or set(ids) != expected or len(ids) != 3001):
        raise ValueError('test IDs must equal the complete original test partition exactly once')
    for name in ('fit_ids', 'dev_ids'):
        partition = split[name]
        if (len(partition) != len(set(partition)) or not set(partition) <= set(by_id)
                or set(partition) & expected):
            raise ValueError('invalid fit/dev partition')
    if set(split['fit_ids']) & set(split['dev_ids']):
        raise ValueError('fit/dev overlap')
    return [by_id[identifier] for identifier in ids]


def runtime_sources(root):
    """Seal the full legacy + v1 + v2 source/resource set, including added files."""
    root = Path(root)
    return {path.relative_to(root).as_posix(): digest(path)
            for package in ('pyjev', 'pyjev_v1', 'pyjev_v2')
            for path in sorted((root / package).rglob('*'))
            if path.is_file() and path.suffix in ('.py', '.json')}


def source_digest(sources):
    return sha256(json.dumps(sources, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def verify_seal(root, seal_path, model_sha256, split_sha256, replay=False):
    seal = json.loads(Path(seal_path).read_text(encoding='utf-8'))
    if seal.get('format') != 'pyjev-runtime-seal-v1':
        raise ValueError('unsupported runtime seal')
    purpose = seal.get('purpose')
    if purpose not in ('pre-evaluation', 'post-evaluation-replay'):
        raise ValueError('invalid seal purpose')
    if purpose == 'post-evaluation-replay' and not replay:
        raise ValueError('a post-evaluation seal can only support an explicit replay')
    sources = runtime_sources(root)
    if (not sources or sources != seal.get('files')
            or source_digest(sources) != seal.get('runtime_sha256')
            or seal.get('model_sha256') != model_sha256
            or seal.get('split_sha256') != split_sha256):
        raise ValueError('runtime source, resource or partition differs from seal')
    return seal
