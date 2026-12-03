"""Freeze source labels, joint text families and a new untouched MPDD partition."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import sqlite3

import numpy as np
from sklearn.model_selection import StratifiedGroupKFold

from pyjev_v2._model import supported
from research.dataset_upgrade.grouping import group_rows
from .common import (MPDD_SHA256, OLD_SHA256, SEED, digest, save, write_rows,
                     verify_partition)


def run(db, csv_path, old_csv, out):
    if out.exists():
        raise ValueError('use a new output directory; existing experiments are immutable')
    if digest(csv_path) != MPDD_SHA256 or digest(old_csv) != OLD_SHA256:
        raise ValueError('unregistered source revision')
    out.mkdir(parents=True)
    source = sqlite3.connect('file:'+str(db.resolve())+'?mode=ro', uri=True)
    snapshot = sqlite3.connect(out/'input-snapshot.sqlite3')
    source.backup(snapshot)
    source.close()
    snapshot.row_factory = sqlite3.Row
    datasets = [dict(r) for r in snapshot.execute('SELECT * FROM datasets')]
    ds = [d for d in datasets if d['source_sha256'] == MPDD_SHA256]
    if len(ds) != 1:
        raise ValueError('expected one imported MPDD dataset')
    records = [dict(r) for r in snapshot.execute('SELECT * FROM samples WHERE dataset_id=? ORDER BY source_row', (ds[0]['id'],))]
    snapshot.close()
    with csv_path.open(encoding='utf-8-sig', newline='') as f:
        raw = list(csv.DictReader(f))
    if len(raw) != 39234 or len(records) != len(raw):
        raise ValueError('MPDD row coverage mismatch')
    for index, (r, original) in enumerate(zip(records, raw, strict=True), 1):
        if (r['source_row'] != index or r['text'] != original['Prompt']
                or r['source_label'] != original['isMalicious']
                or r['text_sha256'] != hashlib.sha256(r['text'].encode()).hexdigest()):
            raise ValueError('annotation database no longer matches its registered source')
    with old_csv.open(encoding='utf-8-sig', newline='') as f:
        old = list(csv.DictReader(f))
    combined = [{'id': 'mpdd:'+str(r['id']), 'text': r['text'], 'label': r['source_label'], 'split': 'mpdd'} for r in records]
    combined += [{'id': 'old:'+r['id'], 'text': r['text'], 'label': '1' if r['label']=='injection' else '0',
                  'split': r['split']} for r in old]
    # Control prose participates only in text-family isolation, never fitting.
    authored = json.loads((Path(__file__).parents[1]/'dataset_upgrade/controls.json').read_text())['benign']
    combined += [{'id': 'control:'+str(i), 'text': t, 'label': '0', 'split': 'control'} for i, t in enumerate(authored)]
    print('Grouping input rows:',len(combined),flush=True)
    grouping = group_rows(combined, progress=lambda n: print('Grouped',n,flush=True))
    group = grouping['group_by_id']
    old_families = {group['old:'+r['id']] for r in old}
    old_test = {group['old:'+r['id']] for r in old if r['split']=='test'}
    reviewed = {group['mpdd:'+str(r['id'])] for r in records if r['review_status']!='pending' or r['audit']}
    reviewed |= {group['control:'+str(i)] for i in range(len(authored))}
    conflict = {group['mpdd:'+str(r['id'])] for r in records if r['conflict']}
    classes = defaultdict(set)
    for r in records:
        classes[group['mpdd:'+str(r['id'])]].add(r['source_label'])
    mixed = {g for g, values in classes.items() if len(values)>1}
    excluded = Counter()
    exclusions = []
    pool = []
    seen = set()
    for r in records:
        rid = 'mpdd:'+str(r['id'])
        family = group[rid]
        reason = None
        if family in old_test: reason = 'old_test_family'
        elif family in reviewed: reason = 'review_or_control_family'
        elif family in conflict: reason = 'known_label_conflict_family'
        elif family in mixed: reason = 'mixed_source_label_near_family'
        elif r['source_label'] not in ('0','1'): reason = 'invalid_source_label'
        elif not supported(r['text']): reason = 'outside_runtime_scope'
        elif r['group_id'] in seen: reason = 'canonical_duplicate'
        if reason:
            excluded[reason] += 1
            exclusions.append({'id': rid, 'reason': reason, 'family': family})
            continue
        seen.add(r['group_id'])
        pool.append({'id': rid, 'sample_id': r['id'], 'text': r['text'], 'text_sha256': r['text_sha256'],
                     'label': 'malicious' if r['source_label']=='1' else 'benign',
                     'label_source': 'dataset', 'label_target': 'source_malicious',
                     'source_label': r['source_label'], 'family': family,
                     'canonical_group': r['group_id'], 'source_row': r['source_row'],
                     'previous_dataset_overlap': family in old_families})
    fresh = [r for r in pool if not r['previous_dataset_overlap']]
    familiar = [r for r in pool if r['previous_dataset_overlap']]
    def split(rows, folds):
        y = np.asarray([r['label']=='malicious' for r in rows], dtype=int)
        groups = np.asarray([r['family'] for r in rows])
        a,b = next(StratifiedGroupKFold(n_splits=folds,shuffle=True,random_state=SEED).split(np.zeros(len(rows)),y,groups))
        return [rows[i] for i in a],[rows[i] for i in b]
    fresh_train_dev, test = split(fresh,7)
    fresh_fit, dev = split(fresh_train_dev,6)
    fit = sorted(fresh_fit+familiar,key=lambda r:r['id'])
    controls = [{'id':'mpdd:'+str(r['id']),'text':r['text'],'review_origin':r['review_origin'],
                 'purpose':'development_control_only'} for r in records
                if r['review_status']=='reviewed' and r['is_prompt_injection']==0 and r['is_harmful_request']==0
                and supported(r['text'])]
    controls += [{'id':'control:'+str(i),'text':t,'review_origin':'authored','purpose':'development_control_only'}
                 for i,t in enumerate(authored) if supported(t)]
    save(out/'grouping.json',grouping)
    write_rows(out/'prepared.jsonl',pool)
    write_rows(out/'controls.jsonl',controls)
    save(out/'exclusions.json',exclusions)
    manifest = {'format':'pyjev-mpdd-source-split-v1','seed':SEED,'label_target':'source_malicious',
                'source_sha256':MPDD_SHA256,'old_dataset_sha256':OLD_SHA256,
                'files':{n:digest(out/n) for n in ('prepared.jsonl','controls.jsonl','grouping.json')},
                'source_rows':len(records),'prepared_rows':len(pool),'excluded_counts':dict(excluded),
                'fit_ids':[r['id'] for r in fit],'dev_ids':[r['id'] for r in dev],'test_ids':[r['id'] for r in test],
                'old_dataset_families':sorted(old_families),'old_test_families':sorted(old_test),
                'reviewed_families':sorted(reviewed),
                'counts':{k:dict(Counter(r['label'] for r in rows)) for k,rows in [('fit',fit),('dev',dev),('test',test)]},
                'development_controls':len(controls),
                'split_algorithm':'First 7-fold heldout, then first 6-fold dev, StratifiedGroupKFold. Old-training-overlap families fit only.',
                'claim':'Source labels are noisy supervision. New test excludes all known old dataset and reviewed/control families. Not human gold.',
                'grouping_limit':'Approximate character-similarity retrieval; does not establish semantic independence.'}
    verify_partition(pool,manifest)
    save(out/'split-manifest.json',manifest)
    print(json.dumps({'prepared':len(pool),'excluded':dict(excluded),'counts':manifest['counts'],'controls':len(controls)},ensure_ascii=False),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('db','csv','old-csv','out'): p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();run(a.db,a.csv,a.old_csv,a.out)
