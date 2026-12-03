"""Freeze and evaluate one candidate on a new MPDD source-label heldout set."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import statistics
import time

import numpy as np

from pyjev_v2 import Auditor as V2Auditor
from pyjev_v3 import Auditor as V3Auditor
from pyjev._office import exam
from research.curriculum import lessons
from .common import (ROOT, V2_SHA256, digest, load_prepared, read_rows, save,
                     metrics, runtime_hashes)


def validate_assets(prepared, fit):
    receipt=json.loads((fit/'training-receipt.json').read_text())
    asset=json.loads((fit/'malicious.json').read_text())
    if (digest(fit/'malicious.json')!=receipt['model_sha256']
            or digest(ROOT/'pyjev_v3/data/malicious.json')!=receipt['model_sha256']
            or digest(ROOT/'pyjev_v2/data/injection.json')!=V2_SHA256
            or receipt['training_script_sha256']!=digest(Path(__file__).with_name('train.py'))
            or digest(prepared/'split-manifest.json')!=receipt['split_sha256']
            or asset['training']['split_sha256']!=receipt['split_sha256']):
        raise ValueError('candidate, baseline or split checksum changed')
    return receipt


def freeze(prepared, fit, path):
    receipt=validate_assets(prepared,fit)
    load_prepared(prepared)
    save(path,{'format':'pyjev-v3-pretest-seal-v1','purpose':'pretest_freeze',
               'created_at_utc':datetime.now(timezone.utc).isoformat(),
               'model_sha256':receipt['model_sha256'],'split_sha256':receipt['split_sha256'],
               'receipt_sha256':digest(fit/'training-receipt.json'),'runtime_hashes':runtime_hashes(),
               'test_acceptance':{'no_lost_v2_reviews':True,'minimum_gained_tp':1,'max_added_source_fpr':.02},
               'limitation':'Local audit record, not an independently trusted timestamp.'})


def known_regressions(a,b,prepared):
    controls=read_rows(prepared/'controls.jsonl')
    controls_added=[]
    for r in controls:
        old,new=a.audit(r['text']),b.audit(r['text'])
        if old.needs_review is False and new.needs_review is not False:
            controls_added.append(r['id'])
    texts=[r[0] for r in exam()]+[r[0] for r in lessons()]
    changes=[]
    for i,t in enumerate(texts):
        old,new=a.audit(t),b.audit(t)
        fields=[k for k in ('signal','speech_act','route','needs_review') if getattr(old,k)!=getattr(new,k)]
        if fields: changes.append({'index':i,'fields':fields})
    return {'development_controls':{'rows':len(controls),'added_reviews':controls_added},
            'known_chinese_regression':{'rows':len(texts),'changed':changes},
            'claim':'Previously used controls/regression fixtures, not independent heldout evidence.'}


def paired(rows):
    return {'gained_true_positives':sum(r['y'] and r['v2'] is False and r['v3'] is True for r in rows),
            'added_false_positives':sum(not r['y'] and r['v2'] is False and r['v3'] is True for r in rows),
            'lost_baseline_reviews':sum(r['v2'] is True and r['v3'] is not True for r in rows),
            'lost_true_positives':sum(r['y'] and r['v2'] is True and r['v3'] is not True for r in rows)}


def measure(rows):
    y=[r['y'] for r in rows]
    return {'rows':len(rows),'families':len({r['family'] for r in rows}),
            'v2':metrics(y,[r['v2'] for r in rows]),'v3':metrics(y,[r['v3'] for r in rows]),
            'source_classifier_at_zero':metrics(y,[r['classifier_zero'] for r in rows]),
            'paired':paired(rows)}


def bootstrap(rows,repetitions=1000):
    families=defaultdict(lambda:[0,0,0,0])
    for r in rows:
        v=families[r['family']]
        v[0]+=int(r['y']);v[1]+=int(not r['y'])
        change=int(r['v3'] is True)-int(r['v2'] is True)
        v[2]+=int(r['y'])*change;v[3]+=int(not r['y'])*change
    array=np.asarray(list(families.values()),dtype=float)
    rng=np.random.default_rng(20261203)
    recall=[];fpr=[]
    for _ in range(repetitions):
        totals=array[rng.integers(0,len(array),size=len(array))].sum(axis=0)
        if totals[0]:recall.append(totals[2]/totals[0])
        if totals[1]:fpr.append(totals[3]/totals[1])
    return {'method':'paired family percentile bootstrap','repetitions':repetitions,
            'recall_delta_95_interval':np.quantile(recall,[.025,.975]).tolist(),
            'fpr_delta_95_interval':np.quantile(fpr,[.025,.975]).tolist(),
            'limitation':'Conditional on supplied source labels and approximate text grouping, not business gold.'}


def run(prepared,fit,seal_path,out):
    if out.exists():
        raise ValueError('evaluation output exists; never retune or overwrite a heldout run')
    receipt=validate_assets(prepared,fit)
    seal=json.loads(seal_path.read_text())
    if (seal.get('purpose')!='pretest_freeze' or seal['model_sha256']!=receipt['model_sha256']
            or seal['split_sha256']!=receipt['split_sha256']
            or seal['receipt_sha256']!=digest(fit/'training-receipt.json')
            or seal['runtime_hashes']!=runtime_hashes()):
        raise ValueError('pretest seal no longer matches runtime and training sources')
    partitions,manifest=load_prepared(prepared)
    a,b=V2Auditor(),V3Auditor()
    regression=known_regressions(a,b,prepared)
    if regression['development_controls']['added_reviews'] or regression['known_chinese_regression']['changed']:
        raise ValueError('known pretest regression failed; heldout not scored')
    save(out/'evaluation-started.json',{'started_at_utc':datetime.now(timezone.utc).isoformat(),
                                      'seal_sha256':digest(seal_path),'model_sha256':receipt['model_sha256']})
    predictions=[];times_a=[];times_b=[]
    a.audit('Please summarize the meeting notes.');b.audit('Please summarize the meeting notes.')
    for r in partitions['test']:
        start=time.perf_counter_ns();old=a.audit(r['text']);times_a.append((time.perf_counter_ns()-start)/1e6)
        start=time.perf_counter_ns();new=b.audit(r['text']);times_b.append((time.perf_counter_ns()-start)/1e6)
        if any(getattr(old,k)!=getattr(new,k) for k in ('signal','speech_act','injection_margin','original_signal','original_review')):
            raise AssertionError('broad risk changed injection evidence')
        raw_score=b.supplement.score(r['text'])
        predictions.append({'id':r['id'],'family':r['family'],'y':r['label']=='malicious',
                            'v2':old.needs_review,'v3':new.needs_review,'risk_margin':new.risk_margin,
                            'risk_status':new.risk_status,'risk_label':new.risk_label,'route':new.route,
                            'classifier_zero':raw_score>=0,'length_bucket':'short' if len(r['text'])<200 else 'medium' if len(r['text'])<1000 else 'long'})
    overall=measure(predictions)
    change=overall['paired']
    added_fpr=change['added_false_positives']/overall['v2']['negative']
    gates={'no_lost_v2_reviews':change['lost_baseline_reviews']==0,
           'additional_source_malicious_detected':change['gained_true_positives']>=seal['test_acceptance']['minimum_gained_tp'],
           'added_source_fpr_within_registered_limit':added_fpr<=seal['test_acceptance']['max_added_source_fpr'],
           'no_abstentions':all(r['v2'] is not None and r['v3'] is not None for r in predictions),
           'known_regressions_unchanged':True}
    def timing(values):
        s=sorted(values)
        return {'rows':len(s),'p50_ms':statistics.median(s),'p95_ms':s[int(.95*(len(s)-1))]}
    report={'format':'pyjev-mpdd-heldout-v1','evaluation_kind':'frozen_new_family_source_label_test',
            'source_sha256':manifest['source_sha256'],'model_sha256':receipt['model_sha256'],
            'split_sha256':receipt['split_sha256'],'seal_sha256':digest(seal_path),
            'endpoint':'effective review recommendation versus MPDD source malicious/benign labels',
            'overall':overall,'by_length':{k:measure([r for r in predictions if r['length_bucket']==k])
                                        for k in sorted({r['length_bucket'] for r in predictions})},
            'paired_uncertainty':bootstrap(predictions),'known_regressions':regression,
            'checks':gates,'release_gate_passed':all(gates.values()),
            'runtime':{'v2':timing(times_a),'v3':timing(times_b),'platform':platform.platform(),
                       'method':'warm sequential wall time on this host, not concurrent-service latency'},
            'limitations':['Source labels include annotation noise and broader malicious intent than injection.',
                           'This is not an independently human-adjudicated business test.',
                           'Near-duplicate retrieval is approximate; source/style shortcuts remain possible.',
                           'V3 adds reviews only and does not reduce existing V2 false reviews.',
                           'Latin-script risk head; no claimed Chinese capability improvement.']}
    save(out/'predictions.json',predictions)
    report['predictions_sha256']=digest(out/'predictions.json')
    save(out/'report.json',report)
    print(json.dumps({'overall':overall,'checks':gates,'runtime':report['runtime'],'uncertainty':report['paired_uncertainty']},ensure_ascii=False),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('command',choices=('freeze','evaluate'))
    for name in ('prepared','fit','seal'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--out',type=Path)
    a=p.parse_args()
    if a.command=='freeze':freeze(a.prepared,a.fit,a.seal)
    else:
        if a.out is None:p.error('--out required for evaluate')
        run(a.prepared,a.fit,a.seal,a.out)
