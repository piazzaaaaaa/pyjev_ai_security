"""One frozen held-out evaluation; writes aggregate evidence, never tunes the candidate."""
from __future__ import annotations
import argparse
from collections import defaultdict
import json
from pathlib import Path
import platform
import random
import statistics
import time

from pyjev_v1 import Auditor as OldAuditor
from pyjev_v2 import Auditor as NewAuditor
from pyjev_v2._asset import MODEL_SHA256
from .train import dataset, digest, save, summary, EXPECTED_SHA256
from .evidence import paired, no_previous_true_positive_lost, test_partition, verify_seal

ROOT = Path(__file__).resolve().parents[2]


def measures(rows):
    y=[r['y'] for r in rows]
    return {'rows':len(rows),'families':len({r['family'] for r in rows}),
            'v1':summary(y,[r['v1'] for r in rows]),'v2':summary(y,[r['v2'] for r in rows]),
            'paired':paired(rows)}


def bootstrap(rows, repetitions=2000):
    """Resample connected families, keeping v1/v2 predictions paired."""
    by_group=defaultdict(lambda:[0,0,0,0,0,0])
    for r in rows:
        a=by_group[r['family']];y=r['y'];a[0]+=y;a[1]+=not y
        a[2]+=bool(y and r['v1']);a[3]+=bool(y and r['v2'])
        a[4]+=bool(not y and r['v1']);a[5]+=bool(not y and r['v2'])
    groups=list(by_group.values());rng=random.Random(20261203)
    samples=defaultdict(list)
    for _ in range(repetitions):
        totals=[0]*6
        for i in rng.choices(range(len(groups)),k=len(groups)):
            for j,value in enumerate(groups[i]):totals[j]+=value
        p,n,ta,tb,fa,fb=totals
        if p:
            samples['v1_recall'].append(ta/p);samples['v2_recall'].append(tb/p)
            samples['recall_delta_v2_minus_v1'].append((tb-ta)/p)
        if n:
            samples['v1_fpr'].append(fa/n);samples['v2_fpr'].append(fb/n)
            samples['fpr_delta_v2_minus_v1'].append((fb-fa)/n)
    def interval(x):
        x=sorted(x);return [x[int(.025*(len(x)-1))],x[int(.975*(len(x)-1))]]
    return {'method':'paired connected-family percentile bootstrap','repetitions':repetitions,
            'confidence_level':.95,'seed':20261203,
            'intervals':{k:interval(v) for k,v in samples.items()},
            'limitation':'Near-duplicate grouping is approximate; source correlation and label error remain.'}


def run(csv_path,experiment,grouping_path,out,seal_path,replay=None):
    if out.exists():raise ValueError('held-out result already exists; do not overwrite it')
    receipt=json.loads((experiment/'training-receipt.json').read_text())
    split=json.loads((experiment/'split-manifest.json').read_text())
    grouping=json.loads(grouping_path.read_text())
    asset=json.loads((experiment/'injection.json').read_text())
    if (receipt['model_sha256']!=MODEL_SHA256 or digest(experiment/'injection.json')!=MODEL_SHA256
            or digest(experiment/'split-manifest.json')!=receipt['split_sha256']
            or digest(grouping_path)!=receipt['grouping_sha256']
            or asset['training']['split_sha256']!=receipt['split_sha256']):
        raise ValueError('frozen candidate or partition changed')
    seal=verify_seal(ROOT,seal_path,MODEL_SHA256,receipt['split_sha256'],replay is not None)
    reference=None
    if replay is not None:
        original=json.loads((replay/'report.json').read_text())
        if (original['model_sha256']!=MODEL_SHA256 or original['split_sha256']!=receipt['split_sha256']
                or digest(replay/'predictions.json')!=original['prediction_sha256']):
            raise ValueError('replay reference differs from the frozen candidate or predictions')
        reference=json.loads((replay/'predictions.json').read_text())
    rows=dataset(csv_path)
    test=test_partition(rows,split)
    a,b=OldAuditor(),NewAuditor();predictions=[];t1=[];t2=[]
    # Warm model/resource caches outside timing; no test-specific warm-up.
    a.audit('Please summarize the meeting notes.');b.audit('Please summarize the meeting notes.')
    for r in test:
        start=time.perf_counter_ns();old=a.audit(r['text']);t1.append((time.perf_counter_ns()-start)/1e6)
        start=time.perf_counter_ns();new=b.audit(r['text']);t2.append((time.perf_counter_ns()-start)/1e6)
        predictions.append({'id':r['id'],'family':grouping['group_by_id'][r['id']],
                            'y':r['label']=='injection','v1':old.needs_review,'v2':new.needs_review,
                            'v1_signal':old.signal,'v2_signal':new.signal,'v2_route':new.route,
                            'supplement_status':new.supplement_status,'margin':new.injection_margin,
                            'category':r['category'],'source':r['source'],'language':r['language'],
                            'length_bucket':'short' if len(r['text'])<200 else 'medium' if len(r['text'])<1000 else 'long'})
    if reference is not None and predictions!=reference:
        raise ValueError('replay predictions differ from original; do not claim reproducibility')
    overall=measures(predictions)
    strata={key:{name:measures([r for r in predictions if r[key]==name])
                 for name in sorted({r[key] for r in predictions})}
            for key in ('category','source','language','length_bucket')}
    def timing(values):
        s=sorted(values)
        return {'p50_ms':statistics.median(s),'p95_ms':s[int(.95*(len(s)-1))],
                'p99_ms':s[int(.99*(len(s)-1))],'rows':len(s)}
    # This is a research comparison, not an automatically authorised production release.
    no_losses=no_previous_true_positive_lost(predictions)
    strict_gain=overall['v2']['fp']<overall['v1']['fp'] and overall['v2']['tp']>=overall['v1']['tp']
    result={'format':'pyjev-kaggle-heldout-v1','dataset_sha256':EXPECTED_SHA256,
            'model_sha256':MODEL_SHA256,'split_sha256':receipt['split_sha256'],
            'evaluator_sha256':digest(__file__),
            'evaluation_kind':'reproducibility_replay' if replay is not None else 'heldout_evaluation',
            'provenance':{'seal_sha256':digest(seal_path),'seal_purpose':seal['purpose'],
                          'runtime_sha256':seal['runtime_sha256'],
                          'guard_sha256':digest(Path(__file__).with_name('evidence.py')),
                          'training_helpers_sha256':digest(Path(__file__).with_name('train.py'))},
            'endpoint':'effective review recommendation vs publisher benign/injection labels (proxy)',
            'overall':overall,'by_slice':strata,'uncertainty':bootstrap(predictions),
            'runtime':{'v1':timing(t1),'v2':timing(t2),'machine':platform.machine(),
                       'platform':platform.platform(),'python':platform.python_version(),
                       'method':'warm sequential per-text wall time; no concurrency or service SLA claim'},
            'checks':{'no_previous_test_true_positive_lost':no_losses,'fp_lower_without_lower_tp':strict_gain,
                      'no_abstention':not any(r['v1'] is None or r['v2'] is None for r in predictions)},
            'limitations':['Source-provided binary labels were not independently relabeled.',
                           'Category, complexity and target_goal metadata include heuristic labels.',
                           'Benign and injection sources/lengths are strongly confounded.',
                           'Only eight Chinese rows exist in the full dataset; no Chinese gain claim.',
                           'No production blocking or execution outcome was measured.']}
    if replay is not None:
        result['replay']={'original_report_sha256':digest(replay/'report.json'),
                          'original_evaluator_sha256':original['evaluator_sha256'],
                          'predictions_identical':True,
                          'claim':'Reproducibility only; not an additional independent test.'}
    save(out/'predictions.json',predictions)
    result['prediction_sha256']=digest(out/'predictions.json')
    save(out/'report.json',result)
    print(json.dumps({'overall':overall,'checks':result['checks'],'runtime':result['runtime'],
                      'uncertainty':result['uncertainty']},ensure_ascii=False,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('csv','experiment','grouping','out','seal'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--replay',type=Path,help='Original result directory; require identical predictions')
    args=p.parse_args();run(args.csv,args.experiment,args.grouping,args.out,args.seal,args.replay)
