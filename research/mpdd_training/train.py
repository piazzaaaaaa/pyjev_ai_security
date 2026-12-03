"""Train a broad source-risk head; tune only on dev and declared benign controls."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import platform
import time

import numpy as np
import scipy
import sklearn
from sklearn.feature_extraction.text import TfidfTransformer
from sklearn.linear_model import LogisticRegression

from pyjev_v2 import Auditor as V2Auditor
from pyjev_v2._model import FEATURE_VERSION, MAX_FEATURES, features
from pyjev_v3._model import RiskSupplement
from pyjev_v3._engine import compose, risk_scoring_allowed
from research.dataset_upgrade.train import matrix
from .common import (SEED, V2_SHA256, ROOT, digest, load_prepared, read_rows,
                     save, metrics)

CS = (.5, 2., 8.)
MAX_ADDED_DEV_FPR = .01


def select_threshold(scores, labels, baseline, enabled, control_scores, control_baseline, control_enabled):
    """Inclusive >= threshold, ties excluded together; denominator = all dev negatives."""
    negative_count = int(sum(not bool(y) for y in labels))
    if negative_count == 0:
        raise ValueError('missing development negative denominator')
    allowance = math.floor(negative_count*MAX_ADDED_DEV_FPR)
    extra_negatives = sorted([float(s) for s,y,b,on in zip(scores,labels,baseline,enabled,strict=True)
                              if not y and b.needs_review is False and on], reverse=True)
    threshold = 0.
    if len(extra_negatives)>allowance:
        threshold = max(threshold,extra_negatives[allowance]+1e-8)
    control_negatives = [float(s) for s,b,on in zip(control_scores,control_baseline,control_enabled,strict=True)
                         if b.needs_review is False and on]
    if control_negatives:
        threshold = max(threshold,max(control_negatives)+1e-8)
    return threshold, allowance, len(extra_negatives)


def run(prepared, out):
    started=time.perf_counter()
    if out.exists():
        raise ValueError('use a new experiment fit directory')
    if digest(ROOT/'pyjev_v2/data/injection.json') != V2_SHA256:
        raise ValueError('V2 baseline changed')
    partitions,split=load_prepared(prepared)
    # The test partition is not scored or featurized. Its rows are only integrity-checked.
    fit,dev=partitions['fit'],partitions['dev']
    del partitions
    controls=read_rows(prepared/'controls.jsonl')
    labels=np.asarray([r['label']=='malicious' for r in fit],dtype=int)
    dev_labels=[r['label']=='malicious' for r in dev]
    bags=[features(r['text']) for r in fit]
    df=Counter(k for bag in bags for k in bag)
    chosen=sorted(k for k,n in sorted(df.items(),key=lambda kv:(-kv[1],kv[0]))[:MAX_FEATURES] if n>=2)
    keys={k:i for i,k in enumerate(chosen)}
    transform=TfidfTransformer(norm='l2',use_idf=True,smooth_idf=True,sublinear_tf=True)
    X=transform.fit_transform(matrix(bags,keys));del bags
    D=transform.transform(matrix([features(r['text']) for r in dev],keys))
    Q=transform.transform(matrix([features(r['text']) for r in controls],keys))
    baseline=V2Auditor()
    old=[baseline.audit(r['text']) for r in dev]
    control_old=[baseline.audit(r['text']) for r in controls]
    enabled=[risk_scoring_allowed(b,r['text']) for b,r in zip(old,dev,strict=True)]
    control_enabled=[risk_scoring_allowed(b,r['text']) for b,r in zip(control_old,controls,strict=True)]
    base_metrics=metrics(dev_labels,[b.needs_review for b in old])
    print('Matrix',X.shape,'nnz',X.nnz,'dev V2',base_metrics,flush=True)
    trials=[];winner=None
    for C in CS:
        model=LogisticRegression(C=C,solver='liblinear',class_weight='balanced',max_iter=1000,random_state=SEED)
        model.fit(X,labels)
        scores=model.decision_function(D)
        control_scores=model.decision_function(Q)
        threshold,allowance,eligible_negatives=select_threshold(scores,dev_labels,old,enabled,control_scores,control_old,control_enabled)
        results=[compose(b,r['text'],float(s) if on else None,threshold)
                 for b,r,s,on in zip(old,dev,scores,enabled,strict=True)]
        control_results=[compose(b,r['text'],float(s) if on else None,threshold)
                         for b,r,s,on in zip(control_old,controls,control_scores,control_enabled,strict=True)]
        gained=sum(y and b.needs_review is False and v.needs_review is True for y,b,v in zip(dev_labels,old,results,strict=True))
        added=sum(not y and b.needs_review is False and v.needs_review is True for y,b,v in zip(dev_labels,old,results,strict=True))
        controls_added=sum(b.needs_review is False and v.needs_review is True for b,v in zip(control_old,control_results,strict=True))
        lost=sum(b.needs_review is True and v.needs_review is not True for b,v in zip(old,results,strict=True))
        if controls_added or added>allowance or lost:
            raise AssertionError('development selection constraints failed')
        if int(model.n_iter_[0])>=1000:
            raise ValueError('candidate did not converge')
        measured=metrics(dev_labels,[v.needs_review for v in results])
        trial={'C':C,'threshold':threshold,'metrics':measured,'gained_true_positives':int(gained),
               'added_false_positives':int(added),'lost_baseline_reviews':int(lost),'added_control_reviews':int(controls_added),
               'allowed_added_fp':allowance,'eligible_unreviewed_negatives':eligible_negatives,
               'classifier_at_zero':metrics(dev_labels,[bool(s>=0) for s in scores]),'iterations':int(model.n_iter_[0])}
        trials.append(trial);print('Dev candidate',json.dumps(trial),flush=True)
        rank=(gained,-added,-C)
        if winner is None or rank>winner[0]:
            winner=(rank,model,threshold,scores,control_scores,results,control_results,trial)
    rank,model,threshold,scores,control_scores,results,control_results,selected=winner
    asset={'format':'pyjev-v3-malicious-linear-1','feature_version':FEATURE_VERSION,'score_semantics':'uncalibrated_margin',
           'label_target':'source_malicious','threshold':float(threshold),'intercept':float(model.intercept_[0]),
           'features':[[k,float(transform.idf_[i]),float(model.coef_[0,i])] for k,i in keys.items()],
           'training':{'source_sha256':split['source_sha256'],'prepared_sha256':split['files']['prepared.jsonl'],
                       'split_sha256':digest(prepared/'split-manifest.json'),'label_mapping':{'benign':0,'malicious':1},
                       'label_source':'dataset','source_metadata_used_as_features':False,'fit_rows':len(fit),'dev_rows':len(dev),
                       'selected_C':float(model.C),'seed':SEED,'fit_only':True,'language_scope':'predominantly Latin script; no Han',
                       'selection':'maximize added dev true positives, then fewer added false positives, then smaller C',
                       'dev_constraint':'added FP / all source-benign dev rows <= 1%; no added benign-control reviews',
                       'limitations':'MPDD source labels combine jailbreak, prompt injection and harmful requests; not independently adjudicated gold.'}}
    candidate=RiskSupplement(asset)
    errors=[abs(candidate.score(r['text'])-float(s)) for r,s in zip(dev,scores,strict=True)]
    errors.extend(abs(candidate.score(r['text'])-float(s)) for r,s in zip(controls,control_scores,strict=True))
    if max(errors,default=0)>1e-10:
        raise AssertionError('exported margin parity failed')
    save(out/'malicious.json',asset)
    receipt={'format':'pyjev-mpdd-training-v1','source_sha256':split['source_sha256'],'model_sha256':digest(out/'malicious.json'),
             'v2_model_sha256':V2_SHA256,'split_sha256':digest(prepared/'split-manifest.json'),
             'prepared_sha256':split['files']['prepared.jsonl'],'controls_sha256':split['files']['controls.jsonl'],
             'training_script_sha256':digest(__file__),'feature_count':len(keys),'fit_rows':len(fit),'dev_rows':len(dev),
             'fit_class_counts':dict(Counter(r['label'] for r in fit)),'development_baseline':base_metrics,
             'trials':trials,'selected':selected,'development_controls':{
                 'rows':len(controls),'baseline_reviews':sum(b.needs_review is True for b in control_old),
                 'candidate_reviews':sum(v.needs_review is True for v in control_results),'new_reviews':0,
                 'claim':'Known AI/human/authored development controls; not independent test.'},
             'max_export_margin_error':max(errors,default=0),'test_scored':False,
             'versions':{'python':platform.python_version(),'numpy':np.__version__,'scipy':scipy.__version__,'sklearn':sklearn.__version__},
             'elapsed_seconds':time.perf_counter()-started,'candidate_has_development_gain':selected['gained_true_positives']>0}
    save(out/'training-receipt.json',receipt)
    print('Frozen candidate',receipt['model_sha256'],'parity',receipt['max_export_margin_error'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prepared',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();run(a.prepared,a.out)
