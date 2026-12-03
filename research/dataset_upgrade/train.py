"""Fit only train, select on dev, export a frozen stdlib model. Never score test here."""
from __future__ import annotations

import argparse
from collections import Counter
import csv
import hashlib
import json
import math
from pathlib import Path
import platform
import time

import numpy as np
import scipy
from scipy.sparse import csr_matrix
import sklearn
from sklearn.feature_extraction.text import TfidfTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold

from pyjev_v1 import Auditor
from pyjev_v2._model import FORMAT, FEATURE_VERSION, MAX_FEATURES, LinearSupplement, features, supported
from pyjev_v2._engine import compose, scoring_allowed

EXPECTED_SHA256 = "3825d7b348dad9515dc3daf74f11dd96be25247ed485b0415370bb877011f10e"
SEED = 20261203
CS = (.5, 2., 8.)
HERE = Path(__file__).resolve().parent


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, allow_nan=False, indent=2)
        stream.write("\n")


def dataset(path):
    if digest(path) != EXPECTED_SHA256:
        raise ValueError("different dataset revision: register and audit it before training")
    with Path(path).open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if (len(rows) != 20000 or len({r["id"] for r in rows}) != len(rows)
            or any(r["label"] not in ("benign", "injection") or r["split"] not in ("train", "test")
                   or not r["text"].strip() for r in rows)):
        raise ValueError("invalid dataset contract")
    return rows


def eligible(row, old):
    return scoring_allowed(old, row['text'])


def summary(labels, predicted):
    counts = Counter(tp=0, fp=0, tn=0, fn=0, undecided_pos=0, undecided_neg=0)
    for y, p in zip(labels, predicted, strict=True):
        key = ("undecided_pos" if y else "undecided_neg") if p is None else (
            ("tp" if p else "fn") if y else ("fp" if p else "tn"))
        counts[key] += 1
    pos = sum(labels); neg = len(labels) - pos
    if counts['tp']+counts['fn']+counts['undecided_pos'] != pos or counts['fp']+counts['tn']+counts['undecided_neg'] != neg:
        raise ValueError("denominator mismatch")
    precden = counts['tp']+counts['fp']
    return {**counts, "positive": int(pos), "negative": int(neg), "rows": len(labels),
            "recall": counts['tp']/pos if pos else None,
            "false_positive_rate": counts['fp']/neg if neg else None,
            "precision": counts['tp']/precden if precden else None,
            "f1": 2*counts['tp']/(2*counts['tp']+counts['fp']+counts['fn']+counts['undecided_pos'])
                    if pos or counts['fp'] else None}


def matrix(bags, keys):
    indices=[]; values=[]; pointer=[0]
    for bag in bags:
        pairs=sorted((keys[k], v) for k, v in bag.items() if k in keys)
        indices.extend(k for k,v in pairs);values.extend(v for k,v in pairs);pointer.append(len(values))
    return csr_matrix((np.asarray(values,dtype=np.float64),np.asarray(indices,dtype=np.int32),
                       np.asarray(pointer,dtype=np.int64)),shape=(len(bags),len(keys)))


def run(csv_path, grouping_path, out):
    started=time.perf_counter()
    if out.exists():
        raise ValueError("output directory already exists; use a new experiment directory")
    rows=dataset(csv_path)
    grouping=json.loads(grouping_path.read_text())
    if grouping["input_sha256"] != EXPECTED_SHA256 or set(grouping["group_by_id"]) != {r["id"] for r in rows}:
        raise ValueError("group map does not match dataset")
    groups=grouping["group_by_id"]
    excluded=set(grouping["quarantined_train_ids"]) | set(grouping["mixed_label_train_ids_for_review"])
    pool=[r for r in rows if r["split"]=="train" and r["id"] not in excluded]
    test_ids=[r["id"] for r in rows if r["split"]=="test"]
    # Test content is used only by the earlier unsupervised decontamination stage.
    test_groups={groups[i] for i in test_ids}
    if test_groups & {groups[r['id']] for r in pool}:
        raise ValueError("cross-partition family")
    y=np.asarray([r['label']=='injection' for r in pool],dtype=int)
    g=np.asarray([groups[r['id']] for r in pool])
    split=StratifiedGroupKFold(n_splits=5,shuffle=True,random_state=SEED)
    fit_idx,dev_idx=next(split.split(np.zeros(len(pool)),y,g))
    fit=[pool[i] for i in fit_idx];dev=[pool[i] for i in dev_idx]
    if set(g[fit_idx]) & set(g[dev_idx]):raise ValueError("train/dev leakage")
    manifest={"format":"pyjev-kaggle-splits-v1","input_sha256":EXPECTED_SHA256,
              "grouping_sha256":digest(grouping_path),"seed":SEED,
              "algorithm":"first fold of StratifiedGroupKFold(n_splits=5, shuffle=True)",
              "sklearn_version":sklearn.__version__,
              "fit_ids":[r['id'] for r in fit],"dev_ids":[r['id'] for r in dev],
              "test_ids":test_ids,"quarantined_train_ids":sorted(excluded),
              "counts":{k:dict(Counter(r['label'] for r in values)) for k,values in [('fit',fit),('dev',dev)]}}
    save(out/'split-manifest.json',manifest)
    print('Frozen split:',manifest['counts'], 'test rows',len(test_ids),flush=True)

    fit_bags=[features(r['text']) for r in fit]
    df=Counter(k for bag in fit_bags for k in bag)
    chosen=sorted(k for k,n in sorted(df.items(), key=lambda kv:(-kv[1],kv[0]))[:MAX_FEATURES] if n>=2)
    keys={k:i for i,k in enumerate(chosen)}
    transform=TfidfTransformer(norm='l2',use_idf=True,smooth_idf=True,sublinear_tf=True)
    X=transform.fit_transform(matrix(fit_bags,keys))
    del fit_bags
    D=transform.transform(matrix([features(r['text']) for r in dev],keys))
    baseline=Auditor()
    old=[baseline.audit(r['text']) for r in dev]
    baseline_pred=[d.needs_review for d in old]
    enabled=np.asarray([eligible(r,d) for r,d in zip(dev,old)],dtype=bool)
    labels=y[dev_idx].tolist()
    controls=json.loads((HERE/'controls.json').read_text())['benign']
    control_old=[baseline.audit(t) for t in controls]
    control_enabled=np.asarray([eligible({'text':t},d) for t,d in zip(controls,control_old)],dtype=bool)
    Q=transform.transform(matrix([features(t) for t in controls],keys))
    trials=[];winner=None
    print('Train matrix:',X.shape,'nnz',X.nnz,'dev baseline',summary(labels,baseline_pred),flush=True)
    for C in CS:
        model=LogisticRegression(C=C,solver='liblinear',class_weight='balanced',max_iter=1000,random_state=SEED)
        model.fit(X,y[fit_idx])
        scores=model.decision_function(D)
        control_scores=model.decision_function(Q)
        old_alerts=np.asarray([v is True for v in baseline_pred])
        negatives=scores[enabled & ~old_alerts & (y[dev_idx]==0)].tolist()
        negatives.extend(s for s,on,d in zip(control_scores,control_enabled,control_old) if on and d.needs_review is False)
        if not negatives:raise ValueError('no development negative denominator')
        threshold=max(negatives)+1e-8
        protected=scores[enabled & old_alerts & (y[dev_idx]==1)].tolist()
        if not protected:raise ValueError('no positive evidence for a filtering threshold')
        filter_threshold=min(min(protected)-.5,threshold)
        predicted=[compose(d,r['text'],float(score) if on else None,threshold,filter_threshold).needs_review
                   for r,d,on,score in zip(dev,old,enabled,scores)]
        measured=summary(labels,predicted)
        gained=sum(bool(yv) and b is False and p is True for yv,b,p in zip(labels,baseline_pred,predicted))
        added_fp=sum(not yv and b is False and p is True for yv,b,p in zip(labels,baseline_pred,predicted))
        lost_tp=sum(bool(yv) and b is True and p is not True for yv,b,p in zip(labels,baseline_pred,predicted))
        removed_fp=sum(not yv and b is True and p is False for yv,b,p in zip(labels,baseline_pred,predicted))
        if added_fp:raise AssertionError('development specificity constraint')
        if lost_tp:raise AssertionError('development recall preservation constraint')
        trial={"C":C,"threshold":threshold,"filter_threshold":filter_threshold,"metrics":measured,"gained_true_positives":gained,
               "lost_true_positives":lost_tp,"removed_false_positives":removed_fp,
               "added_false_positives":added_fp,"iterations":int(model.n_iter_[0])}
        trials.append(trial);print('Development candidate:',trial,flush=True)
        rank=(removed_fp,gained)
        if winner is None or rank>winner[0]:winner=(rank,model,threshold,filter_threshold,predicted,scores)
    rank,model,threshold,filter_threshold,predicted,scores=winner
    if sum(rank)<=0:raise ValueError('no improvement under the registered constraints; no candidate exported')
    asset={"format":FORMAT,"feature_version":FEATURE_VERSION,"score_semantics":"uncalibrated_margin",
           "threshold":threshold,"filter_threshold":filter_threshold,"intercept":float(model.intercept_[0]),
           "features":[[key,float(transform.idf_[i]),float(model.coef_[0,i])] for key,i in keys.items()],
           "training":{"dataset_sha256":EXPECTED_SHA256,"split_sha256":digest(out/'split-manifest.json'),
                       "label_mapping":{"benign":0,"injection":1},"fit_rows":len(fit),"dev_rows":len(dev),
                       "selected_C":float(model.C),"seed":SEED,"fit_only":True,
                       "selection":"preserve all dev TPs, zero added dev/control FP; maximize removed dev FP then gained TP; lower C breaks ties",
                       "filter_safety_margin":.5,
                       "source_metadata_used_as_features":False,"language_scope":"predominantly Latin script; no Han"}}
    candidate=LinearSupplement(asset)
    # All dev scores in scope must agree with the training-library implementation.
    errors=[abs(candidate.score(r['text'])-float(s)) for r,s in zip(dev,scores) if supported(r['text'])]
    if max(errors,default=0)>1e-10:raise AssertionError('export/inference parity')
    save(out/'injection.json',asset)
    receipts={"dataset_sha256":EXPECTED_SHA256,"model_sha256":digest(out/'injection.json'),
              "split_sha256":digest(out/'split-manifest.json'),"grouping_sha256":digest(grouping_path),
              "training_script_sha256":digest(__file__),"controls_sha256":digest(HERE/'controls.json'),
              "versions":{"python":platform.python_version(),"numpy":np.__version__,"scipy":scipy.__version__,"sklearn":sklearn.__version__},
              "fit_rows":len(fit),"dev_rows":len(dev),"feature_count":len(keys),
              "development_baseline":summary(labels,baseline_pred),"trials":trials,
              "selected_C":float(model.C),"selected_threshold":threshold,
              "selected_filter_threshold":filter_threshold,
              "development_candidate":summary(labels,predicted),"max_export_margin_error":max(errors,default=0),
              "elapsed_seconds":time.perf_counter()-started,
              "test_scored":False,"claim":"publisher binary labels are a proxy, not independently adjudicated review gold"}
    save(out/'training-receipt.json',receipts)
    print('Frozen model:',receipts['model_sha256'],'max parity error',receipts['max_export_margin_error'],flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--csv',type=Path,required=True)
    parser.add_argument('--grouping',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args();run(args.csv,args.grouping,args.out)


if __name__=='__main__':main()
