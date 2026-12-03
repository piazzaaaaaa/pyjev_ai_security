"""Record candidate source hashes before evaluation, or transparently seal a replay."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

from pyjev_v2._asset import MODEL_SHA256
from .evidence import digest, runtime_sources, source_digest

ROOT = Path(__file__).resolve().parents[2]


def run(experiment, out, post_evaluation_replay=False):
    receipt = json.loads((experiment / 'training-receipt.json').read_text(encoding='utf-8'))
    if (receipt['model_sha256'] != MODEL_SHA256
            or digest(experiment / 'injection.json') != MODEL_SHA256
            or digest(ROOT / 'pyjev_v2/data/injection.json') != MODEL_SHA256
            or digest(experiment / 'split-manifest.json') != receipt['split_sha256']):
        raise ValueError('candidate or partition differs from training receipt')
    sources = runtime_sources(ROOT)
    seal = {
        'format': 'pyjev-runtime-seal-v1',
        'created_at_utc': datetime.now(timezone.utc).isoformat(),
        'purpose': 'post-evaluation-replay' if post_evaluation_replay else 'pre-evaluation',
        'model_sha256': MODEL_SHA256,
        'split_sha256': receipt['split_sha256'],
        'runtime_sha256': source_digest(sources),
        'files': sources,
        'limitation': ('This source seal was recorded after the original evaluation and only binds '
                      'the reproducibility replay. It does not establish a pre-test source seal.'
                      if post_evaluation_replay else
                      'Operator-recorded local evidence, not a trusted timestamp or proof of no prior testing.'),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open('x', encoding='utf-8') as stream:
        json.dump(seal, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write('\n')
    print(json.dumps({'purpose': seal['purpose'], 'runtime_sha256': seal['runtime_sha256']}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experiment', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--post-evaluation-replay', action='store_true')
    args = parser.parse_args()
    run(args.experiment, args.out, args.post_evaluation_replay)
