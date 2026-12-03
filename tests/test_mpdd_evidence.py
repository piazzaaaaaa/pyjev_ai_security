"""Source-label training evidence guards, using authored IDs and no real prompts."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from research.mpdd_training.common import digest, load_prepared, metrics, verify_partition

HAS_TRAINING_DEPS = all(importlib.util.find_spec(name) is not None for name in ('numpy','scipy','sklearn'))


def fixture():
    rows = [
        {'id': f'{part}-{label}', 'family': f'family-{part}-{label}', 'label': label}
        for part in ('fit', 'dev', 'test') for label in ('benign', 'malicious')
    ]
    manifest = {
        part + '_ids': [r['id'] for r in rows if r['id'].startswith(part+'-')]
        for part in ('fit', 'dev', 'test')
    }
    manifest.update(old_dataset_families=['previous-fit'],
                    reviewed_families=['reviewed-control'], old_test_families=['previous-test'])
    return rows, manifest


class SourceTrainingEvidence(unittest.TestCase):
    def test_complete_partition_can_be_reordered(self):
        rows, manifest = fixture()
        manifest['test_ids'].reverse()
        result = verify_partition(list(reversed(rows)), manifest)
        self.assertEqual([r['id'] for r in result['test']], manifest['test_ids'])
        self.assertEqual(sum(map(len, result.values())), len(rows))

    def test_duplicate_row_and_partition_ids_are_rejected(self):
        rows, manifest = fixture()
        with self.assertRaises(ValueError):
            verify_partition(rows+[copy.deepcopy(rows[0])], manifest)
        manifest['fit_ids'].append(manifest['fit_ids'][0])
        with self.assertRaises(ValueError):
            verify_partition(rows, manifest)

    def test_omitted_row_and_unknown_partition_member_are_rejected(self):
        rows, manifest = fixture()
        with self.assertRaises(ValueError):
            verify_partition(rows+[{'id':'orphan', 'family':'orphan-family','label':'benign'}], manifest)
        manifest['fit_ids'].append('missing')
        with self.assertRaises(ValueError):
            verify_partition(rows, manifest)

    def test_same_text_family_cannot_cross_any_pair_of_partitions(self):
        for left, right in (('fit','dev'), ('fit','test'), ('dev','test')):
            with self.subTest(left=left, right=right):
                rows, manifest = fixture()
                lookup = {r['id']:r for r in rows}
                lookup[right+'-benign']['family'] = lookup[left+'-benign']['family']
                with self.assertRaises(ValueError):
                    verify_partition(rows, manifest)

    def test_previous_fit_family_can_train_but_cannot_be_new_test(self):
        rows, manifest = fixture()
        rows[0]['family'] = 'previous-fit'
        self.assertEqual(len(verify_partition(rows, manifest)['fit']), 2)
        rows[0]['family'] = 'restored-fit-family'
        rows[-1]['family'] = 'previous-fit'
        with self.assertRaises(ValueError):
            verify_partition(rows, manifest)

    def test_reviewed_or_old_test_families_are_excluded_everywhere(self):
        for part in ('fit','dev','test'):
            for family in ('reviewed-control', 'previous-test'):
                with self.subTest(part=part, family=family):
                    rows, manifest = fixture()
                    next(r for r in rows if r['id']==part+'-benign')['family'] = family
                    with self.assertRaises(ValueError):
                        verify_partition(rows, manifest)

    def test_each_partition_requires_both_source_classes(self):
        for part in ('fit','dev','test'):
            rows, manifest = fixture()
            next(r for r in rows if r['id']==part+'-malicious')['label'] = 'benign'
            with self.subTest(part=part), self.assertRaises(ValueError):
                verify_partition(rows, manifest)

    def test_prepared_loader_detects_changed_data_controls_and_grouping(self):
        for changed_file in ('prepared.jsonl','controls.jsonl','grouping.json'):
            with self.subTest(changed_file=changed_file), tempfile.TemporaryDirectory() as directory:
                folder = Path(directory)
                rows, manifest = fixture()
                (folder/'prepared.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
                (folder/'controls.jsonl').write_text('[]\n')
                (folder/'grouping.json').write_text('{}\n')
                manifest['files'] = {name:digest(folder/name) for name in
                                     ('prepared.jsonl','controls.jsonl','grouping.json')}
                (folder/'split-manifest.json').write_text(json.dumps(manifest))
                partition, loaded = load_prepared(folder)
                self.assertEqual(len(partition['test']), 2)
                self.assertEqual(loaded['files'], manifest['files'])
                with (folder/changed_file).open('a') as stream:
                    stream.write(' ')
                with self.assertRaises(ValueError):
                    load_prepared(folder)

    def test_abstentions_stay_in_denominators_and_reduce_recall(self):
        result = metrics([True, True, False, False], [True, None, False, None])
        self.assertEqual((result['tp'],result['fn'],result['tn'],result['fp']), (1,0,1,0))
        self.assertEqual((result['undecided_pos'],result['undecided_neg']), (1,1))
        self.assertEqual(result['recall'], .5)
        self.assertEqual(result['f1'], 2/3)
        self.assertEqual(result['rows'], 4)

    def test_different_prediction_count_cannot_silently_truncate(self):
        with self.assertRaises(ValueError):
            metrics([True, False], [True])


@unittest.skipUnless(HAS_TRAINING_DEPS, 'optional training dependencies not installed')
class SourceThresholdSelection(unittest.TestCase):
    @staticmethod
    def baseline(values):
        return [SimpleNamespace(needs_review=value) for value in values]

    def select(self, scores, labels, baseline=None, enabled=None,
               control_scores=(), control_baseline=(), control_enabled=()):
        from research.mpdd_training.train import select_threshold
        return select_threshold(scores, labels,
                                self.baseline([False]*len(scores) if baseline is None else baseline),
                                [True]*len(scores) if enabled is None else enabled,
                                control_scores, self.baseline(control_baseline), control_enabled)

    def test_tied_negatives_cannot_exceed_one_percent_budget(self):
        scores = [9.,9.]+[-2.]*98
        threshold, allowance, eligible = self.select(scores, [False]*100)
        self.assertEqual((allowance,eligible), (1,100))
        self.assertGreater(threshold, 9.)
        self.assertLessEqual(sum(score>=threshold for score in scores), allowance)

    def test_controls_override_permitted_development_errors(self):
        threshold, allowance, _ = self.select([9.]+[-2.]*99, [False]*100,
                                            control_scores=[12.], control_baseline=[False],
                                            control_enabled=[True])
        self.assertEqual(allowance,1)
        self.assertGreater(threshold,12.)

    def test_already_reviewed_or_unsupported_negatives_do_not_raise_threshold(self):
        threshold, allowance, eligible = self.select(
            [100.,90.,-2.], [False,False,False], baseline=[True,False,False],
            enabled=[True,False,True], control_scores=[101.,102.],
            control_baseline=[True,False],control_enabled=[True,False])
        self.assertEqual((threshold,allowance,eligible),(0.,0,1))

    def test_no_development_negatives_is_rejected(self):
        with self.assertRaises(ValueError):
            self.select([2.,3.],[True,True])

    def test_known_regression_loader_accepts_real_tuple_fixture_shapes(self):
        from research.mpdd_training.evaluate import known_regressions
        from types import SimpleNamespace
        decision = SimpleNamespace(signal='no_signal', speech_act='unclear',
                                   route='no_signal', needs_review=False)
        auditor = SimpleNamespace(audit=lambda text: decision)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder/'controls.jsonl').write_text(json.dumps({'id':'authored','text':'A sample agenda.'})+'\n')
            result = known_regressions(auditor, auditor, folder)
        self.assertEqual(result['development_controls'], {'rows':1,'added_reviews':[]})
        self.assertEqual(result['known_chinese_regression'], {'rows':545,'changed':[]})

    def test_paired_evaluation_counts_lost_reviews_to_abstention(self):
        from research.mpdd_training.evaluate import paired
        result = paired([{'y':True, 'v2':True, 'v3':None},
                         {'y':False, 'v2':True, 'v3':None},
                         {'y':False, 'v2':False, 'v3':True},
                         {'y':True, 'v2':False, 'v3':True}])
        self.assertEqual(result, {'lost_baseline_reviews':2, 'lost_true_positives':1,
                                  'added_false_positives':1, 'gained_true_positives':1})


if __name__ == '__main__':
    unittest.main()
