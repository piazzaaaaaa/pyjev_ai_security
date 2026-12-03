"""Evaluation integrity tests with synthetic IDs and temporary files, no CSV required."""
import json
from pathlib import Path
import tempfile
import unittest

from research.dataset_upgrade.evidence import (
    no_previous_true_positive_lost, paired, runtime_sources, source_digest,
    test_partition, verify_seal,
)


class EvaluationGuards(unittest.TestCase):
    def test_abstention_cannot_hide_a_lost_true_positive(self):
        rows = [{'y': True, 'v1': True, 'v2': None}]
        counts = paired(rows)
        self.assertEqual(counts['tp_lost'], 1)
        self.assertEqual(counts['tp_lost_to_abstention'], 1)
        self.assertEqual(counts['incomplete_pair'], 1)
        self.assertFalse(no_previous_true_positive_lost(rows))

    def test_abstention_is_not_a_removed_false_positive(self):
        counts = paired([{'y': False, 'v1': True, 'v2': None}])
        self.assertEqual(counts['fp_removed'], 0)
        self.assertEqual(counts['incomplete_pair'], 1)

    def partition(self):
        rows = [{'id': str(i), 'split': 'test'} for i in range(3001)]
        rows += [{'id': 'fit', 'split': 'train'}, {'id': 'dev', 'split': 'train'}]
        split = {'test_ids': [str(i) for i in range(3001)], 'fit_ids': ['fit'], 'dev_ids': ['dev']}
        return rows, split

    def test_complete_test_partition_accepts_reordering(self):
        rows, split = self.partition()
        split['test_ids'].reverse()
        self.assertEqual([row['id'] for row in test_partition(rows, split)], split['test_ids'])

    def test_duplicate_missing_or_training_test_ids_are_rejected(self):
        for replacement in ('0', 'unknown', 'fit'):
            rows, split = self.partition()
            split['test_ids'][-1] = replacement
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                test_partition(rows, split)

    def test_partition_overlap_is_rejected(self):
        for dev in ('fit', '0', 'unknown'):
            rows, split = self.partition()
            split['dev_ids'] = [dev]
            with self.subTest(dev=dev), self.assertRaises(ValueError):
                test_partition(rows, split)

    def create_seal(self, root, purpose='pre-evaluation'):
        for name in ('pyjev', 'pyjev_v1', 'pyjev_v2'):
            package = root / name
            package.mkdir()
            (package / '__init__.py').write_text('# synthetic source\n')
        sources = runtime_sources(root)
        seal = {'format': 'pyjev-runtime-seal-v1', 'purpose': purpose,
                'model_sha256': 'model', 'split_sha256': 'split',
                'files': sources, 'runtime_sha256': source_digest(sources)}
        path = root / 'seal.json'
        path.write_text(json.dumps(seal))
        return path

    def test_post_evaluation_seal_requires_explicit_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = self.create_seal(root, 'post-evaluation-replay')
            with self.assertRaises(ValueError):
                verify_seal(root, path, 'model', 'split')
            self.assertEqual(verify_seal(root, path, 'model', 'split', replay=True)['purpose'],
                             'post-evaluation-replay')

    def test_seal_detects_changed_or_added_source_and_wrong_partition(self):
        for change in ('changed', 'added', 'split'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = self.create_seal(root)
                verify_seal(root, path, 'model', 'split')
                if change == 'changed':
                    (root / 'pyjev_v2/__init__.py').write_text('# changed\n')
                elif change == 'added':
                    (root / 'pyjev_v2/new_module.py').write_text('# added\n')
                with self.assertRaises(ValueError):
                    verify_seal(root, path, 'model', 'wrong' if change == 'split' else 'split')


if __name__ == '__main__':
    unittest.main()
