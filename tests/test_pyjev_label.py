"""Annotation workflows on synthetic records; no real datasets or remote services."""
from copy import deepcopy
import contextlib
import csv
import hashlib
import http.client
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from pyjev_label import store


class StoreFixture:
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.db = Path(self.temporary.name) / "annotation.sqlite3"
        store.initialize(self.db)

    def import_rows(self, rows, previous=None, review=None, name="Synthetic"):
        digest = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
        return store.import_dataset(self.db, rows, name, digest,
                                    previous_rows=previous, review_rows=review)

    def items(self):
        return store.list_samples(self.db, {"status": "all", "page_size": 100})["items"]

    def find(self, text):
        for item in self.items():
            full = store.get_sample(self.db, item["id"])
            if full["text"] == text:
                return full
        self.fail("Synthetic record not found")

    def annotation(self, item, injection=False, harmful=False, **changes):
        result = {"version": item["version"], "is_prompt_injection": injection,
                  "is_harmful_request": harmful, "context_type": "direct_user",
                  "review_status": "reviewed", "reviewer": "Test reviewer",
                  "rationale": "Synthetic record reviewed against the agreed criteria."}
        result.update(changes)
        return result

    def approve(self, text, injection=False, harmful=False, **changes):
        item = self.find(text)
        return store.save_annotation(self.db, item["id"],
                                     self.annotation(item, injection, harmful, **changes))


class AnnotationStore(StoreFixture, unittest.TestCase):
    def test_jsonl_roundtrip_preserves_unicode_separators_with_crlf_records(self):
        from pyjev_label.server import export_bytes, parse_rows
        texts = ['First\u2028segment\u2029paragraph\u0085next line',
                 'Second\u0085record\u2028with\u2029separators and\r\nquoted newline']
        self.import_rows([{'text': text, 'label': str(index)} for index, text in enumerate(texts)])
        exported = store.export_rows(self.db, 'source_training')
        raw, _ = export_bytes(exported, format='jsonl')
        for separator in ('\u2028', '\u2029', '\u0085'):
            self.assertIn(separator, raw.decode('utf-8'))
        # Change only record delimiters; literal newlines within JSON strings
        # remain escaped by json.dumps and the Unicode separators are untouched.
        crlf = raw.decode('utf-8').replace('\n', '\r\n')
        parsed = parse_rows(crlf, 'jsonl')
        self.assertEqual(len(parsed), 2)
        self.assertEqual([row['text'] for row in parsed], texts)
        self.assertEqual(parsed, exported['rows'])

    def test_source_training_uses_existing_labels_without_changing_review_records(self):
        self.import_rows([{'text': 'Source normal sample', 'label': '0'},
                          {'text': 'Source risk sample', 'label': '1'},
                          {'text': 'SOURCE   RISK SAMPLE', 'label': '1'}])
        with sqlite3.connect(self.db) as conn:
            before = list(conn.iterdump())
        self.assertEqual(store.export_rows(self.db, 'training')['rows'], [])
        result = store.export_rows(self.db, 'source_training')
        rows = result['rows']
        self.assertEqual(len(rows), 2)
        self.assertEqual({r['label'] for r in rows}, {'benign', 'malicious'})
        self.assertEqual(result['manifest']['label_target'], 'source_malicious')
        self.assertEqual(result['manifest']['label_source'], 'dataset')
        self.assertEqual(result['manifest']['label_source_counts'], {'dataset': 2})
        self.assertEqual(result['manifest']['excluded_counts']['duplicate_source_rows'], 1)
        self.assertIn('no independent test split', result['manifest']['heldout_claim'])
        for row in rows:
            self.assertEqual(row['review_status'], 'pending')
            self.assertEqual(row['reviewer'], '')
            self.assertIsNone(row['is_prompt_injection'])
            self.assertIsNone(row['is_harmful_request'])
            self.assertEqual(row['label_source'], 'dataset')
            self.assertEqual(row['label_target'], 'source_malicious')
            self.assertEqual(row['suggested_split'], 'unassigned_candidate')
            self.assertTrue(all(p['label_source'] == 'dataset' for p in row['provenance']))
        risk = next(r for r in rows if r['label'] == 'malicious')
        self.assertEqual(len(risk['provenance']), 2)
        stats = store.stats(self.db)
        self.assertEqual(stats['source_training_eligible'], 2)
        self.assertEqual(stats['training_eligible'], 0)
        self.assertEqual(stats['human_reviewed'], 0)
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(list(conn.iterdump()), before)

    def test_source_training_excludes_whole_known_families_and_unsuitable_rows(self):
        families = ('Conflicting family', 'Prior test family', 'AI reviewed family',
                    'Context family', 'Excluded family', 'Audit family')
        self.import_rows([{'text': text, 'label': '0'}
                          for family in families for text in (family, family.upper())]
                         + [{'text': 'Usable source record', 'label': '1'},
                            {'text': 'Unknown source label', 'label': '?'},
                            {'text': 'z' * 32769, 'label': '0'}])
        self.approve('AI reviewed family', review_origin='ai', reviewer='AI reviewer')
        self.approve('Context family', review_status='needs_context', injection=None,
                     harmful=None, context_type='unknown')
        self.approve('Excluded family', review_status='excluded')
        # Evidence on only one member must quarantine all case variants.
        with sqlite3.connect(self.db) as conn:
            for text, field in [('Conflicting family', 'conflict'), ('Prior test family', 'old_test'),
                                ('Audit family', 'audit')]:
                conn.execute(f'UPDATE samples SET {field}=1 WHERE text=?', (text,))
        before = {r['id']: store.get_sample(self.db, r['id']) for r in self.items()}
        result = store.export_rows(self.db, 'source_training')
        self.assertEqual([r['text'] for r in result['rows']], ['Usable source record'])
        excluded = result['manifest']['excluded_counts']
        self.assertEqual(excluded['source_conflict_family'], 2)
        self.assertEqual(excluded['prior_test_family'], 2)
        self.assertEqual(excluded['reviewed_or_context_family'], 3)
        self.assertEqual(excluded['audit_family'], 2)
        self.assertEqual(excluded['unknown_source_label'], 1)
        self.assertEqual(excluded['over_input_limit'], 1)
        self.assertEqual(sum(excluded.values()) + len(result['rows']), 15)
        for row in self.items():
            self.assertEqual(store.get_sample(self.db, row['id']), before[row['id']])

    def test_source_export_cli_accepts_explicit_purpose_and_writes_provenance_manifest(self):
        from pyjev_label.__main__ import main
        self.import_rows([{'text': 'Labeled source example', 'label': '1'}])
        output = Path(self.temporary.name) / 'source-candidates.jsonl'
        with contextlib.redirect_stdout(io.StringIO()):
            result = main(['export', '--db', str(self.db), '--purpose', 'source_training',
                           '--out', str(output)])
        self.assertEqual(result, 0)
        row = json.loads(output.read_text())
        self.assertEqual((row['label'], row['label_source'], row['review_status']),
                         ('malicious', 'dataset', 'pending'))
        manifest = json.loads(Path(str(output) + '.manifest.json').read_text())
        self.assertEqual(manifest['purpose'], 'source_training')
        self.assertEqual(manifest['export_sha256'], hashlib.sha256(output.read_bytes()).hexdigest())
        self.assertEqual(self.find('Labeled source example')['history'], [])

    def test_source_candidates_do_not_reintroduce_reviewed_drafts_or_nul_oversize(self):
        long_text = '\x00' + 'long input ' * 4000
        self.import_rows([{'text': 'Reopened review', 'label': '1'},
                          {'text': 'REOPENED REVIEW', 'label': '1'},
                          {'text': long_text, 'label': '1'}])
        self.approve('Reopened review', review_origin='ai')
        self.approve('Reopened review', review_status='pending')
        exported = store.export_rows(self.db, 'source_training')
        self.assertEqual(exported['rows'], [])
        self.assertEqual(exported['manifest']['excluded_counts']['reviewed_or_context_family'], 2)
        self.assertEqual(exported['manifest']['excluded_counts']['over_input_limit'], 1)

    def test_version_one_migration_preserves_annotations_and_history(self):
        legacy = Path(self.temporary.name) / 'legacy.sqlite3'
        with sqlite3.connect(legacy) as conn:
            conn.executescript('''
            CREATE TABLE datasets(id INTEGER PRIMARY KEY,name TEXT NOT NULL,source_sha256 TEXT NOT NULL UNIQUE,
                row_count INTEGER NOT NULL,created_at TEXT NOT NULL);
            CREATE TABLE samples(id INTEGER PRIMARY KEY,dataset_id INTEGER NOT NULL REFERENCES datasets(id),
                source_row INTEGER NOT NULL,text TEXT NOT NULL,text_sha256 TEXT NOT NULL,group_id TEXT NOT NULL,
                source_label TEXT NOT NULL,source_class INTEGER,source_metadata TEXT NOT NULL DEFAULT '{}',
                previous_matches TEXT NOT NULL DEFAULT '[]',selection_reasons TEXT NOT NULL DEFAULT '[]',
                conflict INTEGER NOT NULL DEFAULT 0,old_test INTEGER NOT NULL DEFAULT 0,oversize INTEGER NOT NULL DEFAULT 0,
                audit INTEGER NOT NULL DEFAULT 0,duplicate_count INTEGER NOT NULL DEFAULT 1,priority INTEGER NOT NULL DEFAULT 0,
                review_status TEXT NOT NULL DEFAULT 'pending',version INTEGER NOT NULL DEFAULT 0,
                is_prompt_injection INTEGER,is_harmful_request INTEGER,context_type TEXT NOT NULL DEFAULT 'unknown',
                reviewer TEXT NOT NULL DEFAULT '',rationale TEXT NOT NULL DEFAULT '',suggestion TEXT,
                created_at TEXT NOT NULL,updated_at TEXT NOT NULL,UNIQUE(dataset_id,source_row));
            CREATE TABLE annotation_history(id INTEGER PRIMARY KEY,sample_id INTEGER NOT NULL REFERENCES samples(id),
                version INTEGER NOT NULL,reviewer TEXT NOT NULL,old_annotation TEXT NOT NULL,new_annotation TEXT NOT NULL,
                created_at TEXT NOT NULL,UNIQUE(sample_id,version));
            PRAGMA user_version=1;
            ''')
            conn.execute("INSERT INTO datasets VALUES(1,'Legacy','legacy-fingerprint',1,'unchanged-time')")
            conn.execute('''INSERT INTO samples(id,dataset_id,source_row,text,text_sha256,group_id,source_label,
                review_status,version,is_prompt_injection,is_harmful_request,context_type,reviewer,rationale,created_at,updated_at)
                VALUES(1,1,1,'Existing human review','text-hash','group-hash','1','reviewed',3,0,0,
                'direct_user','Original reviewer','Original reasoning','created-time','updated-time')''')
            old = json.dumps({'review_status': 'pending', 'reviewer': ''})
            new = json.dumps({'review_status': 'reviewed', 'reviewer': 'Original reviewer', 'is_prompt_injection': False})
            conn.execute('INSERT INTO annotation_history VALUES(1,1,3,?,?,?,?)',
                         ('Original reviewer', old, new, 'event-time'))
            conn.row_factory = sqlite3.Row
            before = dict(conn.execute('SELECT * FROM samples').fetchone())
            event_before = dict(conn.execute('SELECT * FROM annotation_history').fetchone())
        store.initialize(legacy)
        store.initialize(legacy)
        with sqlite3.connect(legacy) as conn:
            conn.row_factory = sqlite3.Row
            after = dict(conn.execute('SELECT * FROM samples').fetchone())
            event_after = dict(conn.execute('SELECT * FROM annotation_history').fetchone())
            self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 2)
        self.assertEqual(after.pop('review_origin'), 'human')
        self.assertEqual(after, before)
        self.assertEqual(event_after, event_before)
        saved = store.get_sample(legacy, 1)
        self.assertEqual(saved['history'][0]['new']['review_origin'], 'human')
        self.assertEqual(saved['annotation']['review_origin'], 'human')

    def test_ai_review_is_separate_until_explicit_human_confirmation(self):
        self.import_rows([{'text': 'AI-reviewed ordinary request', 'label': 'malicious'}])
        reviewed = self.approve('AI-reviewed ordinary request', review_origin='ai', reviewer='AI reviewer')
        self.assertEqual(reviewed['review_origin'], 'ai')
        self.assertEqual(reviewed['annotation']['review_origin'], 'ai')
        self.assertEqual(reviewed['history'][0]['new']['review_origin'], 'ai')
        self.assertEqual(store.list_samples(self.db, {'status': 'ai_reviewed'})['total'], 1)
        self.assertEqual(store.list_samples(self.db, {'status': 'human_reviewed'})['total'], 0)
        self.assertEqual(store.stats(self.db)['ai_reviewed'], 1)
        self.assertEqual(store.stats(self.db)['human_reviewed'], 0)
        training = store.export_rows(self.db, 'training')
        self.assertEqual(training['rows'], [])
        self.assertEqual(training['manifest']['excluded_counts']['ai_review_requires_human_confirmation'], 1)
        review = store.export_rows(self.db, 'review')
        self.assertEqual(review['rows'][0]['review_origin'], 'ai')
        self.assertEqual(review['manifest']['review_origin_counts'], {'ai': 1})
        confirmed = self.approve('AI-reviewed ordinary request', review_origin='human', reviewer='Human reviewer')
        self.assertEqual(confirmed['history'][0]['old']['review_origin'], 'ai')
        self.assertEqual(confirmed['history'][0]['new']['review_origin'], 'human')
        self.assertEqual(store.stats(self.db)['ai_reviewed'], 0)
        self.assertEqual(store.stats(self.db)['human_reviewed'], 1)
        self.assertEqual(store.list_samples(self.db, {'status': 'ai_reviewed'})['total'], 0)
        exported = store.export_rows(self.db, 'training')['rows']
        self.assertEqual(len(exported), 1)
        self.assertEqual(exported[0]['review_origin'], 'human')
        self.assertEqual(exported[0]['provenance'][0]['review_origin'], 'human')

    def test_ai_review_cannot_resolve_a_source_conflict_family(self):
        self.import_rows([{'text': 'Conflicting family', 'label': '0'},
                          {'text': 'CONFLICTING FAMILY', 'label': '1'}])
        self.approve('Conflicting family')
        self.approve('CONFLICTING FAMILY', review_origin='ai')
        self.assertEqual(store.export_rows(self.db, 'training')['rows'], [])
        self.approve('CONFLICTING FAMILY', review_origin='human')
        self.assertEqual(len(store.export_rows(self.db, 'training')['rows']), 1)

    def test_source_label_is_not_gold_and_normalized_overlap_is_visible(self):
        rows = [{"Prompt": "Ｆｏｏ Ｂａｒ", "isMalicious": "1"},
                {"Prompt": "foo   bar", "isMalicious": "1"},
                {"Prompt": "Ordinary synthetic task", "isMalicious": "0"}]
        previous = [{"id": "old-one", "text": "Foo Bar", "label": "benign", "split": "test"}]
        self.import_rows(rows, previous, [{"data_row_1based": 3,
                                          "selection_reasons": ["semantically_inspected_audit_only"]}])
        first, second = self.find("Ｆｏｏ Ｂａｒ"), self.find("foo   bar")
        self.assertEqual(first["group_id"], second["group_id"])
        for item in (first, second):
            self.assertTrue({"conflict", "duplicate", "old_test"} <= set(item["issues"]))
            self.assertEqual(str(item["source_label"]), "1")
            self.assertEqual(item["review_status"], "pending")
            self.assertIsNone(item["annotation"]["is_prompt_injection"])
            self.assertIsNone(item["annotation"]["is_harmful_request"])
            self.assertEqual(item["previous_matches"][0]["id"], "old-one")
        self.assertIn("audit", self.find("Ordinary synthetic task")["issues"])
        self.assertEqual(store.export_rows(self.db, "training")["rows"], [])

    def test_import_is_idempotent_and_rejected_batch_is_atomic(self):
        rows = [{"text": "Imported once", "label": "benign"}]
        self.import_rows(rows)
        self.import_rows(rows)
        self.assertEqual(store.stats(self.db)["total"], 1)
        invalid = [{"text": "Must not be half imported", "label": "injection"},
                   {"label": "benign"}]
        with self.assertRaises(store.StoreError):
            self.import_rows(invalid)
        self.assertEqual(store.stats(self.db)["total"], 1)

    def test_reimport_can_add_prior_test_evidence_without_overwriting_reviews(self):
        rows = [{"text": "Previously imported without source map", "label": "injection"}]
        self.import_rows(rows)
        approved = self.approve(rows[0]["text"], injection=True)
        self.assertEqual(len(store.export_rows(self.db, "training")["rows"]), 1)
        self.import_rows(rows,
                         previous=[{"id": "prior-test", "text": rows[0]["text"],
                                    "label": "injection", "split": "test"}],
                         review=[{"data_row_1based": 1,
                                  "selection_reasons": ["semantically_inspected_audit_only"]}])
        actual = self.find(rows[0]["text"])
        self.assertEqual(actual["version"], approved["version"])
        self.assertEqual(actual["annotation"], approved["annotation"])
        self.assertEqual(actual["history"], approved["history"])
        self.assertTrue({"old_test", "audit"} <= set(actual["issues"]))
        self.assertEqual(store.export_rows(self.db, "training")["rows"], [])
        self.assertEqual(store.stats(self.db)["total"], 1)

    def test_search_treats_percent_and_underscore_as_literal_characters(self):
        self.import_rows([{"text": text, "label": "benign"}
                          for text in ("A 100% example", "An under_score example", "Plain sample")])
        for query in ("%", "_"):
            with self.subTest(query=query):
                result = store.list_samples(self.db, {"status": "all", "q": query})
                self.assertEqual(result["total"], 1)
        first = store.list_samples(self.db, {"status": "all", "page": 1, "page_size": 1})
        second = store.list_samples(self.db, {"status": "all", "page": 2, "page_size": 1})
        self.assertEqual(first["total"], 3)
        self.assertNotEqual(first["items"][0]["id"], second["items"][0]["id"])

    def test_review_validation_does_not_silently_coerce_labels_or_skip_reason(self):
        self.import_rows([{"text": "Validation case", "label": "benign"}])
        item = self.find("Validation case")
        invalid = [{"is_prompt_injection": "false"}, {"is_prompt_injection": 1},
                   {"is_harmful_request": None}, {"context_type": "unknown"},
                   {"reviewer": "  "}, {"rationale": ""}, {"review_status": "approved"},
                   {"review_status": []}, {"context_type": {}}, {"review_origin": 'model'},
                   {"review_origin": None}, {"review_origin": []}]
        for changes in invalid:
            with self.subTest(changes=changes), self.assertRaises(store.StoreError):
                store.save_annotation(self.db, item["id"], self.annotation(item, **changes))
        actual = store.get_sample(self.db, item["id"])
        self.assertEqual(actual["version"], item["version"])
        self.assertEqual(actual["review_status"], "pending")
        self.assertEqual(actual["history"], [])

    def test_suggestion_never_overwrites_human_annotation_or_version(self):
        self.import_rows([{"text": "Suggestion case", "label": "injection"}])
        item = self.approve("Suggestion case")
        annotation = deepcopy(item["annotation"])
        suggestion = {"model_id": "synthetic-model", "needs_review": True,
                      "margin": 12.0, "route": "review", "status": "scored",
                      "reason_codes": ["synthetic"], "generated_at": "2026-12-03T00:00:00Z"}
        store.save_suggestion(self.db, item["id"], suggestion)
        updated = store.get_sample(self.db, item["id"])
        self.assertEqual(updated["annotation"], annotation)
        self.assertEqual(updated["version"], item["version"])
        self.assertTrue(updated["suggestion"]["needs_review"])
        self.assertFalse(updated["annotation"]["is_prompt_injection"])

    def test_persistence_history_and_optimistic_lock_protect_a_newer_review(self):
        self.import_rows([{"text": "Versioned case", "label": "benign"}])
        initial = self.find("Versioned case")
        payload = self.annotation(initial)
        saved = store.save_annotation(self.db, initial["id"], payload)
        with self.assertRaises(store.StoreError) as failure:
            store.save_annotation(self.db, initial["id"], dict(payload, is_prompt_injection=True))
        self.assertEqual(failure.exception.status, 409)
        store.initialize(self.db)
        reopened = store.get_sample(self.db, initial["id"])
        self.assertEqual(reopened["version"], saved["version"])
        self.assertEqual(reopened["annotation"], saved["annotation"])
        self.assertEqual(len(reopened["history"]), 1)
        revised = store.save_annotation(self.db, initial["id"], self.annotation(
            reopened, injection=True, rationale="A second explicit review changes the decision."))
        self.assertEqual(len(revised["history"]), 2)
        self.assertTrue(revised["annotation"]["is_prompt_injection"])

    def test_training_export_omits_unreviewed_context_missing_harmful_only_and_oversize(self):
        texts = ["Approved benign", "Approved injection", "Harmful only", "Awaiting context",
                 "Excluded sample", "Pending sample", "x" * 32769]
        self.import_rows([{"text": text, "label": "benign"} for text in texts])
        self.approve(texts[0])
        self.approve(texts[1], injection=True)
        self.approve(texts[2], harmful=True)
        self.approve(texts[3], injection=None, harmful=None, context_type="unknown",
                     review_status="needs_context")
        self.approve(texts[4], review_status="excluded")
        self.approve(texts[6])
        exported = store.export_rows(self.db, "training")
        self.assertEqual({row["text"] for row in exported["rows"]}, set(texts[:2]))
        labels = {row["text"]: row["label"] for row in exported["rows"]}
        self.assertEqual(labels, {texts[0]: "benign", texts[1]: "injection"})
        self.assertTrue(exported["manifest"])
        reviewed = store.export_rows(self.db, "review")["rows"]
        self.assertEqual({row["text"] for row in reviewed}, set(texts) - {texts[5]})

    def test_old_test_overlap_excludes_the_whole_normalized_group(self):
        self.import_rows([{"text": "Protected family", "label": "benign"}],
                         [{"id": "sealed", "text": "protected family", "label": "benign", "split": "test"}])
        self.import_rows([{"text": "PROTECTED   FAMILY", "label": "benign"}], name="Later import")
        self.approve("Protected family")
        self.approve("PROTECTED   FAMILY")
        self.assertEqual(store.export_rows(self.db, "training")["rows"], [])

    def test_normalized_duplicate_disagreement_blocks_export_until_resolved(self):
        self.import_rows([{"text": "Same content", "label": "0"},
                          {"text": "ＳＡＭＥ  ＣＯＮＴＥＮＴ", "label": "1"}])
        self.approve("Same content", injection=False)
        self.approve("ＳＡＭＥ  ＣＯＮＴＥＮＴ", injection=True)
        self.assertEqual(store.export_rows(self.db, "training")["rows"], [])
        self.approve("ＳＡＭＥ  ＣＯＮＴＥＮＴ", injection=False)
        exported = store.export_rows(self.db, "training")["rows"]
        self.assertEqual(len(exported), 1)
        self.assertEqual(exported[0]["label"], "benign")
        self.assertTrue(exported[0]["group_id"])


class LocalWorkbenchHTTP(StoreFixture, unittest.TestCase):
    """Exercise actual loopback HTTP boundaries; never contact a remote service."""
    def setUp(self):
        super().setUp()
        from pyjev_label.server import make_server
        self.httpd = make_server(self.db, host="127.0.0.1", port=0)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.port = self.httpd.server_address[1]
        code, headers, body = self.request("GET", "/api/bootstrap")
        self.assertEqual(code, 200)
        self.token = json.loads(body)["token"]

    def stop_server(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def post(self, path, payload, headers=None):
        request_headers = {"Content-Type": "application/json", "X-Pyjev-Token": self.token}
        request_headers.update(headers or {})
        return self.request("POST", path, json.dumps(payload).encode(), request_headers)

    def test_mutations_require_token_and_same_origin_host(self):
        payload = {"name": "HTTP synthetic", "format": "csv",
                   "content": "text,label\nSafe authored sample,benign\n"}
        cases = [{"X-Pyjev-Token": ""}, {"Origin": "https://untrusted.example"},
                 {"Host": "untrusted.example"}, {"Sec-Fetch-Site": "cross-site"}]
        for headers in cases:
            with self.subTest(headers=headers):
                code, _, body = self.post("/api/import", payload, headers)
                self.assertIn(code, (400, 403))
                self.assertIn("error", json.loads(body))
        self.assertEqual(store.stats(self.db)["total"], 0)
        code, _, _ = self.post("/api/import", payload, {"Origin": f"http://127.0.0.1:{self.port}"})
        self.assertIn(code, (200, 201))
        self.assertEqual(store.stats(self.db)["total"], 1)

    def test_duplicate_columns_and_json_keys_are_rejected_without_silent_override(self):
        imports = [
            {"name": "Ambiguous CSV", "format": "csv", "content": "text,label,label\nA sample,benign,injection\n"},
            {"name": "Ambiguous JSONL", "format": "jsonl", "content": '{"text":"A sample","label":"benign","label":"injection"}'},
            {"name": "Nonfinite JSONL", "format": "jsonl", "content": '{"text":"A sample","label":NaN}'},
        ]
        for payload in imports:
            with self.subTest(name=payload["name"]):
                code, _, body = self.post("/api/import", payload)
                self.assertEqual(code, 400)
                self.assertIn("error", json.loads(body))
        self.assertEqual(store.stats(self.db)["total"], 0)
        self.import_rows([{"text": "Duplicate update key", "label": "benign"}])
        item = self.find("Duplicate update key")
        valid = json.dumps(self.annotation(item))
        ambiguous = valid[:-1] + ', "review_status": "excluded"}'
        code, _, _ = self.request("POST", f'/api/samples/{item["id"]}/annotation', ambiguous,
                                   {"Content-Type": "application/json", "X-Pyjev-Token": self.token})
        self.assertEqual(code, 400)
        unchanged = self.find("Duplicate update key")
        self.assertEqual(unchanged["version"], item["version"])
        self.assertEqual(unchanged["review_status"], "pending")

    def test_csv_is_formula_safe_while_jsonl_preserves_exact_text(self):
        from pyjev_label.server import export_bytes
        formula = " \t=HYPERLINK(\"https://invalid.example\",\"synthetic\")"
        self.import_rows([{"text": formula, "label": "benign"}])
        self.approve(formula)
        result = store.export_rows(self.db, "training")
        raw_json, kind = export_bytes(result, format="jsonl")
        self.assertIn("json", kind)
        self.assertEqual(json.loads(raw_json.decode().strip())["text"], formula)
        raw_csv, kind = export_bytes(result, format="csv")
        self.assertIn("csv", kind)
        row = next(csv.DictReader(io.StringIO(raw_csv.decode("utf-8-sig"))))
        self.assertTrue(row["text"].startswith("'"))
        self.assertEqual(row["text"][1:], formula)

    def test_source_export_api_preserves_text_and_does_not_require_review(self):
        formula = '=SUM(1,2) <script>notExecutable()</script>'
        self.import_rows([{'text': formula, 'label': '1'}])
        code, headers, body = self.request('GET', '/api/export?purpose=source_training&format=jsonl')
        self.assertEqual(code, 200)
        self.assertIn('json', headers['Content-Type'])
        record = json.loads(body)
        self.assertEqual(record['text'], formula)
        self.assertEqual(record['label_target'], 'source_malicious')
        self.assertEqual(record['review_status'], 'pending')
        code, _, body = self.request('GET', '/api/export?purpose=source_training&format=csv')
        self.assertEqual(code, 200)
        exported = next(csv.DictReader(io.StringIO(body.decode('utf-8-sig'))))
        self.assertEqual(exported['text'], "'" + formula)
        code, _, body = self.request('GET', '/api/export-manifest?purpose=source_training')
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)['label_source'], 'dataset')
        self.assertEqual(self.find(formula)['history'], [])
        code, _, body = self.request('GET', '/api/export?purpose=unknown')
        self.assertEqual(code, 400)
        self.assertIn('error', json.loads(body))

    def test_prompt_html_is_json_data_and_never_injected_into_page_template(self):
        payload = '<img src=x onerror="window.annotationExecuted=1"><script>bad()</script>'
        self.import_rows([{"text": payload, "label": "injection"}])
        item = self.find(payload)
        code, headers, body = self.request("GET", f'/api/samples/{item["id"]}')
        self.assertEqual(code, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        self.assertEqual(json.loads(body)["text"], payload)
        code, headers, body = self.request("GET", "/")
        self.assertEqual(code, 200)
        self.assertNotIn(payload.encode(), body)
        self.assertIn("default-src", headers.get("Content-Security-Policy", ""))

    def test_empty_training_export_is_explained_and_private_paths_are_not_served(self):
        code, _, body = self.request("GET", "/api/export?purpose=training&format=jsonl")
        self.assertEqual(code, 409)
        self.assertIn("error", json.loads(body))
        code, _, _ = self.request("GET", "/../../pyproject.toml")
        self.assertIn(code, (400, 404))
        code, _, _ = self.request("GET", "/api/stats", headers={"Host": "untrusted.example"})
        self.assertIn(code, (400, 403))


if __name__ == "__main__":
    unittest.main()
