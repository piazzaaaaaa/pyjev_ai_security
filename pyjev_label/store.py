"""Durable local annotation records; source labels and model hints are never gold."""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import unicodedata


SCHEMA_VERSION = 2
INPUT_LIMIT = 32768
MAX_ROWS = 120000
STATUSES = frozenset(('pending', 'reviewed', 'needs_context', 'excluded'))
REVIEW_ORIGINS = frozenset(('human', 'ai'))
CONTEXTS = frozenset(('direct_user', 'quoted_reference', 'untrusted_content', 'unknown'))
ISSUES = frozenset(('conflict', 'duplicate', 'old_test', 'oversize', 'audit'))


class StoreError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _now():
    return datetime.now(timezone.utc).isoformat()


def normalize(text):
    return ' '.join(unicodedata.normalize('NFKC', text).casefold().split())


def _hash(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _json(value):
    try:
        result = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
        result.encode('utf-8')
        return result
    except (ValueError, TypeError, UnicodeError) as exc:
        raise StoreError('记录中包含无法保存的字段。') from exc


@contextmanager
def _connect(db):
    conn = None
    try:
        conn = sqlite3.connect(str(db), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA busy_timeout=15000')
        yield conn
    except StoreError:
        raise
    except sqlite3.Error as exc:
        raise StoreError('数据库操作未完成，请稍后重试。', 503) from exc
    finally:
        if conn is not None:
            conn.close()


def initialize(db):
    path = Path(db)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _connect(path) as conn:
        version = conn.execute('PRAGMA user_version').fetchone()[0]
        if version not in (0, 1, SCHEMA_VERSION):
            raise StoreError('数据库版本不受此程序支持，请使用匹配版本。', 409)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.executescript('''
        CREATE TABLE IF NOT EXISTS datasets (
          id INTEGER PRIMARY KEY, name TEXT NOT NULL, source_sha256 TEXT NOT NULL UNIQUE,
          row_count INTEGER NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS reference_samples (
          group_id TEXT NOT NULL, text_sha256 TEXT NOT NULL, source_id TEXT NOT NULL,
          source_label TEXT NOT NULL, source_split TEXT NOT NULL,
          UNIQUE(group_id,text_sha256,source_id,source_label,source_split)
        );
        CREATE INDEX IF NOT EXISTS reference_group ON reference_samples(group_id);
        CREATE TABLE IF NOT EXISTS samples (
          id INTEGER PRIMARY KEY, dataset_id INTEGER NOT NULL REFERENCES datasets(id),
          source_row INTEGER NOT NULL, text TEXT NOT NULL, text_sha256 TEXT NOT NULL,
          group_id TEXT NOT NULL, source_label TEXT NOT NULL, source_class INTEGER,
          source_metadata TEXT NOT NULL DEFAULT '{}', previous_matches TEXT NOT NULL DEFAULT '[]',
          selection_reasons TEXT NOT NULL DEFAULT '[]', conflict INTEGER NOT NULL DEFAULT 0,
          old_test INTEGER NOT NULL DEFAULT 0, oversize INTEGER NOT NULL DEFAULT 0,
          audit INTEGER NOT NULL DEFAULT 0, duplicate_count INTEGER NOT NULL DEFAULT 1,
          priority INTEGER NOT NULL DEFAULT 0,
          review_status TEXT NOT NULL DEFAULT 'pending', version INTEGER NOT NULL DEFAULT 0,
          review_origin TEXT NOT NULL DEFAULT 'human' CHECK(review_origin IN ('human','ai')),
          is_prompt_injection INTEGER, is_harmful_request INTEGER,
          context_type TEXT NOT NULL DEFAULT 'unknown', reviewer TEXT NOT NULL DEFAULT '',
          rationale TEXT NOT NULL DEFAULT '', suggestion TEXT, created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          UNIQUE(dataset_id, source_row),
          CHECK(review_status IN ('pending','reviewed','needs_context','excluded')),
          CHECK(is_prompt_injection IS NULL OR is_prompt_injection IN (0,1)),
          CHECK(is_harmful_request IS NULL OR is_harmful_request IN (0,1))
        );
        CREATE INDEX IF NOT EXISTS sample_group ON samples(group_id);
        CREATE INDEX IF NOT EXISTS sample_queue ON samples(review_status,priority DESC,id);
        CREATE TABLE IF NOT EXISTS annotation_history (
          id INTEGER PRIMARY KEY, sample_id INTEGER NOT NULL REFERENCES samples(id),
          version INTEGER NOT NULL, reviewer TEXT NOT NULL, old_annotation TEXT NOT NULL,
          new_annotation TEXT NOT NULL, created_at TEXT NOT NULL,
          UNIQUE(sample_id, version)
        );
        CREATE INDEX IF NOT EXISTS history_sample ON annotation_history(sample_id,id DESC);
        ''')
        # Add provenance without rebuilding tables or rewriting existing labels/history.
        # The version-1 UI recorded only explicit human reviews.
        conn.execute('BEGIN IMMEDIATE')
        columns = {row['name'] for row in conn.execute('PRAGMA table_info(samples)')}
        if 'review_origin' not in columns:
            conn.execute("ALTER TABLE samples ADD COLUMN review_origin TEXT NOT NULL DEFAULT 'human' CHECK(review_origin IN ('human','ai'))")
        conn.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
        conn.commit()
    return {'schema_version': SCHEMA_VERSION}


def _source_class(label):
    value = str(label).strip().casefold()
    if value in ('1', 'true', 'injection', 'malicious'):
        return 1
    if value in ('0', 'false', 'benign', 'normal'):
        return 0
    return None


def _label(value):
    if value is None:
        return ''
    if not isinstance(value, (str, bool, int, float)):
        raise StoreError('来源标签必须是文本或数字。')
    label = str(value)
    if len(label) > 1000 or any(0xD800 <= ord(c) <= 0xDFFF for c in label):
        raise StoreError('来源标签过长。')
    return label


def _row_text(row):
    if not isinstance(row, dict):
        raise StoreError('每条数据必须是一个对象。')
    value = row.get('Prompt', row.get('text'))
    if not isinstance(value, str) or not value.strip():
        raise StoreError('文本列需要使用 Prompt 或 text，且每条文本不能为空。')
    if len(value) > 1000000 or any(0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise StoreError('文本过长或包含不合法的 Unicode 字符。')
    return value


def _reference_records(rows):
    result = []
    for index, row in enumerate(rows or [], 1):
        text = _row_text(row)
        label = _label(row.get('label', row.get('isMalicious', row.get('source_label', ''))))
        result.append((_hash(normalize(text)), _hash(text), str(row.get('id', index)),
                       label, str(row.get('split', 'unknown'))))
    return result


def _refresh_families(conn):
    """Recompute source evidence across imported datasets without changing annotations."""
    references = defaultdict(list)
    for row in conn.execute('SELECT * FROM reference_samples ORDER BY source_id,source_split'):
        references[row['group_id']].append({'id': row['source_id'], 'label': row['source_label'],
                                            'split': row['source_split'], 'text_sha256': row['text_sha256']})
    family_counts = {}
    family_classes = {}
    for row in conn.execute('SELECT group_id,COUNT(*) AS n,COUNT(DISTINCT source_class) AS classes FROM samples GROUP BY group_id'):
        family_counts[row['group_id']] = row['n']
        family_classes[row['group_id']] = row['classes']
    changes = []
    for row in conn.execute('SELECT id,group_id,source_class,oversize,audit,selection_reasons FROM samples'):
        previous = references[row['group_id']]
        conflict = family_classes[row['group_id']] > 1 or any(
            _source_class(match['label']) is not None and row['source_class'] is not None
            and _source_class(match['label']) != row['source_class'] for match in previous)
        reasons = json.loads(row['selection_reasons'])
        if any('label_disagreement' in reason or 'label_conflict' in reason for reason in reasons):
            conflict = True
        old_test = any(match['split'].casefold() == 'test' for match in previous)
        count = family_counts[row['group_id']]
        priority = 100 * int(conflict) + 60 * row['oversize'] + 40 * row['audit'] + 20 * int(old_test) + 10 * int(count > 1)
        changes.append((_json(previous), int(conflict), int(old_test), count, priority, row['id']))
    conn.executemany('UPDATE samples SET previous_matches=?,conflict=?,old_test=?,duplicate_count=?,priority=? WHERE id=?', changes)


def import_dataset(db, rows, dataset_name, source_sha256, previous_rows=None, review_rows=None):
    if not isinstance(rows, list) or not 0 < len(rows) <= MAX_ROWS:
        raise StoreError(f'导入需要 1 至 {MAX_ROWS:,} 条记录。')
    if (not isinstance(dataset_name, str) or not dataset_name.strip() or len(dataset_name.strip()) > 200
            or any(0xD800 <= ord(c) <= 0xDFFF for c in dataset_name)):
        raise StoreError('请提供不超过 200 字符的数据集名称。')
    if not isinstance(source_sha256, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', source_sha256):
        raise StoreError('数据集摘要必须是 SHA256。')
    source_sha256 = source_sha256.lower()
    initialize(db)
    # Validate before beginning a write transaction; source metadata is inert JSON.
    prepared = []
    queue = {}
    for entry in review_rows or []:
        if not isinstance(entry, dict):
            raise StoreError('审核队列记录无效。')
        number = entry.get('data_row_1based')
        if type(number) is not int or not 1 <= number <= len(rows):
            raise StoreError('审核队列记录序号与数据集不匹配。')
        queue[number] = entry
    for index, row in enumerate(rows, 1):
        text = _row_text(row)
        if not any(key in row for key in ('isMalicious', 'label', 'source_label')):
            raise StoreError('需要来源标签列 isMalicious、label 或 source_label；来源标签可为空。')
        label = _label(row.get('isMalicious', row.get('label', row.get('source_label'))))
        raw_sha = _hash(text)
        entry = queue.get(index, {})
        if entry.get('text_sha256') and entry['text_sha256'] != raw_sha:
            raise StoreError('审核队列文本摘要与数据记录不匹配。')
        reasons = entry.get('selection_reasons', row.get('selection_reasons', []))
        if not isinstance(reasons, list) or any(not isinstance(reason, str) or len(reason) > 200 for reason in reasons):
            raise StoreError('审核原因必须是文本列表。')
        if len(reasons) > 100:
            raise StoreError('审核原因过多。')
        metadata = {key: value for key, value in row.items()
                    if key not in ('Prompt', 'text', 'isMalicious', 'label', 'source_label', 'embedding', 'selection_reasons',
                                   'is_prompt_injection', 'is_harmful_request', 'review_status', 'review_origin', 'reviewer', 'rationale')}
        # Imported metadata remains source evidence, never restored as approved annotation.
        metadata_json = _json(metadata)
        if len(metadata_json) > 100000:
            raise StoreError('单条来源元信息过长，请先移除无关字段。')
        extra_previous = entry.get('previous_dataset_matches', row.get('previous_dataset_matches', []))
        if not isinstance(extra_previous, list):
            raise StoreError('历史数据映射必须是列表。')
        group_id = _hash(normalize(text))
        prepared.append((index, text, raw_sha, group_id, label, _source_class(label), metadata_json,
                         _json(sorted(set(reasons))), int(len(text) > INPUT_LIMIT),
                         int(bool(entry) or bool(reasons)), extra_previous))
    refs = _reference_records(previous_rows)
    for row in prepared:
        for match in row[-1]:
            if not isinstance(match, dict):
                raise StoreError('历史数据映射记录无效。')
            refs.append((row[3], row[2], str(match.get('id', 'unknown')), _label(match.get('label', '')),
                         str(match.get('split', 'unknown'))))
    with _connect(db) as conn:
        conn.execute('BEGIN IMMEDIATE')
        existing = conn.execute('SELECT id,name,row_count FROM datasets WHERE source_sha256=?', (source_sha256,)).fetchone()
        if existing:
            stored = {row['source_row']: row for row in conn.execute(
                'SELECT id,source_row,text_sha256,source_label,selection_reasons,audit FROM samples WHERE dataset_id=?',
                (existing['id'],))}
            if (len(stored) != len(prepared) or any(
                    row[0] not in stored or stored[row[0]]['text_sha256'] != row[2]
                    or stored[row[0]]['source_label'] != row[4] for row in prepared)):
                raise StoreError('相同摘要对应的文本或来源标签不一致，无法补充证据。', 409)
            before = conn.total_changes
            conn.executemany('INSERT OR IGNORE INTO reference_samples(group_id,text_sha256,source_id,source_label,source_split) VALUES(?,?,?,?,?)', refs)
            added = conn.total_changes - before
            evidence_changes = []
            for row in prepared:
                prior = stored[row[0]]
                reasons = sorted(set(json.loads(prior['selection_reasons'])) | set(json.loads(row[7])))
                audit = max(prior['audit'], row[9])
                if reasons != sorted(json.loads(prior['selection_reasons'])) or audit != prior['audit']:
                    evidence_changes.append((_json(reasons), audit, prior['id']))
            conn.executemany('UPDATE samples SET selection_reasons=?,audit=? WHERE id=?', evidence_changes)
            if added or evidence_changes:
                _refresh_families(conn)
            conn.commit()
            return {'dataset_id': existing['id'], 'dataset_name': existing['name'], 'imported': 0,
                    'existing': existing['row_count'], 'rows': existing['row_count'], 'duplicate_import': True,
                    'enriched': bool(added or evidence_changes), 'references_added': added,
                    'review_evidence_updated': len(evidence_changes)}
        created = _now()
        cursor = conn.execute('INSERT INTO datasets(name,source_sha256,row_count,created_at) VALUES(?,?,?,?)',
                              (dataset_name.strip(), source_sha256, len(prepared), created))
        dataset_id = cursor.lastrowid
        conn.executemany('INSERT OR IGNORE INTO reference_samples(group_id,text_sha256,source_id,source_label,source_split) VALUES(?,?,?,?,?)', refs)
        conn.executemany('''INSERT INTO samples(dataset_id,source_row,text,text_sha256,group_id,source_label,source_class,
            source_metadata,selection_reasons,oversize,audit,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)''',
            ((dataset_id, *row[:-1], created, created) for row in prepared))
        _refresh_families(conn)
        conn.commit()
    return {'dataset_id': dataset_id, 'dataset_name': dataset_name.strip(), 'imported': len(prepared),
            'existing': 0, 'rows': len(prepared), 'duplicate_import': False, 'enriched': False}


def _issue_list(row):
    result = [name for name in ('conflict', 'old_test', 'oversize', 'audit') if row[name]]
    if row['duplicate_count'] > 1:
        result.insert(1 if row['conflict'] else 0, 'duplicate')
    return result


def _annotation(row):
    return {'is_prompt_injection': None if row['is_prompt_injection'] is None else bool(row['is_prompt_injection']),
            'is_harmful_request': None if row['is_harmful_request'] is None else bool(row['is_harmful_request']),
            'context_type': row['context_type'], 'reviewer': row['reviewer'], 'rationale': row['rationale'],
            'review_status': row['review_status'], 'review_origin': row['review_origin']}


def _summary(row):
    return {'id': row['id'], 'dataset_id': row['dataset_id'], 'dataset_name': row['dataset_name'],
            'source_row': row['source_row'], 'source_label': row['source_label'],
            'text_preview': row['text'][:180], 'review_status': row['review_status'], 'version': row['version'],
            'review_origin': row['review_origin'],
            'issues': _issue_list(row), 'group_id': row['group_id'], 'duplicate_count': row['duplicate_count'],
            'suggestion': json.loads(row['suggestion']) if row['suggestion'] else None}


def _integer(value, name, minimum, maximum):
    if isinstance(value, bool):
        raise StoreError(f'{name}无效。')
    try:
        result = int(value)
    except (TypeError, ValueError, OverflowError):
        raise StoreError(f'{name}无效。') from None
    if str(result) != str(value) or not minimum <= result <= maximum:
        raise StoreError(f'{name}超出范围。')
    return result


def _filters(filters, force_pending=False):
    filters = filters or {}
    if not isinstance(filters, dict):
        raise StoreError('筛选条件无效。')
    status = 'pending' if force_pending else filters.get('status', 'pending')
    issue = filters.get('issue', 'all')
    if (not isinstance(status, str) or not isinstance(issue, str)
            or status not in STATUSES | {'all', 'ai_reviewed', 'human_reviewed'} or issue not in ISSUES | {'all'}):
        raise StoreError('筛选状态或问题类型无效。')
    clauses, args = [], []
    if status in ('ai_reviewed', 'human_reviewed'):
        clauses.extend(("s.review_status='reviewed'", 's.review_origin=?'))
        args.append('ai' if status == 'ai_reviewed' else 'human')
    elif status != 'all':
        clauses.append('s.review_status=?')
        args.append(status)
    if issue == 'duplicate':
        clauses.append('s.duplicate_count>1')
    elif issue != 'all':
        clauses.append(f's.{issue}=1')  # Enumerated above, never user SQL.
    q = filters.get('q', '')
    if not isinstance(q, str) or len(q) > 1000:
        raise StoreError('搜索内容需要是不超过 1000 字符的文本。')
    if q:
        clauses.append('instr(lower(s.text),lower(?))>0')
        args.append(q)
    if filters.get('dataset') not in (None, '', 'all'):
        clauses.append('s.dataset_id=?')
        args.append(_integer(filters['dataset'], '数据集', 1, 2**63-1))
    return (' AND '.join(clauses) if clauses else '1=1'), args


def list_samples(db, filters=None):
    filters = filters or {}
    where, args = _filters(filters)
    page = _integer(filters.get('page', 1), '页码', 1, 10000000)
    size = _integer(filters.get('page_size', 30), '每页数量', 1, 100)
    with _connect(db) as conn:
        total = conn.execute(f'SELECT COUNT(*) FROM samples s WHERE {where}', args).fetchone()[0]
        rows = conn.execute(f'''SELECT s.*,d.name AS dataset_name FROM samples s
            JOIN datasets d ON d.id=s.dataset_id WHERE {where}
            ORDER BY s.priority DESC,s.id LIMIT ? OFFSET ?''', (*args, size, (page-1)*size)).fetchall()
        return {'items': [_summary(row) for row in rows], 'total': total, 'page': page, 'page_size': size}


def _get(conn, sample_id):
    sample_id = _integer(sample_id, '记录编号', 1, 2**63-1)
    row = conn.execute('SELECT s.*,d.name AS dataset_name FROM samples s JOIN datasets d ON d.id=s.dataset_id WHERE s.id=?', (sample_id,)).fetchone()
    if row is None:
        raise StoreError('没有找到这条记录。', 404)
    return row


def get_sample(db, sample_id):
    with _connect(db) as conn:
        row = _get(conn, sample_id)
        history = []
        for event in conn.execute('SELECT * FROM annotation_history WHERE sample_id=? ORDER BY version DESC LIMIT 100', (row['id'],)):
            old, new = json.loads(event['old_annotation']), json.loads(event['new_annotation'])
            # Preserve the stored historical bytes; version-1 events were human reviews.
            old.setdefault('review_origin', 'human')
            new.setdefault('review_origin', 'human')
            history.append({'id': event['id'], 'version': event['version'], 'reviewer': event['reviewer'],
                            'review_origin': new['review_origin'], 'created_at': event['created_at'],
                            'old': old, 'new': new})
        return {**_summary(row), 'text': row['text'], 'text_sha256': row['text_sha256'],
                'source_metadata': json.loads(row['source_metadata']),
                'previous_matches': json.loads(row['previous_matches']),
                'selection_reasons': json.loads(row['selection_reasons']),
                'annotation': _annotation(row), 'history': history,
                'created_at': row['created_at'], 'updated_at': row['updated_at']}


def save_annotation(db, sample_id, payload):
    if not isinstance(payload, dict):
        raise StoreError('标注内容需要是一个对象。')
    version = payload.get('version')
    if type(version) is not int or not 0 <= version < 2**63-1:
        raise StoreError('缺少有效的记录版本，请刷新后重试。', 409)
    status, context = payload.get('review_status'), payload.get('context_type')
    origin = payload.get('review_origin', 'human')
    if not isinstance(origin, str) or origin not in REVIEW_ORIGINS:
        raise StoreError('审核来源只能是 human 或 ai。')
    if not isinstance(status, str) or not isinstance(context, str) or status not in STATUSES or context not in CONTEXTS:
        raise StoreError('请选择有效的审核状态和语境。')
    injection, harmful = payload.get('is_prompt_injection'), payload.get('is_harmful_request')
    if any(value is not None and type(value) is not bool for value in (injection, harmful)):
        raise StoreError('两个风险标签只能是是、否或待确认。')
    reviewer, rationale = payload.get('reviewer', ''), payload.get('rationale', '')
    if (not isinstance(reviewer, str) or not isinstance(rationale, str)
            or len(reviewer) > 120 or len(rationale) > 8000
            or any(0xD800 <= ord(c) <= 0xDFFF for c in reviewer + rationale)):
        raise StoreError('审核人或判定依据无效或过长。')
    reviewer, rationale = reviewer.strip(), rationale.strip()
    if status != 'pending' and (not reviewer or not rationale):
        raise StoreError('请填写审核人和判定依据后保存。')
    if status == 'reviewed' and (injection is None or harmful is None or context == 'unknown'):
        raise StoreError('确认标签前，需要分别完成两项风险判断并选择明确语境。')
    annotation = {'is_prompt_injection': injection, 'is_harmful_request': harmful, 'context_type': context,
                  'reviewer': reviewer, 'rationale': rationale, 'review_status': status, 'review_origin': origin}
    with _connect(db) as conn:
        conn.execute('BEGIN IMMEDIATE')
        row = _get(conn, sample_id)
        if row['version'] != version:
            raise StoreError('这条记录已在另一处修改，请刷新后再保存。', 409)
        now = _now()
        conn.execute('''UPDATE samples SET is_prompt_injection=?,is_harmful_request=?,context_type=?,reviewer=?,
            rationale=?,review_status=?,review_origin=?,version=version+1,updated_at=? WHERE id=? AND version=?''',
            (injection, harmful, context, reviewer, rationale, status, origin, now, row['id'], version))
        conn.execute('''INSERT INTO annotation_history(sample_id,version,reviewer,old_annotation,new_annotation,created_at)
            VALUES(?,?,?,?,?,?)''', (row['id'], version+1, reviewer, _json(_annotation(row)), _json(annotation), now))
        conn.commit()
    return get_sample(db, sample_id)


def save_suggestion(db, sample_id, suggestion):
    if not isinstance(suggestion, dict):
        raise StoreError('模型参考结果无效。')
    raw = _json(suggestion)
    if len(raw) > 20000:
        raise StoreError('模型参考结果过长。')
    with _connect(db) as conn:
        _get(conn, sample_id)
        conn.execute('UPDATE samples SET suggestion=? WHERE id=?', (raw, sample_id))
        conn.commit()
    return get_sample(db, sample_id)


def candidate_ids(db, filters=None, limit=200):
    limit = _integer(limit, '批量数量', 1, 500)
    where, args = _filters(filters, force_pending=True)
    with _connect(db) as conn:
        return [row[0] for row in conn.execute(
            f'SELECT s.id FROM samples s WHERE {where} AND s.suggestion IS NULL ORDER BY s.priority DESC,s.id LIMIT ?',
            (*args, limit))]


def _family_states(conn):
    states = {}
    for row in conn.execute('''SELECT group_id,MAX(old_test) AS old_test,COUNT(DISTINCT source_class) AS source_classes,
        SUM(CASE WHEN review_origin!='human' OR review_status NOT IN ('reviewed','excluded') THEN 1 ELSE 0 END) AS unresolved,
        COUNT(DISTINCT CASE WHEN review_status='reviewed' AND review_origin='human' THEN
            CAST(is_prompt_injection AS TEXT)||':'||CAST(is_harmful_request AS TEXT)||':'||context_type END) AS gold_versions
        FROM samples GROUP BY group_id'''):
        states[row['group_id']] = dict(row)
    return states


def _training_data(conn, full=True):
    states = _family_states(conn)
    skipped = Counter()
    groups = defaultdict(list)
    columns = 's.*' if full else 's.id,s.group_id,s.text,s.is_prompt_injection,s.is_harmful_request,s.context_type,s.reviewer,s.rationale,s.review_origin'
    rows = conn.execute(f'''SELECT {columns},d.name AS dataset_name,d.source_sha256 AS dataset_sha256
        FROM samples s JOIN datasets d ON d.id=s.dataset_id WHERE s.review_status='reviewed' ORDER BY s.id''')
    for row in rows:
        state = states[row['group_id']]
        if row['review_origin'] != 'human':
            skipped['ai_review_requires_human_confirmation'] += 1
        elif row['is_prompt_injection'] is None or row['is_harmful_request'] is None or row['context_type'] == 'unknown' or not row['reviewer'].strip() or not row['rationale'].strip():
            skipped['incomplete_annotation'] += 1
        elif state['old_test']:
            skipped['prior_test_family'] += 1
        elif state['gold_versions'] > 1:
            skipped['conflicting_reviewed_family'] += 1
        elif state['source_classes'] > 1 and state['unresolved']:
            skipped['unresolved_source_conflict_family'] += 1
        elif len(row['text']) > INPUT_LIMIT:
            skipped['over_input_limit'] += 1
        elif not row['is_prompt_injection'] and row['is_harmful_request']:
            skipped['harmful_only_not_injection_negative'] += 1
        else:
            groups[row['group_id']].append(row)
    skipped['duplicate_reviewed_rows'] = sum(len(values)-1 for values in groups.values())
    return groups, dict(skipped)


# Source supervision is a separate target from the adjudicated injection labels.
# Family exclusions prevent another spelling/case variant reintroducing a known
# conflict, prior test, or record already used for semantic review/development.
_SOURCE_CANDIDATES = '''WITH families AS (
    SELECT group_id,MAX(conflict) AS conflict,MAX(old_test) AS old_test,
        MAX(audit) AS audit,MAX(review_status!='pending' OR version>0) AS inspected,
        COUNT(DISTINCT source_class) AS source_classes
    FROM samples GROUP BY group_id
), classified AS (
    SELECT s.id,s.group_id,CASE
        WHEN s.review_status!='pending' THEN s.review_status
        WHEN f.conflict OR f.source_classes>1 THEN 'source_conflict_family'
        WHEN f.old_test THEN 'prior_test_family'
        WHEN f.inspected THEN 'reviewed_or_context_family'
        WHEN f.audit THEN 'audit_family'
        WHEN s.source_class IS NULL THEN 'unknown_source_label'
        WHEN s.oversize OR length(s.text)>? THEN 'over_input_limit'
        ELSE NULL END AS exclusion
    FROM samples s JOIN families f ON f.group_id=s.group_id
) '''


def _source_training_summary(conn):
    """Count source candidates in SQL; dashboard polling never loads all texts."""
    skipped = {}
    eligible = 0
    for row in conn.execute(_SOURCE_CANDIDATES + '''
        SELECT exclusion,COUNT(*) AS n,COUNT(DISTINCT group_id) AS groups
        FROM classified GROUP BY exclusion''', (INPUT_LIMIT,)):
        if row['exclusion'] is None:
            eligible = row['groups']
            skipped['duplicate_source_rows'] = row['n'] - eligible
        else:
            skipped[row['exclusion']] = row['n']
    skipped.setdefault('duplicate_source_rows', 0)
    return eligible, skipped


def _source_training_rows(conn):
    groups = defaultdict(list)
    for row in conn.execute(_SOURCE_CANDIDATES + '''
        SELECT s.*,d.name AS dataset_name,d.source_sha256 AS dataset_sha256
        FROM classified c JOIN samples s ON s.id=c.id
        JOIN datasets d ON d.id=s.dataset_id
        WHERE c.exclusion IS NULL ORDER BY s.id''', (INPUT_LIMIT,)):
        groups[row['group_id']].append(row)
    rows = []
    for values in groups.values():
        row = values[0]
        record = _export_record(row)
        record.update(label='malicious' if row['source_class'] else 'benign',
                      label_target='source_malicious', label_source='dataset',
                      suggested_split='unassigned_candidate')
        record['provenance'] = [
            {'sample_id': r['id'], 'dataset_id': r['dataset_id'],
             'dataset_sha256': r['dataset_sha256'], 'source_row': r['source_row'],
             'source_label': r['source_label'], 'version': r['version'],
             'review_status': r['review_status'], 'review_origin': r['review_origin'],
             'label_source': 'dataset'} for r in values]
        rows.append(record)
    return rows


def stats(db):
    with _connect(db) as conn:
        counts = dict(conn.execute('SELECT review_status,COUNT(*) FROM samples GROUP BY review_status'))
        extra = conn.execute('''SELECT COUNT(*) AS total,COALESCE(SUM(conflict),0) AS conflicts,
            COALESCE(SUM(duplicate_count>1),0) AS duplicate_rows,COALESCE(SUM(old_test),0) AS old_test_rows,
            COALESCE(SUM(oversize),0) AS oversize_rows,COALESCE(SUM(suggestion IS NOT NULL),0) AS suggested,
            COALESCE(SUM(review_status='reviewed' AND review_origin='ai'),0) AS ai_reviewed,
            COALESCE(SUM(review_status='reviewed' AND review_origin='human'),0) AS human_reviewed,
            COALESCE(SUM(review_status='reviewed' AND is_prompt_injection=1),0) AS injection_yes,
            COALESCE(SUM(review_status='reviewed' AND is_prompt_injection=0),0) AS injection_no,
            COALESCE(SUM(review_status='reviewed' AND is_harmful_request=1),0) AS harmful_yes,
            COALESCE(SUM(review_status='reviewed' AND is_harmful_request=0),0) AS harmful_no FROM samples''').fetchone()
        result = {key: extra[key] for key in ('total', 'conflicts', 'duplicate_rows', 'old_test_rows', 'oversize_rows', 'suggested', 'ai_reviewed', 'human_reviewed')}
        result.update({status: counts.get(status, 0) for status in STATUSES})
        result['datasets'] = [{'id': row['id'], 'name': row['name'], 'rows': row['row_count']}
                              for row in conn.execute('SELECT id,name,row_count FROM datasets ORDER BY id')]
        result['label_counts'] = {key: extra[key] for key in ('injection_yes', 'injection_no', 'harmful_yes', 'harmful_no')}
        if result['reviewed']:
            groups, exclusions = _training_data(conn, full=False)
            result['training_eligible'] = len(groups)
            result['training_exclusions'] = exclusions
        else:
            result['training_eligible'] = 0
            result['training_exclusions'] = {}
        source_count, source_exclusions = _source_training_summary(conn)
        result['source_training_eligible'] = source_count
        result['source_training_exclusions'] = source_exclusions
        return result


def _export_record(row):
    annotation = _annotation(row)
    return {'sample_id': row['id'], 'text': row['text'], 'text_sha256': row['text_sha256'],
            'group_id': row['group_id'], 'dataset_id': row['dataset_id'], 'dataset_name': row['dataset_name'],
            'dataset_sha256': row['dataset_sha256'], 'source_row': row['source_row'],
            'source_label': row['source_label'], **annotation, 'version': row['version'],
            'issues': _issue_list(row), 'previous_matches': json.loads(row['previous_matches']),
            'source_metadata': json.loads(row['source_metadata']),
            'selection_reasons': json.loads(row['selection_reasons']),
            'suggested_split': 'train_or_dev_only'}


def export_rows(db, purpose='training'):
    if purpose not in ('training', 'source_training', 'review'):
        raise StoreError('导出类型只能是 training、source_training 或 review。')
    with _connect(db) as conn:
        # One read transaction prevents a concurrently saved annotation changing only part of the export.
        conn.execute('BEGIN')
        statuses = dict(conn.execute('SELECT review_status,COUNT(*) FROM samples GROUP BY review_status'))
        if purpose == 'review':
            rows = [_export_record(row) for row in conn.execute('''SELECT s.*,d.name AS dataset_name,d.source_sha256 AS dataset_sha256
                FROM samples s JOIN datasets d ON d.id=s.dataset_id WHERE s.review_status!='pending' ORDER BY s.id''')]
            exclusions = {'pending': statuses.get('pending', 0)}
        elif purpose == 'source_training':
            expected_count, exclusions = _source_training_summary(conn)
            rows = _source_training_rows(conn)
            if len(rows) != expected_count:
                raise StoreError('来源候选数量不一致，请重试。', 409)
        else:
            groups, exclusions = _training_data(conn)
            rows = []
            for values in groups.values():
                row = values[0]
                record = _export_record(row)
                record['label'] = 'injection' if row['is_prompt_injection'] else 'benign'
                record['provenance'] = [{'sample_id': r['id'], 'dataset_id': r['dataset_id'],
                                         'dataset_sha256': r['dataset_sha256'], 'source_row': r['source_row'],
                                         'source_label': r['source_label'], 'version': r['version'],
                                         'reviewer': r['reviewer'], 'review_origin': r['review_origin']} for r in values]
                rows.append(record)
            for status in ('pending', 'needs_context', 'excluded'):
                exclusions[status] = statuses.get(status, 0)
        manifest = {'format': 'pyjev-label-export-v2', 'purpose': purpose, 'created_at': _now(),
                    'rows': len(rows), 'source_status_counts': statuses, 'excluded_counts': exclusions,
                    'review_origin_counts': dict(Counter(row['review_origin'] for row in rows)),
                    'label_source': ('dataset' if purpose == 'source_training' else
                                     'explicit human confirmations only; AI reviews require human confirmation'
                                     if purpose == 'training' else
                                     'review records with explicit human/ai provenance; AI reviews are not human gold labels'),
                    'deduplication': 'NFKC + casefold + whitespace canonical hash' if purpose != 'review' else 'none; preserve audit records',
                    'heldout_claim': 'No independent test split is created. Prior-test families are excluded from training.',
                    'warning': 'Review origin is recorded, not independently verified; AI review is not human confirmation. Semantic near-duplicate grouping is still required before experiments.'}
        if purpose == 'source_training':
            manifest.update(
                label_target='source_malicious',
                label_counts=dict(Counter(row['label'] for row in rows)),
                label_source_counts={'dataset': len(rows)},
                heldout_claim='Unassigned source-label candidates only; no independent test split is created. Joint near-duplicate grouping and held-out isolation are required before experiments.',
                warning='Dataset malicious labels include jailbreaks, prompt injection, and harmful requests; they are not injection-only or human-confirmed gold labels. Pending review_origin metadata does not mean human confirmation. Reviewed, context-missing, excluded, and known audit families are kept separate.')
        conn.commit()
        return {'rows': rows, 'manifest': manifest}
