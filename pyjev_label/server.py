"""Loopback-only annotation workbench. Dataset content is never executable HTML."""
from __future__ import annotations

import csv
from datetime import datetime, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
import io
import json
import logging
from pathlib import Path
import re
import secrets
import threading
from urllib.parse import parse_qs, urlsplit

from . import store

MAX_REQUEST_BYTES = 32 * 1024 * 1024
MAX_IMPORT_BYTES = 20 * 1024 * 1024
MAX_ROWS = 120000
LOGGER = logging.getLogger(__name__)


def strict_json(content):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise store.StoreError('JSON 中存在重复字段，请修复后再提交。')
            result[key] = value
        return result

    def invalid_constant(value):
        raise store.StoreError('JSON 中不能包含 NaN 或 Infinity。')
    return json.loads(content, object_pairs_hook=unique, parse_constant=invalid_constant)


def parse_rows(content, fmt):
    """Parse only supported data schemas; no eval, pickle or embedding execution."""
    if not isinstance(content, str) or len(content.encode('utf-8')) > MAX_IMPORT_BYTES:
        raise store.StoreError('文件须为 UTF-8 文本，且不超过 20 MB。')
    content = content.lstrip('\ufeff')
    try:
        if fmt == 'csv':
            # Large fields are still bounded by the total import size.
            csv.field_size_limit(MAX_IMPORT_BYTES)
            reader = csv.DictReader(io.StringIO(content, newline=''))
            if reader.fieldnames and len(reader.fieldnames) != len(set(reader.fieldnames)):
                raise store.StoreError('CSV 存在重复列名，请修复表头后导入。')
            rows = []
            for row in reader:
                if None in row or any(value is None for value in row.values()):
                    raise store.StoreError('CSV 列数与表头不一致，请先修复文件。')
                rows.append(row)
                if len(rows) > MAX_ROWS:
                    raise store.StoreError('单次导入最多 120,000 条记录。')
        elif fmt == 'jsonl':
            rows = []
            # JSONL records are separated by LF. Unicode line separators may
            # appear literally inside a valid JSON string and must stay intact.
            for line in content.split('\n'):
                if not line.strip():
                    continue
                row = strict_json(line)
                if not isinstance(row, dict):
                    raise store.StoreError('JSONL 的每一行必须是一个对象。')
                rows.append(row)
                if len(rows) > MAX_ROWS:
                    raise store.StoreError('单次导入最多 120,000 条记录。')
        else:
            raise store.StoreError('仅支持 CSV 或 JSONL。')
    except (csv.Error, json.JSONDecodeError, UnicodeError) as exc:
        raise store.StoreError('无法解析文件，请检查 UTF-8 编码和 CSV/JSONL 格式。') from exc
    if not rows:
        raise store.StoreError('文件没有数据记录。')
    for row in rows:
        if not (('Prompt' in row and 'isMalicious' in row)
                or ('text' in row and ('label' in row or 'source_label' in row))):
            raise store.StoreError('请导入主表：需要 Prompt/isMalicious 或 text/label（也支持 source_label）。问题对的 is_duplicate 不是风险标签。')
    return rows


def spreadsheet_cell(value):
    if value is None:
        return ''
    if isinstance(value, (dict, list, tuple, bool)):
        value = json.dumps(value, ensure_ascii=False)
    else:
        value = str(value)
    if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')):
        return "'" + value
    return value


def export_bytes(result, format='jsonl'):
    rows = result['rows']
    if format == 'jsonl':
        data = ''.join(json.dumps(row, ensure_ascii=False, allow_nan=False) + '\n' for row in rows)
        return data.encode('utf-8'), 'application/x-ndjson; charset=utf-8'
    if format != 'csv':
        raise store.StoreError('导出格式仅支持 jsonl 或 csv。')
    stream = io.StringIO(newline='')
    fields = list(dict.fromkeys(key for row in rows for key in row))
    writer = csv.DictWriter(stream, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        writer.writerow({key: spreadsheet_cell(value) for key, value in row.items()})
    return stream.getvalue().encode('utf-8-sig'), 'text/csv; charset=utf-8'


class Workbench:
    def __init__(self, db):
        self.db = Path(db)
        store.initialize(self.db)
        self.token = secrets.token_urlsafe(32)
        self.jobs = {}
        self.jobs_lock = threading.Lock()

    def suggest(self, sample_id, auditor=None):
        from pyjev_v2 import Auditor
        sample = store.get_sample(self.db, sample_id)
        decision = (auditor or Auditor()).audit(sample['text'])
        suggestion = {
            'model_id': decision.model_id,
            'needs_review': decision.needs_review,
            'margin': decision.injection_margin,
            'route': decision.route,
            'status': decision.supplement_status,
            'reason_codes': list(decision.reason_codes),
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'meaning': 'V2 复核建议，仅作参考；不是人工注入标签或有害请求标签。',
        }
        store.save_suggestion(self.db, sample_id, suggestion)
        return store.get_sample(self.db, sample_id)

    def start_suggestions(self, payload):
        limit = payload.get('limit', 200)
        filters = payload.get('filters', {})
        if type(limit) is not int or not 1 <= limit <= 500 or not isinstance(filters, dict):
            raise store.StoreError('批量预判数量须为 1～500，筛选条件须为对象。')
        with self.jobs_lock:
            if any(job['status'] == 'running' for job in self.jobs.values()):
                raise store.StoreError('已有批量预判正在运行，请等待完成。', status=409)
            ids = store.candidate_ids(self.db, filters, limit=limit)
            job_id = secrets.token_hex(8)
            self.jobs[job_id] = {'job_id': job_id, 'status': 'running', 'done': 0, 'total': len(ids)}
            # Completed jobs have no text; keep a bounded progress history.
            while len(self.jobs) > 30:
                self.jobs.pop(next(iter(self.jobs)))

        def run():
            try:
                from pyjev_v2 import Auditor
                auditor = Auditor()
                for sample_id in ids:
                    self.suggest(sample_id, auditor)
                    with self.jobs_lock:
                        self.jobs[job_id]['done'] += 1
                with self.jobs_lock:
                    self.jobs[job_id]['status'] = 'complete'
            except Exception:
                LOGGER.error('Batch model reference failed; annotations were not changed.')
                with self.jobs_lock:
                    self.jobs[job_id].update(status='failed', error='模型预判失败。已保存的审核标签不受影响，请检查模型资源或重试。')
        threading.Thread(target=run, daemon=True, name='pyjev-label-suggestions').start()
        return {'job_id': job_id}

    def get_job(self, job_id):
        with self.jobs_lock:
            if job_id not in self.jobs:
                raise store.StoreError('未找到该预判任务。', status=404)
            return dict(self.jobs[job_id])


class Handler(BaseHTTPRequestHandler):
    server_version = 'PyJevLabel/1'

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    @property
    def workbench(self):
        return self.server.workbench

    def log_message(self, format, *args):
        # Search queries and sample contents do not belong in HTTP logs.
        pass

    def response(self, body, content_type='application/json; charset=utf-8', status=200, headers=None):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False, allow_nan=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if headers:
            for name, value in headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def check_local_request(self, mutating=False):
        hosts = self.headers.get_all('Host', [])
        port = self.server.server_address[1]
        allowed_hosts = {f'127.0.0.1:{port}', f'localhost:{port}'}
        if port == 80:
            allowed_hosts.update(('127.0.0.1', 'localhost'))
        if len(hosts) != 1 or hosts[0].lower() not in allowed_hosts:
            raise store.StoreError('仅接受本机工作台地址。', status=403)
        origin = self.headers.get('Origin')
        if origin is not None and origin.lower() not in {'http://' + host for host in allowed_hosts}:
            raise store.StoreError('请求来源与本机工作台不一致。', status=403)
        if self.headers.get('Sec-Fetch-Site', '').lower() == 'cross-site':
            raise store.StoreError('不接受跨站请求。', status=403)
        if mutating and not secrets.compare_digest(self.headers.get('X-Pyjev-Token', '').encode('utf-8'), self.workbench.token.encode('ascii')):
            raise store.StoreError('会话已失效或缺少校验信息，请刷新页面。', status=403)

    def payload(self):
        if self.headers.get_content_type() != 'application/json':
            raise store.StoreError('请求须使用 application/json。', status=415)
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) != 1 or self.headers.get('Transfer-Encoding'):
            raise store.StoreError('缺少或无效的请求长度。', status=411)
        try:
            length = int(lengths[0])
        except ValueError as exc:
            raise store.StoreError('无效的请求长度。') from exc
        if not 0 < length <= MAX_REQUEST_BYTES:
            raise store.StoreError('请求为空或超过 32 MB。', status=413)
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise store.StoreError('请求数据不完整。')
            result = strict_json(body.decode('utf-8'))
            if not isinstance(result, dict):
                raise store.StoreError('请求体须为 JSON 对象。')
            return result
        except (ValueError, UnicodeError) as exc:
            raise store.StoreError('请求内容不是有效 JSON。') from exc

    def handle_error(self, exc):
        if isinstance(exc, store.StoreError):
            self.response({'error': str(exc)}, status=exc.status)
        else:
            LOGGER.error('Workbench request failed (%s); no input content logged.', type(exc).__name__)
            self.response({'error': '操作未完成。请刷新重试；已保存的数据会保留。'}, status=500)

    def do_GET(self):
        try:
            self.check_local_request()
            parsed = urlsplit(self.path)
            path = parsed.path
            query = {key: values[-1] for key, values in parse_qs(parsed.query).items()}
            if path == '/api/health':
                return self.response({'ok': True})
            if path == '/api/bootstrap':
                return self.response({'token': self.workbench.token, 'stats': store.stats(self.workbench.db)})
            if path == '/api/stats':
                return self.response(store.stats(self.workbench.db))
            if path == '/api/samples':
                return self.response(store.list_samples(self.workbench.db, query))
            match = re.fullmatch(r'/api/samples/(\d+)', path)
            if match:
                return self.response(store.get_sample(self.workbench.db, int(match[1])))
            match = re.fullmatch(r'/api/jobs/([a-f0-9]{16})', path)
            if match:
                return self.response(self.workbench.get_job(match[1]))
            if path in ('/api/export', '/api/export-manifest'):
                purpose = query.get('purpose', 'training')
                result = store.export_rows(self.workbench.db, purpose=purpose)
                if path == '/api/export-manifest':
                    return self.response(result['manifest'])
                if not result['rows']:
                    message = ('没有符合条件的来源标签候选。请检查标签、冲突、旧测试重合和已审查家族。'
                               if purpose == 'source_training' else
                               '没有符合条件的记录可导出。请先完成审核；人工注入训练导出会隔离旧测试重合、未决标签、超长文本等记录。')
                    raise store.StoreError(message, status=409)
                fmt = query.get('format', 'jsonl')
                body, content_type = export_bytes(result, fmt)
                return self.response(body, content_type, headers={
                    'Content-Disposition': f'attachment; filename="pyjev-{purpose}.{fmt}"',
                    'X-Pyjev-Rows': str(len(result['rows'])),
                    'X-Pyjev-SHA256': sha256(body).hexdigest(),
                })
            assets = {'/': ('index.html', 'text/html; charset=utf-8'),
                      '/index.html': ('index.html', 'text/html; charset=utf-8'),
                      '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
                      '/style.css': ('style.css', 'text/css; charset=utf-8')}
            if path in assets:
                name, content_type = assets[path]
                return self.response(files('pyjev_label').joinpath('static/' + name).read_bytes(), content_type)
            raise store.StoreError('未找到页面或接口。', status=404)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            self.handle_error(exc)

    def do_POST(self):
        try:
            self.check_local_request(mutating=True)
            path = urlsplit(self.path).path
            body = self.payload()
            match = re.fullmatch(r'/api/samples/(\d+)/annotation', path)
            if match:
                return self.response(store.save_annotation(self.workbench.db, int(match[1]), body))
            match = re.fullmatch(r'/api/samples/(\d+)/suggestion', path)
            if match:
                return self.response(self.workbench.suggest(int(match[1])))
            if path == '/api/suggestions':
                return self.response(self.workbench.start_suggestions(body), status=202)
            if path == '/api/import':
                content, fmt = body.get('content'), body.get('format')
                rows = parse_rows(content, fmt)
                name = body.get('name', '导入数据')
                if not isinstance(name, str) or not name.strip() or len(name) > 200:
                    raise store.StoreError('数据集名称须为 1～200 个字符。')
                return self.response(store.import_dataset(self.workbench.db, rows,
                    dataset_name=name.strip(), source_sha256=sha256(content.encode('utf-8')).hexdigest()))
            raise store.StoreError('未找到操作接口。', status=404)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            self.handle_error(exc)

    def do_OPTIONS(self):
        self.response({'error': '不支持跨站接口访问。'}, status=405)


def make_server(db, host='127.0.0.1', port=8765):
    if host not in ('127.0.0.1', 'localhost'):
        raise ValueError('The annotation workbench only binds to loopback.')
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.workbench = Workbench(db)
    return server
