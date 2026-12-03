"""Run the local annotation workbench or import/export datasets from the terminal."""
from __future__ import annotations

import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import sys
import webbrowser

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pyjev_label import store
from pyjev_label.server import export_bytes, make_server, parse_rows, MAX_IMPORT_BYTES


def default_db():
    root = Path(__file__).resolve().parents[1]
    if (root / 'pyproject.toml').is_file():
        return root / 'research/outputs/annotation/labels.sqlite3'
    return Path.cwd() / '.pyjev-label/labels.sqlite3'


def source_rows(path):
    if path.stat().st_size > MAX_IMPORT_BYTES:
        raise store.StoreError('主数据文件超过 20 MB，请按数据源拆分导入。')
    raw = path.read_bytes()
    try:
        content = raw.decode('utf-8-sig')
    except UnicodeError as exc:
        raise store.StoreError('请使用 UTF-8 编码的数据文件。') from exc
    fmt = 'jsonl' if path.suffix.lower() == '.jsonl' else 'csv'
    return parse_rows(content, fmt), sha256(raw).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', type=Path, default=default_db(), help='Local SQLite annotation database')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--open', action='store_true', help='Open the local UI in your browser')
    parser.add_argument('--version', action='version', version='pyjev_label 1')
    sub = parser.add_subparsers(dest='command')
    for name in ('serve', 'init', 'export'):
        command = sub.add_parser(name)
        command.add_argument('--db', type=Path, default=argparse.SUPPRESS)
        if name == 'serve':
            command.add_argument('--port', type=int, default=argparse.SUPPRESS)
            command.add_argument('--open', action='store_true', default=argparse.SUPPRESS)
        elif name == 'init':
            command.add_argument('--dataset', type=Path, required=True)
            command.add_argument('--previous', type=Path, help='Prior labeled CSV, for overlap and test isolation')
            command.add_argument('--review-queue', type=Path, help='Audit JSONL with original row numbers')
        elif name == 'export':
            command.add_argument('--purpose', choices=('training', 'source_training', 'review'), default='training',
                                 help='training: human-confirmed injection labels; source_training: dataset malicious/benign candidates; review: audit records')
            command.add_argument('--format', choices=('jsonl', 'csv'), default='jsonl')
            command.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'init':
            rows, fingerprint = source_rows(args.dataset)
            previous = None
            if args.previous:
                with args.previous.open(encoding='utf-8-sig', newline='') as stream:
                    previous = list(csv.DictReader(stream))
            review = None
            if args.review_queue:
                with args.review_queue.open(encoding='utf-8') as stream:
                    review = [json.loads(line) for line in stream if line.strip()]
            result = store.import_dataset(args.db, rows, args.dataset.name, fingerprint,
                                          previous_rows=previous, review_rows=review)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == 'export':
            result = store.export_rows(args.db, purpose=args.purpose)
            if not result['rows']:
                message = ('没有符合条件的来源标签候选。请检查标签、冲突、旧测试重合和已审查家族。'
                           if args.purpose == 'source_training' else '没有符合条件的记录可导出。请先完成审核。')
                raise store.StoreError(message)
            body, _ = export_bytes(result, args.format)
            manifest_path = Path(str(args.out) + '.manifest.json')
            if args.out.exists() or manifest_path.exists():
                raise store.StoreError('导出目标已存在，请使用新文件名以保留历史版本。')
            args.out.parent.mkdir(parents=True, exist_ok=True)
            with args.out.open('xb') as stream:
                stream.write(body)
            manifest = dict(result['manifest'], export_sha256=sha256(body).hexdigest(), format=args.format)
            with manifest_path.open('x', encoding='utf-8') as stream:
                json.dump(manifest, stream, ensure_ascii=False, indent=2)
            print(json.dumps({'rows': len(result['rows']), 'output': str(args.out), 'manifest': str(manifest_path)}, ensure_ascii=False))
            return 0
        if not 0 <= args.port <= 65535:
            raise store.StoreError('端口必须为 0～65535。')
        server = make_server(args.db, port=args.port)
        url = f'http://127.0.0.1:{server.server_address[1]}'
        print(f'PyJev 标注台已启动：{url}', flush=True)
        print(f'审核数据保存于：{args.db.resolve()}', flush=True)
        print('按 Ctrl+C 停止。已保存的标注会保留。', flush=True)
        if args.open:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    except (store.StoreError, OSError, ValueError) as exc:
        print(f'操作未完成：{exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
