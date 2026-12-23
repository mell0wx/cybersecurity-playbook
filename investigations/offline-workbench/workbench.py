#!/usr/bin/env python3
"""Offline CLI for synthetic investigations; no installed dependencies."""

import argparse
import json
from pathlib import Path
import sqlite3
import sys

import case_store as store
import blind
import investigation
import scenario


def seed_value(value):
    if len(value) > 10 or not value.isascii() or not value.isdecimal():
        raise argparse.ArgumentTypeError('Use an integer seed from 0 to 2147483647')
    seed = int(value)
    if seed > 2147483647:
        raise argparse.ArgumentTypeError('Use an integer seed from 0 to 2147483647')
    return seed


def as_json(value):
    print(json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True, default=str))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    create = commands.add_parser('init', help='create an empty synthetic case')
    create.add_argument('workspace', type=Path)
    create.add_argument('case_id')
    brief = commands.add_parser('brief', help='export only the analyst brief and synthetic source files')
    brief.add_argument('workspace', type=Path)
    brief.add_argument('label')
    brief.add_argument('--seed', type=seed_value, default=1)
    for name, help_text in {
        'generate': 'write deterministic synthetic inputs and a separate answer key',
        'ingest': 'snapshot a synthetic JSON/JSONL file and log validation rejects',
        'verify': 'verify evidence integrity',
        'query': 'run the fixed identity-to-process query',
        'timeline': 'write the normalized UTC timeline',
        'report': 'write the PEAK report without reading the answer key',
        'validate': 'compare the investigation query with the answer key',
        'export': 'write the allowlisted portfolio case study',
    }.items():
        command = commands.add_parser(name, help=help_text)
        command.add_argument('case', type=Path)
        if name == 'generate':
            command.add_argument('--seed', type=seed_value, default=1)
        if name == 'ingest':
            command.add_argument('source', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == 'init':
            result = {'case': store.init_case(args.workspace, args.case_id)}
        elif args.command == 'brief':
            result = {'packet': blind.export_brief(args.workspace, args.label, args.seed)}
        elif args.command == 'generate':
            result = scenario.generate(args.case, args.seed)
        elif args.command == 'ingest':
            result = store.ingest(args.case, args.source)
        elif args.command == 'verify':
            result = store.verify(args.case)
            as_json(result)
            return 0 if result['ok'] else 1
        elif args.command == 'validate':
            result = investigation.validate(args.case)
            as_json(result)
            return 0 if result['passed'] else 1
        elif args.command == 'query':
            result = investigation.query(args.case)
        else:
            ops = {'timeline': investigation.timeline, 'report': investigation.report,
                   'export': investigation.export}
            result = {'output': ops[args.command](args.case)}
        as_json(result)
        return 0
    except (store.WorkbenchError, OSError, sqlite3.Error) as exc:
        print(f'Workbench error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
