"""Operator-only blind-packet intake and local model run. No instructor imports."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

import case_store as store
from soc_phase1.runner import run, LocalOllama, InvestigationError

PACKET={'analyst-brief.md','source-checksums.json','security.json','sysmon.jsonl'}

def read_packet(packet):
    packet=store.local_workspace_dir(packet)
    if {p.name for p in packet.iterdir()}!=PACKET:
        raise store.WorkbenchError('packet must have exactly four approved files')
    manifest=store._decode(store._read_bounded(packet/'source-checksums.json',16384))
    if set(manifest)!={'scenario','synthetic','files'} or manifest['scenario']!='SYN-001' or manifest['synthetic'] is not True or type(manifest['files']) is not list or len(manifest['files'])!=2:
        raise store.WorkbenchError('invalid synthetic packet manifest')
    names=set()
    for row in manifest['files']:
        if type(row) is not dict or set(row)!={'name','size_bytes','sha256'} or row['name'] not in ('security.json','sysmon.jsonl') or row['name'] in names:
            raise store.WorkbenchError('invalid packet source entry')
        names.add(row['name']);data=store._read_bounded(packet/row['name'],store.MAX_FILE_BYTES)
        if row['size_bytes']!=len(data) or row['sha256']!=hashlib.sha256(data).hexdigest():
            raise store.WorkbenchError('packet source integrity mismatch')
    if names!={'security.json','sysmon.jsonl'}:raise store.WorkbenchError('missing packet source')
    return store._read_bounded(packet/'analyst-brief.md',12000).decode('utf-8')

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    sp=ap.add_subparsers(dest='action',required=True)
    prep=sp.add_parser('prepare');prep.add_argument('workspace',type=Path);prep.add_argument('packet',type=Path);prep.add_argument('case_id')
    investigate=sp.add_parser('investigate');investigate.add_argument('case',type=Path);investigate.add_argument('packet',type=Path);investigate.add_argument('--model',required=True);investigate.add_argument('--endpoint',default='http://127.0.0.1:11434')
    args=ap.parse_args(argv)
    try:
        brief=read_packet(args.packet)
        if args.action=='prepare':
            case=store.init_case(args.workspace,args.case_id)
            for name in ('security.json','sysmon.jsonl'):store.ingest(case,args.packet/name)
            check=store.verify(case)
            if not check['ok']:raise store.WorkbenchError('ingested evidence failed verification')
            print(json.dumps({'case_id':case.name,'integrity':'verified','accepted':check['events'],'sources':check['sources']}))
        else:
            case=args.case
            if store.verify(case).get('ok') is not True:raise store.WorkbenchError('case evidence failed verification')
            result=run(case,brief,LocalOllama(args.model,args.endpoint),
                       checkpoint=store.local_case_dir(case,'reports')/'soc-agent-state.json')
            store.write_json(store.local_case_dir(case,'reports')/'soc-investigation.json',result)
            print(json.dumps({'case_id':case.name,'receipt':result['receipt']}))
    except (store.WorkbenchError,InvestigationError,OSError,UnicodeError) as exc:
        print('SOC investigation stopped: '+str(exc),file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':raise SystemExit(main())
