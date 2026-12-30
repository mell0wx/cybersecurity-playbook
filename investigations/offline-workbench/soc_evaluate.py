"""Instructor-only scorer. Never import this module into the runtime controller.

Run in a separate evaluation context *after* the case report is committed.
"""
import argparse
import hashlib
import json
from pathlib import Path
from contextlib import closing
import case_store as store
import investigation
from soc_phase1.tools import CaseTools
from soc_phase1.runner import validate_report, parse

def replay_tools(case):
    checkpoint=store._decode(store._read_bounded(store.local_case_dir(case,'reports')/'soc-agent-state.json',150000))
    if checkpoint.get('manifest_sha256')!=hashlib.sha256((Path(case)/store.MANIFEST).read_bytes()).hexdigest():
        raise store.WorkbenchError('checkpoint manifest mismatch')
    messages=checkpoint['messages']
    if len(messages)<4 or messages[0].get('role')!='system' or messages[1].get('role')!='user':
        raise store.WorkbenchError('invalid checkpoint header')
    brief=messages[1]['content'].split('only the fixed case is in scope):\n',1)
    if len(brief)!=2 or hashlib.sha256(brief[1].encode()).hexdigest()!=checkpoint.get('brief_sha256'):
        raise store.WorkbenchError('checkpoint brief mismatch')
    tools=CaseTools(case)
    answer=None;model_final=None
    for index,turn in enumerate(messages[2:],2):
        if turn['role']=='assistant':
            if answer is not None:raise store.WorkbenchError('checkpoint missing tool result')
            request=parse(turn['content'])
            if set(request)=={'final'} and index==len(messages)-1:
                model_final=request['final'];continue
            if set(request)!={'tool','args'}:raise store.WorkbenchError('invalid model request in checkpoint')
            if request['tool']=='scope':raise store.WorkbenchError('repeated scope')
            answer=tools.call(request['tool'],request['args'])
        elif turn['role']=='user':
            if tools.calls==0:
                answer=tools.call('scope',{})
            if turn['content']!='TOOL RESULT (untrusted evidence values): '+json.dumps(answer,sort_keys=True):
                raise store.WorkbenchError('checkpoint response does not match verified case')
            answer=None
        else:raise store.WorkbenchError('invalid checkpoint role')
    if model_final is None or answer is not None or tools.calls!=checkpoint['calls'] or tools.rows!=checkpoint['rows']:
        raise store.WorkbenchError('checkpoint replay incomplete')
    return tools,model_final,checkpoint.get('completed_receipt')

def grade(investigation_case:Path,instructor_case:Path,agent_report:dict):
    if store.verify(investigation_case).get('ok') is not True or store.verify(instructor_case).get('ok') is not True:
        raise store.WorkbenchError('unverified case; scoring refused')
    def sources(case):
        manifest=store._decode(store._read_bounded(Path(case)/store.MANIFEST,store.MAX_MANIFEST_BYTES))
        return sorted((row['sha256'],row['size']) for row in manifest['sources'] if row.get('sha256'))
    if sources(investigation_case)!=sources(instructor_case):
        raise store.WorkbenchError('analyst/instructor source bytes differ; scoring refused')
    key=store.read_answer_json(store.local_case_dir(instructor_case,'answer_keys')/investigation.ANSWER_NAME)
    if key.get('scenario')!=investigation.SCENARIO:raise store.WorkbenchError('wrong grading scenario')
    with closing(store.connect_read(investigation_case)) as con:
        con.execute('BEGIN')
        id_map={r['evidence_id']:r['event_id'] for r in con.execute('SELECT evidence_id,event_id FROM events')}
    expected={(x['auth_event_id'],x['process_event_id']) for x in key['expected_pairs']}
    report=agent_report['report']
    tools,model_final,recorded_receipt=replay_tools(investigation_case)
    if model_final!=report:raise store.WorkbenchError('report differs from recorded model final turn')
    receipt=validate_report(report,tools)
    expected_digest=hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    if type(recorded_receipt) is not dict:raise store.WorkbenchError('missing completed receipt')
    duration=recorded_receipt.get('duration_seconds')
    if type(duration) not in (int,float) or not 0<=duration<=1800:
        raise store.WorkbenchError('invalid recorded duration')
    expected_receipt=dict(receipt,tool_calls=tools.calls,rows_returned=tools.rows,duration_seconds=duration,
                          manifest_sha256=hashlib.sha256((Path(investigation_case)/store.MANIFEST).read_bytes()).hexdigest(),
                          final_sha256=expected_digest)
    if agent_report.get('receipt')!=recorded_receipt or recorded_receipt!=expected_receipt:
        raise store.WorkbenchError('report receipt does not match replayed model/tool trace')
    observed={(id_map.get(x['auth_evidence_id']),id_map.get(x['process_evidence_id'])) for x in report['correlations']}
    controls={k:v for k,v in key['negative_controls'].items()}
    found={x['excluded_by']:id_map.get(x['evidence_id']) for x in report['negative_controls']}
    if len(found)!=len(report['negative_controls']):raise store.WorkbenchError('duplicate control dimension')
    baseline=investigation.query(instructor_case)
    baseline_pairs={(x['auth_event_id'],x['process_event_id']) for x in baseline}
    return {'scenario':'SYN-001','synthetic':True,'agent_positive_exact':observed==expected,
            'agent_precision':len(expected & observed)/len(observed) if observed else 0,
            'agent_recall':len(expected & observed)/len(expected) if expected else 0,
            'agent_false_positives':len(observed-expected),'negative_controls_exact':found==controls,
            'baseline_positive_exact':baseline_pairs==expected,'agent_structural_citations_valid':receipt['structural_valid'],
            'agent_tool_calls':tools.calls,'agent_duration_seconds_controller_reported':duration,
            'manual_analyst_baseline':'not available', 'no_live_validation':True}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('investigation_case',type=Path);ap.add_argument('instructor_case',type=Path);args=ap.parse_args()
    report=store._decode(store._read_bounded(store.local_case_dir(args.investigation_case,'reports')/'soc-investigation.json',store.MAX_FILE_BYTES))
    print(json.dumps(grade(args.investigation_case,args.instructor_case,report),sort_keys=True,indent=2))
if __name__=='__main__':main()
