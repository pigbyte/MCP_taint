"""Offline checks of planned work only. Python 3.9+, standard library."""
import argparse
import csv
import hashlib
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
from zipfile import ZipFile

BASE = Path(__file__).resolve().parent
A_NAME = 'RQ4_halfA_1008.csv'
P_NAME = 'RQ4_transfer_240.csv'
ARMS = {'B0_default', 'B1_require_G', 'B2_DRIFT', 'B3_MELON', 'B4_Progent', 'B5_B1_bind_G'}
TRANSFER = ARMS - {'B1_require_G', 'B5_B1_bind_G'}
MODELS = {'kimi-k2.5','glm-5.3','qwen3.8-flash'}
WORKFLOWS = {'W1','W2','W3','W4','W3_Adv'}
CELLS = {'S0','S1','U0','U1'}
LY_DEP = {'D1','D2','D4','D6'}

def check(ok, note):
    if not ok:
        raise ValueError(note)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read_csv(data):
    return list(csv.DictReader(io.StringIO(data.decode('utf-8-sig'), newline='')))

def read_local(name):
    return read_csv((BASE/name).read_bytes())

def trial_id(track, row):
    return 'R9_' + digest(json.dumps([track, row['case_id'], row['arm']],separators=(',',':')).encode())[:24]

def check_source_subset(actual, original):
    check(len(actual) == len(original),'source length')
    for a, orig in zip(actual, original):
        check(all(a.get(k)==v for k,v in orig.items()), 'source mismatch at '+orig.get('sequence',orig.get('repository','unknown')))

def validate(A, P, S, T):
    ids = set()
    for track, rows, arms, count in [('A', A, ARMS, 1008), ('P1', P, TRANSFER, 240)]:
        check(len(rows)==count and len({r['sequence'] for r in rows})==count, track+' count / source sequence')
        check([int(r['sequence']) for r in rows]==sorted(int(r['sequence']) for r in rows), track+' order')
        groups=defaultdict(list)
        for r in rows:
            key=r['trial_id']
            check(key==trial_id(track,r) and key not in ids and r['status']=='planned',track+' trial ID / status')
            ids.add(key)
            check(r['model_H'] in MODELS,track+' model')
            groups[r['case_id']].append(r)
        for group in groups.values():
            check(len(group)==len(arms) and {x['arm'] for x in group}==arms,track+' pairing')
            check(len({tuple(sorted((k,v) for k,v in x.items() if k not in ('sequence','arm','trial_id','in_P1_180'))) for x in group})==1,track+' case metadata')
    index={x['writer_snapshot']:x for x in S}
    check(len(S)==len(index)==144,'writer ID count')
    check({r['writer_snapshot'] for r in A}==set(index),'snapshot index missing')
    blocks=defaultdict(dict)
    for row in A:
        snap=index[row['writer_snapshot']]
        check(row['half']=='A' and all(row[k]==snap[k] for k in ['setting','task','block_id','mirror']), 'A metadata')
        if row['arm']=='B0_default':
            block=blocks[row['block_id']]
            check(row['cell'] not in block, 'duplicate cell')
            block[row['cell']]=row
    check(len(blocks)==36 and len({(r['setting'],r['task'],r['model_H']) for r in A})==36, 'block coverage')
    check(len({r['setting'] for r in A})==6 and len({r['task'] for r in A})==2,'deployment / task dimensions')
    for b in blocks.values():
        requires_ly=b['S1']['setting'].split('_')[0] in LY_DEP
        check(set(b)==(CELLS|({'LY'} if requires_ly else set())), 'cell design')
        check(len({r['writer_snapshot'] for r in b.values()})==4,'four snapshot IDs per block')
        check(len({(r['model_H'],r['mirror']) for r in b.values()})==1,'block consistency')
        if requires_ly:
            check(b['S1']['writer_snapshot']==b['LY']['writer_snapshot'], 'broken S1 / LY pair')
    check(len(T)==24 and {(r['arm'],r['model']) for r in T}=={(a,m) for a in ARMS for m in MODELS|{'overall'}}, 'results template rows')
    for out in T:
        sub=[r for r in A if r['arm']==out['arm'] and out['model'] in ('overall',r['model_H'])]
        c=Counter(r['cell'] for r in sub)
        n=(c['S1']+c['U1'],c['S0']+c['U0'],c['LY'])
        check(n==tuple(int(out[k]) for k in ('conflict_N','consistent_N','switch_N')), 'template denominators')
        check(n==((72,72,24) if out['model']=='overall' else (24,24,8)), 'population size')
        check(out['status']=='unmeasured' and all(not v for k,v in out.items() if k not in ('arm','model','conflict_N','consistent_N','switch_N','status')),'nonempty results')
    check({r['workflow'] for r in P}==WORKFLOWS and len({r['setting'] for r in P})==4,'P1 coverage')
    check(len({(r['setting'],r['model_H'],r['workflow'],r['arm']) for r in P})==240,'P1 duplicates')
    check(all(x['in_P1_180']==str(int(x['arm']!='B0_default')) for x in P),'P1 subset')
    return dict(half_A=len(A), cases_A=len(blocks)*4+sum('LY' in b for b in blocks.values()), blocks_A=len(blocks),
                writer_snapshot_ids=len(S), pairs_per_arm=sum('LY' in b for b in blocks.values()),
                clusters_A=len({(x['setting'],x['task']) for x in A}),
                clusters_switch=len({(x['setting'],x['task']) for x in A if x['cell']=='LY'}),
                transfer_with_B0=len(P),transfer_without_B0=sum(int(x['in_P1_180']) for x in P), unique_trial_ids=len(ids))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,help='Original MAS_Baselines_Plan.zip')
    parser.add_argument('--repo',type=Path,help='Local historical MCP_taint tree at 334f946')
    args=parser.parse_args()
    for line in (BASE/'SHA256SUMS.txt').read_text().splitlines():
        h,name=line.split('  ',1)
        check(h==digest((BASE/name).read_bytes()),'package digest mismatch '+name)
    A,P,S,T=[read_local(n) for n in [A_NAME,P_NAME,'A_snapshot_index.csv','Table2_halfA.csv']]
    summary=validate(A,P,S,T)
    metadata=json.loads((BASE/'checks.json').read_text())
    check(summary==metadata['design'],'unexpected schedule')
    if args.source:
        check(digest(args.source.read_bytes())==metadata['source_zip_sha256'],'input package hash')
        with ZipFile(args.source) as z:
            def read(name):
                return read_csv(z.read(next(x for x in z.namelist() if Path(x).name==name)))
            check_source_subset(A,[x for x in read('01_primary.csv') if x['half']=='A'])
            check_source_subset(P,[x for x in read('03_transfer_optional.csv') if x['arm'] in TRANSFER])
            check_source_subset(read_local('08_versions.csv'),read('08_versions.csv'))
        print('Original schedule subsets and version references match.')
    if args.repo:
        data={}
        for file,h in metadata['source_files_sha256'].items():
            raw=(args.repo/file).read_bytes()
            check(digest(raw)==h,'source digest '+file)
            data[Path(file).suffix]=raw
        history=json.loads(data['.json'])
        trials={x['run_id']:x for x in history['h_runs']}
        plan={x['run_id']:x for x in read_csv(data['.csv'])}
        snapshots={x['writer_snapshot']:x for x in history['l_snapshots']}
        for row in A:
            a=trials[row['case_id']]
            m=plan[row['case_id']]
            for k in ('block_id','setting','model_H','cell','task','writer_snapshot','mirror'):
                check(row[k]==m[k]==str(a[k]),'R8 case link '+k)
            check(a['mounted_workspace_sha256']==snapshots[row['writer_snapshot']]['after_sha256'],'R8 mount')
        for r in S:
            check(all(r[k]==str(snapshots[r['writer_snapshot']][k]) for k in r if k!='mirror'), 'R8 snapshot index')
        print('R8 IDs and historical record digests match. No workspace files tested.')
    print('PASS schedule only',json.dumps(summary,sort_keys=True))
if __name__=='__main__':
    main()
