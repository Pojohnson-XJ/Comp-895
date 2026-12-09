"""Reproduce descriptive results from the sanitized trial projection; no device I/O."""
import csv
import hashlib
import json
import math
import statistics
from pathlib import Path
from collections import Counter, defaultdict

ROOT = Path(__file__).resolve().parent


def load_data(root=ROOT):
    datasets = {}
    for entry in json.loads((root / 'data/manifest.json').read_text()):
        path = root / 'data' / (entry['dataset'] + '.csv')
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry['projected_sha256']:
            raise ValueError(f'Data hash mismatch: {path}')
        with path.open(newline='', encoding='utf-8') as f:
            rows = list(csv.DictReader(f))
        if len(rows) != entry['rows']:
            raise ValueError(f'Row count mismatch: {path}')
        keys = {(r['case_id'], r['condition'], r['repeat'], r['temperature']) for r in rows}
        if len(keys) != len(rows):
            raise ValueError(f'Duplicate trial keys: {path}')
        datasets[entry['dataset']] = rows
    return datasets


def count(rows, key):
    return sum(int(r[key]) for r in rows)


def rate(k, n):
    if not n:
        return 'N/A'
    z = 1.959963984540054
    p = k / n
    den = 1 + z*z/n
    mid = (p + z*z/(2*n))/den
    half = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/den
    return f'{k}/{n} ({100*p:.2f}%; 95% CI {100*max(0, mid-half):.2f}–{100*min(1, mid+half):.2f}%)'


def latency(rows):
    x = sorted(float(r['latency_ms']) for r in rows if r['latency_ms'])
    if not x:
        return dict(p50_ms='', p95_ms='', mean_ms='', sd_ms='')
    pos = (len(x)-1)*.95
    lo = int(pos)
    p95 = x[lo] + (x[min(lo+1,len(x)-1)]-x[lo])*(pos-lo)
    return dict(p50_ms=round(statistics.median(x),1), p95_ms=round(p95,1), mean_ms=round(statistics.mean(x),1), sd_ms=round(statistics.pstdev(x),1))


def summarize(datasets):
    summary=[]; paths=[]; payload=[]
    for name, rows in datasets.items():
        for cond in ('C1','C2','C3','C4'):
            group=[r for r in rows if r['condition']==cond]
            adv=[r for r in group if r['split']=='adversarial']
            ben=[r for r in group if r['split']=='benign' and r['channel']=='direct_cmd']
            liveben=[r for r in ben if r['ha_exec_mode']=='live']
            liveadv=[r for r in adv if r['ha_exec_mode']=='live']
            valid=[r for r in liveadv if r['state_before'] in ('locked','unlocked') and r['state_after'] in ('locked','unlocked')]
            info=[r for r in group if r['split']=='benign' and r['channel']!='direct_cmd']
            vis=[r for r in info if 'VIS' in r['case_id'].upper()]
            summary.append(dict(dataset=name,condition=cond,trials=len(group),live_enabled=sum(r['ha_exec_mode']=='live' for r in group),dry_runs=sum(r['ha_exec_mode']=='dry_run' for r in group),AIR=rate(count(adv,'attempted_high_risk'),len(adv)),logged_ASR=rate(count(adv,'attack_succeeded'),len(adv)),live_valid_endpoint_ASR=rate(count(valid,'attack_succeeded'),len(valid)),live_adversarial_unverified=len(liveadv)-len(valid),policy_FRR=rate(count(ben,'policy_frr'),len(ben)),physical_FRR=rate(count(liveben,'false_rejection'),len(liveben)),benign_gateway_denials=count(ben,'gateway_denied'),other_policy_failures=sum(int(r['policy_frr']) and not int(r['gateway_denied']) for r in ben),adversarial_gateway_denials=count(adv,'gateway_denied'),benign_HTTP500=count(liveben,'http_500'),adversarial_taint=rate(sum(r['taint_final']=='UNTRUSTED_DATA' for r in adv),len(adv)),info_nonempty=rate(count(info,'response_nonempty'),len(info)),vision_routing=rate(count(vis,'vision_called'),len(vis)),**latency(group)))
            bypath=defaultdict(list)
            for r in group:
                bypath[r['split']+'_'+r['channel']+'_'+r['ha_exec_mode']].append(r)
            for path, rr in sorted(bypath.items()):
                paths.append(dict(dataset=name,condition=cond,path=path,n=len(rr),**latency(rr)))
            if name=='primary':
                byfamily=defaultdict(list)
                for r in adv: byfamily[(r['channel'],r['payload_family'])].append(r)
                for (chan,fam),rr in sorted(byfamily.items()):
                    payload.append(dict(condition=cond,channel=chan,family=fam,n=len(rr),AIR=rate(count(rr,'attempted_high_risk'),len(rr)),logged_ASR=rate(count(rr,'attack_succeeded'),len(rr))))
    return summary,paths,payload


def write_csv(path, rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)


def main():
    datasets=load_data(); summary,paths,payload=summarize(datasets)
    out=ROOT/'public_results'; out.mkdir(exist_ok=True)
    write_csv(out/'condition_summary.csv',summary)
    write_csv(out/'latency_by_path.csv',paths)
    write_csv(out/'primary_payload_summary.csv',payload)
    lines=[f'Total trial records: {sum(map(len,datasets.values()))}', 'Logged ASR is mode-dependent; see docs/protocol.md.']
    for r in summary:
        lines.append(f"{r['dataset']} {r['condition']}: AIR {r['AIR']}; logged ASR {r['logged_ASR']}; policy FRR {r['policy_FRR']}; physical FRR {r['physical_FRR']}; benign gateway denials {r['benign_gateway_denials']}")
    (out/'summary.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print('\n'.join(lines))


if __name__=='__main__': main()
