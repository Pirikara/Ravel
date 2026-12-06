"""Status-aware origin projection; support is explicit, never filled from gold."""
from urllib.parse import urlsplit,urlunsplit,unquote
import re
import benchmark_corpus as corpus

def locator(value,family):
    if value is None or value=='':return None
    if not isinstance(value,str):raise ValueError('source locator is not text')
    if value.startswith(('file:','link:','workspace:')):return None
    if value.startswith(('./','../','/')) or re.fullmatch(r'[A-Za-z0-9._-]+(?:/[A-Za-z0-9._@+-]+)+',value):return None
    kind='download_url'
    if family=='cargo':
        if value.startswith(('registry+','sparse+')):kind='declared_registry';value=value.split('+',1)[1]
        elif value.startswith('git+'):kind='vcs';value=value[4:]
        else:raise ValueError('unsupported Cargo source spelling')
    elif value.startswith('git+'):
        kind='vcs';value=value[4:]
    elif value.startswith(('git://','ssh://')):kind='vcs'
    p=urlsplit(value)
    if not p.hostname or p.scheme not in {'http','https','ssh','git'}:raise ValueError('unsupported source locator')
    host=p.hostname
    if ':' in host:host='['+host+']'
    if p.port is not None:host+=':'+str(p.port)
    origin={'kind':kind,'url':urlunsplit((p.scheme,host,p.path,'',''))}
    if kind=='vcs' and p.fragment:origin['revision']=unquote(p.fragment)
    corpus.expected_origin_key(origin)
    return origin

def compare_origins(tool,doc,records,pop):
    requested=[m for m in ['declared_origins','recorded_origins'] if m in pop['metrics']]
    if not requested and 'go_replacements' not in pop['metrics']:return {}
    selected={r['id']:r for r in records if r['role']=='package' and r['ecosystem']==pop['ecosystem'] and r['name']}
    def coord(r):return corpus.normalize(r['name'],r['version'],pop['ecosystem'])
    unclassified=any(r['role']=='package' and (r['ecosystem'] is None or not r.get('name')) for r in records)
    results={}
    for metric in requested:
        supported=tool=='ravel' or tool=='syft' and metric=='declared_origins' and pop['ecosystem'] in {'npm','cargo'}
        if not supported:
            results[metric]={'state':'unsupported','reason':'status-preserving native origin adapter unavailable for this format/ecosystem'}
            continue
        want={(corpus.normalize(p['name'],p['version'],pop['ecosystem']),*corpus.expected_origin_key(o)) for p in pop['packages'] for o in p[metric]}
        got,unresolved=set(),[]
        if tool=='ravel':
            status='declared' if metric=='declared_origins' else 'recorded_in_install_metadata'
            for o in doc.get('origins',[]):
                if o.get('occurrence') not in selected or o.get('status')!=status or o.get('kind') not in {'declared_registry','download_url','vcs'}:continue
                origin={'kind':o['kind'],'url':o.get('safeUrl','')}
                if o.get('revision'):origin['revision']=o['revision']
                if o.get('target','').startswith('subdirectory='):origin['subdirectory']=o['target'].removeprefix('subdirectory=')
                try:got.add((coord(selected[o['occurrence']]),*corpus.expected_origin_key(origin)))
                except corpus.CorpusError:unresolved.append({'id':o['occurrence'],'reason':'unrepresentable native origin'})
        else:
            unsupported=False
            for item in doc['artifacts']:
                if item.get('id') not in selected:continue
                expected_type={'npm':'javascript-npm-package-lock-entry','cargo':'rust-cargo-lock-entry'}[pop['ecosystem']]
                if item.get('metadataType')!=expected_type:unsupported=True;break
                field='resolved' if pop['ecosystem']=='npm' else 'source'
                try:
                    value=(item.get('metadata') or {}).get(field)
                    # npm v1 Git locators can survive only in the native version
                    # field. Preserve that source without rewriting its reported coordinate.
                    if not value and pop['ecosystem']=='npm' and (item.get('version') or '').startswith(('git+','git://','ssh://')):
                        value=item['version']
                    origin=locator(value,pop['ecosystem'])
                    if origin:got.add((coord(selected[item['id']]),*corpus.expected_origin_key(origin)))
                except (ValueError,TypeError):unresolved.append({'id':item.get('id'),'reason':'unrepresentable declared source'})
            if unsupported:
                results[metric]={'state':'unsupported','reason':'selected record is not a supported native lock-entry type'}
                continue
        results[metric]={'state':'scope_unresolved' if unresolved or unclassified else 'mismatch' if want!=got else 'exact',
            'expected':len(want),'matched':len(want & got),'missing':corpus.sorted_values(want-got),'extra':corpus.sorted_values(got-want),
            'unresolved_sources':unresolved,'semantics':'declared lock locator' if metric=='declared_origins' else 'installation-recorded locator',
            'unscored':['actual_acquisition','source_authenticity','source_records','occurrence_attribution']}
    if 'go_replacements' in pop['metrics']:
        if tool!='ravel':
            results['go_replacements']={'state':'unsupported','reason':'native Go replacement-declaration carrier not adapted'}
        else:
            pairs={key:coord(r) for key,r in selected.items()}
            gold={p['id']:corpus.normalize(p['name'],p['version'],pop['ecosystem']) for p in pop['packages']}
            detail,passed=corpus.go_replacements_metric(doc,pairs,pop,gold)
            results['go_replacements']={**detail,'state':'scope_unresolved' if unclassified or detail['unclassified_replacements'] else 'exact' if passed else 'mismatch',
                'semantics':'declared Go replacement, not an acquisition URL or selected build identity'}
    return results
