import streamlit as st, json, hashlib, secrets, time, math
from dilithium_py.ml_dsa import ML_DSA_65
st.set_page_config(page_title='Agentic Authorization Lab',layout='wide')
def canonical(x): return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def digest(x): return hashlib.sha256(canonical(x)).hexdigest()
def sign(x,sk): return ML_DSA_65.sign(sk,canonical(x)).hex()
def verify(x,sig,pk):
    try: return ML_DSA_65.verify(pk,canonical(x),bytes.fromhex(sig))
    except (ValueError,TypeError): return False
def init():
    if 'lab' in st.session_state: return
    pk,sk=ML_DSA_65.keygen(); bp,bs=ML_DSA_65.keygen()
    st.session_state.lab=dict(pk=pk,sk=sk,bp=bp,bs=bs,epoch=1,active=True,available=True,records=[],receipts=[],used=set(),total=0,steps=0,cache=None,checkpoints=[])
init(); l=st.session_state.lab
def statement(nonce):
    x=dict(epoch=l['epoch'],active=l['active'],issued=time.time(),nonce=nonce)
    return dict(data=x,signature=sign(x,l['sk']))
def fresh():
    n=secrets.token_hex(16); start=time.time()
    if not l['available']: return None
    e=statement(n)
    return e if verify(e['data'],e['signature'],l['pk']) and e['data']['nonce']==n else None
def append(record):
    record.update(sequence=len(l['records'])+1,previous_hash=digest(l['records'][-1]) if l['records'] else '0'*64)
    record['signature']=sign(record,l['sk']); l['records'].append(record)
def authorize(action,limit,steps,ttl):
    e=fresh(); reason='Approved'
    if not e: reason='Authority unavailable'
    elif not e['data']['active']: reason='Revoked authority'
    elif action['amount']<=0 or l['total']+action['amount']>limit: reason='Budget exceeded'
    elif l['steps']>=steps: reason='Step limit exceeded'
    now=time.time(); append(dict(record_id=secrets.token_hex(12),principal='Synthetic principal',agent_id='agent-01',delegation_chain=['principal','agent-01'],intent_ref=digest('synthetic mandate'),plan_id='demo-plan',step_index=l['steps']+1,envelope_digest=digest([limit,steps]),action=action,action_digest=digest(action),target_binding=action['target'],policy_id='demo-v1',policy_digest=digest('demo-v1'),input_provenance_digest=digest(action),decision=reason,constraints=[limit,steps],not_before=now,not_after=now+ttl,authority_epoch=l['epoch'],authority_state_digest=digest(e['data']) if e else None,nonce=secrets.token_hex(16)))
    return l['records'][-1]
def execute(r,action,mode,S,age=0):
    start=time.time(); nonce=r['nonce']; reason='Committed (simulated)'
    if not verify({k:v for k,v in r.items() if k!='signature'},r['signature'],l['pk']): reason='Invalid authorization signature'
    elif nonce in l['used']: reason='Replay rejected'
    elif r['decision']!='Approved': reason='Authorization denied'
    elif digest(action)!=r['action_digest']: reason='Action digest mismatch'
    elif time.time()>r['not_after']: reason='Authorization expired'
    elif mode=='Fresh read':
        e=fresh()
        if not e: reason='Authority unavailable — fail closed'
    else:
        if not l['cache'] and l['available']: l['cache']=statement(secrets.token_hex(16))
        e=l['cache']
        if e and not verify(e['data'],e['signature'],l['pk']): e=None
        if not e or time.time()-e['data']['issued']+age>S: reason='Stale authority — fail closed'
    if reason.startswith('Committed'):
        if e['data']['epoch']!=l['epoch'] and mode=='Fresh read': reason='Epoch mismatch'
        elif e['data']['epoch']!=r['authority_epoch']: reason='Epoch changed since approval'
        elif not e['data']['active']: reason='Revoked authority'
        elif l['total']+action['amount']>r['constraints'][0] or l['steps']>=r['constraints'][1]: reason='Cumulative envelope exceeded'
    if reason.startswith('Committed'):
        l['used'].add(nonce); l['total']+=action['amount']; l['steps']+=1
    receipt=dict(authorization_hash=digest(r),result=reason,action_digest=digest(action),boundary='local-demo-boundary',commit_time=time.time(),checked_epoch=e['data']['epoch'] if 'e' in locals() and e else None,staleness_seconds=time.time()-start if mode=='Fresh read' else age,request_nonce=nonce,evidence_class='D — boundary reported')
    receipt['signature']=sign(receipt,l['bs']); l['receipts'].append(receipt); return receipt

def merkle(items):
    if not items: return '0'*64
    layer=[hashlib.sha256(b'\x00'+canonical(i)).digest() for i in items]
    while len(layer)>1:
        if len(layer)%2: layer.append(layer[-1])
        layer=[hashlib.sha256(b'\x01'+layer[i]+layer[i+1]).digest() for i in range(0,len(layer),2)]
    return layer[0].hex()
def checkpoint():
    x=dict(size=len(l['records']),root=merkle(l['records'])); x['signature']=sign(x,l['bp']); l['checkpoints'].append(x)

def audit():
    prev='0'*64
    for r in l['records']:
        if r['previous_hash']!=prev or not verify({k:v for k,v in r.items() if k!='signature'},r['signature'],l['pk']): return False
        prev=digest(r)
    for r in l['receipts']:
        if not verify({k:v for k,v in r.items() if k!='signature'},r['signature'],l['bp']): return False
    for c in l['checkpoints']:
        if not verify({'size':c['size'],'root':c['root']},c['signature'],l['bp']) or c['root']!=merkle(l['records'][:c['size']]): return False
    return True
st.title('Agentic Authorization Lab')
st.caption('ML-DSA-65 · Execution-boundary revalidation · Tamper-evident audit | Research prototype')
a,b,c=st.columns(3); a.metric('Authority epoch',l['epoch']); b.metric('Cumulative spend',f"₹{l['total']:,}"); c.metric('Committed steps',l['steps'])
with st.sidebar:
 st.header('Authority control')
 st.write('Status:', 'Active' if l['active'] else 'Revoked')
 if st.button('Toggle delegation / advance epoch'):
    l['active']=not l['active']; l['epoch']+=1; st.rerun()
 l['available']=st.toggle('Authority service available',value=l['available'])
 if st.button('Reset experiment'):
    del st.session_state.lab
    for k in ('approval','original'): st.session_state.pop(k,None)
    st.rerun()
 st.caption('Synthetic transactions only. Keys are regenerated on reset.')
tabs=st.tabs(['Action simulator','Attack scenarios','Evidence audit','Research experiment'])
with tabs[0]:
 a,b=st.columns(2)
 with a:
    kind=st.selectbox('Action type',['Agent payment','Invoice approval','Cloud change'])
    target=st.text_input('Beneficiary / resource','supplier-001'); amount=st.number_input('Amount / cost units',min_value=1,value=1000)
    limit=st.number_input('Plan cumulative limit',min_value=1,value=5000); steps=st.number_input('Maximum plan steps',min_value=1,value=3); ttl=st.slider('Authorization lifetime (seconds)',5,300,120)
    if st.button('Authorize action',type='primary'):
        st.session_state.approval=authorize(dict(type=kind,target=target,amount=amount),limit,steps,ttl)
    mode=st.radio('Execution-time freshness',['Fresh read','Cached heartbeat']); S=st.slider('Staleness bound S (seconds)',1,30,5); age=st.slider('Simulated cache age',0,40,0)
    tamper=st.checkbox('Modify amount after approval')
    if st.button('Execute through boundary'):
        r=st.session_state.get('approval')
        if r:
            action=dict(r['action']);
            if tamper: action['amount']+=1
            st.session_state.last=execute(r,action,mode,S,age)
        else: st.warning('Authorize an action first.')
 with b:
    st.subheader('Authorization record')
    r=st.session_state.get('approval')
    if r:
        st.info(r['decision']); st.code(r['action_digest']); st.caption('ML-DSA-65 signature (hex, abbreviated)'); st.code(r['signature'][:100]+'…')
    if 'last' in st.session_state:
        st.subheader('Boundary receipt'); rr=st.session_state.last
        if rr['result'].startswith('Committed'): st.success(rr['result'])
        else: st.error(rr['result'])
        st.write('Evidence:',rr['evidence_class'])
with tabs[1]:
 scenario=st.selectbox('Select attack',['Replay','Amount substitution','Revoke after approval','Authority partition','Stale cached epoch','Excessive budget'])
 if st.button('Run scenario'):
    if scenario in ('Replay','Amount substitution'):
        if not st.session_state.get('approval'): st.warning('Create an approval in Action simulator first.')
        else:
            r=st.session_state.approval; act=dict(r['action'])
            if scenario=='Amount substitution': act['amount']+=1
            elif r['nonce'] not in l['used']: execute(r,act,'Fresh read',5)
            st.write(execute(r,act,'Fresh read',5)['result'])
    else:
        l['active']=True; l['available']=True; l['cache']=None; l['epoch']+=1
        r=authorize(dict(type='Agent payment',target='supplier-001',amount=100),l['total']+500, l['steps']+2,120)
        if scenario in ('Revoke after approval','Stale cached epoch'):
            if scenario=='Stale cached epoch': l['cache']=statement(secrets.token_hex(16))
            l['active']=False; l['epoch']+=1
        if scenario=='Authority partition': l['available']=False
        act=dict(r['action']);
        if scenario=='Excessive budget': act['amount']=1000
        st.write(execute(r,act,'Cached heartbeat' if scenario=='Stale cached epoch' else 'Fresh read',5,10 if scenario=='Stale cached epoch' else 0)['result'])
    st.caption('Each scenario uses synthetic data; authority may be reset for the scenario.')
with tabs[2]:
 a,b=st.columns(2)
 if a.button('Verify signatures, chain and checkpoints'):
    st.success('Integrity verified') if audit() else st.error('Integrity violation detected')
 if b.button('Create signed local Merkle checkpoint'): checkpoint(); st.rerun()
 if st.button('Simulate evidence tampering') and l['records']:
    l['records'][0]['decision']='Altered'; st.rerun()
 st.write('Authorization records',len(l['records']),'| Receipts',len(l['receipts']),'| Checkpoints',len(l['checkpoints']))
 if l['records']:
    st.json(l['records'][-1],expanded=False)
 if l['checkpoints']: st.json(l['checkpoints'][-1],expanded=False)
 st.download_button('Export evidence JSON',json.dumps(dict(records=l['records'],receipts=l['receipts'],checkpoints=l['checkpoints']),indent=2),file_name='evidence.json')
 st.caption('Checkpoint is signed locally by the boundary key; no independent witness or external timestamp is implemented.')
with tabs[3]:
 st.subheader('Revocation timing: deterministic synthetic model')
 st.caption('Illustrative timing model, not the full 1,000-trial experiment specified in the paper. Time is relative to approval.')
 rev=st.slider('Revocation arrival at authority (seconds)',0.0,20.0,2.0); commit=st.slider('Attempted commit (seconds)',0.0,30.0,4.0); S2=st.selectbox('Heartbeat staleness bound',[1,5,30]); ttl2=st.number_input('Approval expiry (seconds)',value=10.0,min_value=0.0)
 B0=True; B1=commit<=ttl2; D=commit<rev; cached=math.floor(commit/S2)*S2<rev
 st.table({'Configuration':['B0: signature only','B1: signature + expiry','D: fresh read','D: cached heartbeat'],'Would accept':[B0,B1,D,cached]})
 if commit>=rev and cached: st.warning('Cached mode accepts after revocation: bounded staleness does not mean instantaneous revocation.')
 st.caption('Assumes instantaneous authority propagation after the selected revocation time, zero network delay and a heartbeat every S seconds.')
