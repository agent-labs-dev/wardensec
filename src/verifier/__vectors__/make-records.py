# Run from the repository root: python3 src/verifier/__vectors__/make-records.py && npx biome format --write src/verifier/__vectors__
# Records vectors for src/verifier: canonical texts written with Python's json (sorted keys, no spaces), hashes with
# hashlib, seals from data/seal-words.json by the 10-bit rule: independent of the TypeScript under test.
import json, hashlib, copy, os
OUT='src/verifier/__vectors__/records'
words=json.load(open('src/authority/kernel/data/seal-words.json'))['words']
def c14n(o): return json.dumps(o, sort_keys=True, separators=(',',':'), ensure_ascii=False)
def h(tag, text): return hashlib.sha256(tag + b'\0' + text.encode()).hexdigest() if tag else hashlib.sha256(text.encode()).hexdigest()
def seal(hx):
    bits=''.join(format(int(c,16),'04b') for c in hx)
    return [words[int(bits[i*10:i*10+10],2)] for i in range(6)]
target={"cloud":"aws","account":"444455556666","region":"global","type":"iam.role","arn":"arn:aws:iam::444455556666:role/ci-deployer","unique_id":"AROAEXAMPLEROLEID0001"}
evidence={"kind":"finding","run_id":"01J9ZK3Q8V5W2X7Y4N6M0P1R2S","chain_hash":"1"*64,"checkpoint":"rules","finding_id":"f/3Fq9xYz2Ab","rule_id":"V-017","title":"Role assumed from an unknown network","fingerprint":"2"*64,"subjects":["arn:aws:iam::444455556666:role/ci-deployer"],"citations":[{"ref":"e/3Fq9xYz2AbCd","ahash":"3"*64}],"trail_events":[{"account":"444455556666","region":"eu-central-1","event_id":"6f1c2a9e-1b2c-4d3e-8f9a-0b1c2d3e4f50"}]}
plan={"v":1,"plan_id":"01J9ZK4A1B2C3D4E5F6G7H8J9K","request_sha256":"4"*64,"at":"2026-10-09T12:00:30Z","verifier_build":"5"*64,"intent":"apply","evidence_check":"held","class":"standard","quorum":1,"terminal_required":False,
 "items":[{"action":"aws.iam.role.quarantine","target":target,"time_box_s":3600,
   "binding":{"target_identity":"AROAEXAMPLEROLEID0001","forward":[{"i":0,"op":"attach_role_policy","account":"444455556666","region":"global","resource_arn":"arn:aws:iam::444455556666:role/ci-deployer","params":{"PolicyArn":"arn:aws:iam::444455556666:policy/wardensec-defend-denyall"}}],"inverse_rule":"detach_denyall","class_inputs_sha256":"6"*64},
   "info":{"prior":{"attached":3},"inverse_preview":[{"i":0,"op":"detach_role_policy","params":{}}],"blast":{"sessions_24h":4,"instances_using_role":0},"caveats":["existing_connections_persist","sessions_outlive_box"]},
   "effective":"complete"}]}
act={"v":1,"ctx":"wardensec.defend.v1","kind":"defend.act","instance_id":"prod","hub_account_id":"111122223333","created":"2026-10-09T12:01:00Z","not_after":"2026-10-09T12:15:00Z","nonce":"AAECAwQFBgcICQoLDA0ODw","note":"Contain the role named by finding V-017.","intent":"apply","drill":False,"plan":plan,"evidence":evidence,"class":"standard"}
sig={"kind":"webauthn","credential_id":"q"*21+"g","authenticator_data":"A"*50,"client_data_json":"e"*60,"signature":"M"*96}
cancel={"v":1,"ctx":"wardensec.defend.v1","kind":"defend.cancel","instance_id":"prod","hub_account_id":"111122223333","created":"2026-10-09T12:05:00Z","not_after":"2026-10-09T12:20:00Z","nonce":"EBESExQVFhcYGRobHB0eHw","note":"Not the act I meant.","act_hash":None}
confirm={"v":1,"kind":"defend.confirm","hub_account":"111122223333","instance":"prod","act_hash":None,"words":None,"not_after":"2026-10-09T12:15:00Z"}
authority={"v":1,"ctx":"wardensec.authority.v2","kind":"defend.enable","instance_id":"prod","hub_account_id":"111122223333","created":"2026-10-09T12:01:00Z","note":"Contain the role named by finding V-017."}
vecs=[]
def add(name, record, obj, tag, ok=True, path=None, text=None):
    t = text if text is not None else c14n(obj)
    e={"ok":ok}
    if ok:
        e["hash"]=h(tag,t)
        e["seal"]=seal(e["hash"])
        e["authority_challenge_hash"]=h(None,t)
    else: e["path"]=path
    vecs.append({"name":name,"record":record,"text":t,"expect":e})
add("act: a standard quarantine, one webauthn signature","act_request",{"body":act,"sigs":[sig]},b"WDD1")
# the hash vectors name the body's hash, not the request's: fix below
vecs[-1]["expect"]["hash"]=h(b"WDD1",c14n(act)); vecs[-1]["expect"]["seal"]=seal(vecs[-1]["expect"]["hash"]); vecs[-1]["expect"]["authority_challenge_hash"]=h(None,c14n(act))
ah=vecs[-1]["expect"]["hash"]
k=copy.deepcopy(act); k["act_ref"]="7"*64; k["intent"]="renew"; k["plan"]["intent"]="renew"
add("act: a renewal names the act it renews","act_request",{"body":k,"sigs":[sig]},b"WDD1"); vecs[-1]["expect"]["hash"]=h(b"WDD1",c14n(k)); vecs[-1]["expect"]["seal"]=seal(vecs[-1]["expect"]["hash"]); vecs[-1]["expect"]["authority_challenge_hash"]=h(None,c14n(k))
cn=dict(cancel, act_hash=ah); add("cancel: names the held act","cancel",cn,b"WDD1")
cf=dict(confirm, act_hash=ah, words=seal(ah)[:4]); add("confirm: four words for the act","confirm",cf,b"WDDC")
def bad(name, mut, path, record="act_request"):
    a=copy.deepcopy({"body":act,"sigs":[sig]}); mut(a); add(name,record,a,None,ok=False,path=path)
bad("refused: an unknown field (proposed_by_model)", lambda a: a["body"].__setitem__("proposed_by_model",True), "request.body.proposed_by_model")
bad("refused: the authority ctx", lambda a: a["body"].__setitem__("ctx","wardensec.authority.v2"), "request.body.ctx")
bad("refused: a cancel's kind inside an act", lambda a: a["body"].__setitem__("kind","defend.cancel"), "request.body.kind")
bad("refused: a standard act boxed past 15 minutes", lambda a: a["body"].__setitem__("not_after","2026-10-09T12:16:01Z"), "request.body.not_after")
bad("refused: a time with an offset", lambda a: a["body"].__setitem__("created","2026-10-09T12:01:00+00:00"), "request.body.created")
bad("refused: a bidi control in the note", lambda a: a["body"].__setitem__("note","Contain ‮role"), "request.body.note")
bad("refused: an ARN with a comma", lambda a: a["body"]["plan"]["items"][0]["target"].__setitem__("arn","arn:aws:iam::444455556666:role/a,b"), "request.body.plan.items[0].target.arn")
bad("refused: a role pinned by a user's unique id", lambda a: a["body"]["plan"]["items"][0]["target"].__setitem__("unique_id","AIDAEXAMPLEUSERID0001"), "request.body.plan.items[0].target.unique_id")
bad("refused: a target in another account than its ARN", lambda a: a["body"]["plan"]["items"][0]["target"].__setitem__("account","999988887777"), "request.body.plan.items[0].target.arn")
bad("refused: a caveat outside the closed list", lambda a: a["body"]["plan"]["items"][0]["info"]["caveats"].append("trust_me"), "request.body.plan.items[0].info.caveats[2]")
bad("refused: a short nonce", lambda a: a["body"].__setitem__("nonce","AAECAwQFBgcICQoLDA0O"), "request.body.nonce")
bad("refused: an apply naming an act", lambda a: a["body"].__setitem__("act_ref","7"*64), "request.body.act_ref")
bad("refused: two signatures by one credential", lambda a: a["sigs"].append(dict(sig)), "request.sigs")
bad("refused: no signature", lambda a: a.__setitem__("sigs",[]), "request.sigs")
add("refused: a request that is not its own canonical form","act_request",None,None,ok=False,path="request",text=c14n({"body":act,"sigs":[sig]}).replace('{"body"','{ "body"',1))
add("authority record: parsed as an act, refused at ctx","authority_as_act",{"body":authority,"sigs":[sig]},None,ok=False,path="request.body.ctx")
# A citation is exactly what a run writes (e/<12 base58> or t/<CloudTrail eventID>); a made-up e_<hex> is refused.
t=copy.deepcopy(act); t["evidence"]["citations"]=[{"ref":"t/6f1c2a9e-1b2c-4d3e-8f9a-0b1c2d3e4f50","ahash":"3"*64}]
add("act: a citation by its CloudTrail event id","act_request",{"body":t,"sigs":[sig]},b"WDD1"); vecs[-1]["expect"]["hash"]=h(b"WDD1",c14n(t)); vecs[-1]["expect"]["seal"]=seal(vecs[-1]["expect"]["hash"]); vecs[-1]["expect"]["authority_challenge_hash"]=h(None,c14n(t))
bad("refused: a citation no run writes", lambda a: a["body"]["evidence"]["citations"][0].__setitem__("ref","e_0123456789abcdef"), "request.body.evidence.citations[0].ref")
os.makedirs(OUT, exist_ok=True)
for f in os.listdir(OUT): os.remove(os.path.join(OUT,f))
for i,v in enumerate(vecs):
    open(os.path.join(OUT,f"{i:02d}.json"),'w').write(json.dumps(v, indent=2, ensure_ascii=False)+"\n")
print(len(vecs), ah, seal(ah))
