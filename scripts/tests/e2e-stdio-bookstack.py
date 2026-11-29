# E2E for --stdio against a REAL BookStack test instance (docker container bsmcp-acl-bookstack,
# synthetic ACL data: Reader-A sees private-a, Reader-B sees private-b; page ids 8 and 11).
# Needs TOKENS_FILE with lines "A <token_id> <secret>" and "B <token_id> <secret>" (API tokens of
# Reader-A / Reader-B; create temporary ones with artisan tinker, delete after).
# Usage: BSMCP_BIN=target/debug/bsmcp-server.exe TOKENS_FILE=tokens.txt python scripts/tests/e2e-stdio-bookstack.py
import json, subprocess, os, sys, concurrent.futures as cf
BIN=os.environ.get("BSMCP_BIN") or sys.argv[1]
URL=os.environ.get("BOOKSTACK_URL","http://127.0.0.1:16875")
tok={l.split()[0]:l.split()[1:] for l in open(os.environ.get("TOKENS_FILE","tokens.txt"))}
def session(creds, calls):
    env={k:v for k,v in os.environ.items() if not k.startswith("BSMCP_")}
    env["BSMCP_BOOKSTACK_URL"]=URL
    if creds: env["BSMCP_BOOKSTACK_TOKEN_ID"],env["BSMCP_BOOKSTACK_TOKEN_SECRET"]=creds
    msgs=[{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25"}},
          {"jsonrpc":"2.0","method":"notifications/initialized"}]
    for i,(n,a) in enumerate(calls,1): msgs.append({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":n,"arguments":a}})
    p=subprocess.run([BIN,"--stdio"],input=("\n".join(map(json.dumps,msgs))+"\n").encode(),capture_output=True,env=env,timeout=120)
    out=[json.loads(l) for l in p.stdout.decode().splitlines()]
    return p.returncode,{o["id"]:o for o in out},p.stdout.decode()+p.stderr.decode()
def txt(o): 
    r=o.get("result",{}); return " ".join(c.get("text","") for c in r.get("content",[])) if r else json.dumps(o)
fails=[]
def check(c,m):
    print(("PASS " if c else "FAIL ")+m)
    if not c: fails.append(m)
A,B=tuple(tok["A"]),tuple(tok["B"])
pages={}
calls=[("list_books",{}),("search_content",{"query":"private"}),("list_pages",{"count":200})]
def run(c): return session(c,calls)
with cf.ThreadPoolExecutor(2) as ex: (rcA,rA,eA),(rcB,rB,eB)=ex.map(run,[A,B])   # concurrent sessions
check(rcA==0 and rcB==0,"both sessions exit 0 on EOF")
check("private-a" in txt(rA[1]) and "private-b" not in txt(rA[1]),"A list_books: sees private-a only")
check("private-b" in txt(rB[1]) and "private-a" not in txt(rB[1]),"B list_books: sees private-b only")
check("private-b" not in txt(rA[2]) and "private-b" not in txt(rA[3]),"A search/list_pages: no private-b leak")
check("private-a" not in txt(rB[2]) and "private-a" not in txt(rB[3]),"B search/list_pages: no private-a leak")
# direct access by id to the other user's private page
def pid(r,name):
    for o in json.loads(txt(r[3])).get("data",[]) if txt(r[3]).startswith("{") else []:
        if name in o["name"]: return o["id"]
pidA,pidB=8,11  # ids from the test DB entities table (page private-a / private-b)
print("page ids:",pidA,pidB)
rc,r,_=session(A,[("get_page",{"page_id":pidB}),("get_page",{"page_id":pidA}),("export_page",{"page_id":pidB,"format":"markdown"})])
check("private-b" not in txt(r[1]) and "Missing" not in txt(r[1]) and r[1].get("result",{}).get("isError"),"A get_page(B's private page) denied")
print("   A->B page ->",txt(r[1])[:140].replace(chr(10)," ")); print("   own page ->",txt(r[2])[:160].replace(chr(10)," ")); print("   B page   ->",txt(r[1])[:160].replace(chr(10)," "))
check("private-a" in txt(r[2]),"A get_page(own private page) ok")
check("private-b" not in txt(r[3]) and "Missing" not in txt(r[3]) and r[3].get("result",{}).get("isError"),"A export_page(B's page) denied")
rc,r,_=session(A,[("update_page",{"page_id":pidA,"name":"hacked"}),("create_book",{"name":"stdio-e2e-should-fail"}),("delete_page",{"page_id":pidA})])
check(all(r[i].get("result",{}).get("isError") and "Missing" not in txt(r[i]) for i in (1,2,3)),"reader write/delete attempts all rejected by BookStack")
rc,r,out=session(("e2eAidBAD","nope"),[("list_books",{})])
check(r[1].get("result",{}).get("isError") and "private" not in txt(r[1]),"invalid token: error, no data")
rc,r,out=session(None,[("list_books",{})])
check(r[1].get("result",{}).get("isError") and "Not configured" in txt(r[1]),"no credentials: refused")
rc,r,out=session(A,[("list_books",{})]); check(A[1] not in out,"secret not in stdout/stderr (real run)")
print("FAILED:",fails or "none"); sys.exit(1 if fails else 0)
