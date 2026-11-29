# E2E for --stdio against a mock BookStack (no real instance, synthetic data).
# Usage: python scripts/tests/e2e-stdio-mock.py path/to/bsmcp-server
# Checks: valid/invalid token, two users isolated, no backend call without credentials,
# hidden tools refused, secrets absent from stdout/stderr.
import json, subprocess, threading, http.server, sys, os, time
USERS = {"idA:secA": ["BookA-private"], "idB:secB": ["BookB-private"]}
SEEN = []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        auth = self.headers.get("Authorization","")
        SEEN.append((self.path, auth))
        tok = auth.removeprefix("Token ")
        if tok not in USERS:
            self.send_response(401); self.send_header("Content-Type","application/json"); self.end_headers()
            self.wfile.write(b'{"error":{"code":401,"message":"The credentials provided were incorrect."}}'); return
        p = self.path.split("?")[0]
        data = [{"id":i+1,"name":n,"slug":n.lower()} for i,n in enumerate(USERS[tok])] if p=="/api/books" else []
        body = json.dumps({"data":data,"total":len(data)}).encode()
        self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(body)
srv = http.server.ThreadingHTTPServer(("127.0.0.1",0),H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever,daemon=True).start()

BIN = os.environ.get("BSMCP_BIN") or sys.argv[1]
def run(tid, sec, name="list_books"):
    env = {k:v for k,v in os.environ.items() if not k.startswith("BSMCP_")}
    env["BSMCP_BOOKSTACK_URL"]=f"http://127.0.0.1:{port}"
    if tid: env["BSMCP_BOOKSTACK_TOKEN_ID"]=tid; env["BSMCP_BOOKSTACK_TOKEN_SECRET"]=sec
    inp = "\n".join(json.dumps(m) for m in [
      {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}},
      {"jsonrpc":"2.0","method":"notifications/initialized"},
      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":{}}}])+"\n"
    p = subprocess.run([BIN,"--stdio"],input=inp.encode(),capture_output=True,env=env,timeout=60)
    lines=[json.loads(l) for l in p.stdout.decode().splitlines()]
    return p.returncode, lines, p.stdout.decode(), p.stderr.decode()
fails=[]
def check(c,msg):
    print(("PASS " if c else "FAIL ")+msg); 
    if not c: fails.append(msg)

rc,l,out,err = run("idA","secA"); txtA = json.dumps(l[-1])
check(rc==0 and "BookA-private" in txtA and "BookB-private" not in txtA, "user A sees only A's data")
rc,l,out,err = run("idB","secB"); txtB = json.dumps(l[-1])
check("BookB-private" in txtB and "BookA-private" not in txtB, "user B sees only B's data (no cross-session contamination)")
rc,l,out,err = run("idA","WRONG")
t=json.dumps(l[-1]); check(l[-1]["id"]==2 and ("error" in l[-1] or l[-1].get("result",{}).get("isError")) and "BookA" not in t, "invalid token rejected, no data returned")
rc,l,out,err = run(None,None)
check(l[-1]["result"]["isError"] is True, "no credentials -> refused")
n_before=len(SEEN); run(None,None); check(not [s for s in SEEN[n_before:] if "api/books" in s[0]], "no content API call made without credentials")
rc,l,out,err = run("idA","secA","directory"); check("STDIO" in json.dumps(l[-1]), "hidden tool 'directory' refused")
rc,l,out,err = run("idA","secA","prepare_upload"); check("STDIO" in json.dumps(l[-1]), "hidden tool 'prepare_upload' refused")
rc,l,out,err = run("idA","secA","semantic_search"); check(l[-1]["result"].get("isError") or "error" in l[-1], "semantic_search unavailable")
# secrets never leak to stdout/stderr
for tid,sec in [("idA","secA"),("idA","WRONG")]:
    rc,l,out,err = run(tid,sec); check(sec not in out and sec not in err, f"secret '{sec}' absent from stdout+stderr")
# every request used the right per-user token
check(all(a in ("Token idA:secA","Token idB:secB","Token idA:WRONG") for _,a in SEEN), "backend only saw the configured tokens")
print("FAILED:",fails if fails else "none"); sys.exit(1 if fails else 0)
