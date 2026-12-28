import os,tempfile
os.environ["SQLITE_PATH"]=tempfile.mktemp(); os.environ.pop("DATABASE_URL",None); os.environ.pop("ANTHROPIC_API_KEY",None)
from fastapi.testclient import TestClient
from app import app
c=TestClient(app)
def test_flow():
    assert c.get("/").status_code==200
    assert c.post("/api/upload",files={"file":("s",open("sample.log","rb"))}).json()=={"events":9,"alerts":2}
    a=c.get("/api/alerts").json(); assert {x["technique"] for x in a}=={"T1110","T1059.001"}
    i=c.post(f"/api/alerts/{a[0]['id']}/investigate").json()["id"]
    rep=c.get("/api/incidents").json()[0]["report"]; assert len(rep["evidence"])==6 and len(rep["correlated_alerts"])==2
    assert c.post(f"/api/incidents/{i}/status?status=resolved").json()["status"]=="resolved"
    assert c.post(f"/api/incidents/{i}/decision?decision=approved&analyst=h").status_code==200
    assert c.post(f"/api/incidents/{i}/decision?decision=rejected&analyst=h").status_code==409
    assert "AI is off" in c.post(f"/api/alerts/{a[0]['id']}/chat",json={"question":"why"}).json()["answer"]
    assert c.get("/api/audit").json()
    assert c.get("/api/evaluate").json()["f1"]==1
    assert c.post("/api/upload",files={"file":("s",b"[broken")}).status_code==400
    assert c.post("/api/rules",json={"title":"x"}).status_code==400
    rp=c.get("/api/report"); assert "attachment" in rp.headers["content-disposition"] and "T1110" in rp.text

def test_agent_uses_tools(monkeypatch):
    import app as m
    replies=[[{"type":"tool_use","id":"t","name":"search_events","input":{"query":"admin"}}],[{"type":"text","text":"done"}]]
    class R:
        def raise_for_status(self): pass
        def json(self): return {"content":replies.pop(0)}
    monkeypatch.setattr(m.httpx,"post",lambda *a,**k:R())
    assert m.agent("k",{})==("done",["search_events admin"])
