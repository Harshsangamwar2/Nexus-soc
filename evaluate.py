"""Reproducible detection evaluation: python evaluate.py"""
from app import detect
fail={"EventID":4625,"src_ip":"203.0.113.9","host":"A"}
ps=lambda c:{"EventID":1,"host":"A","CommandLine":c}
S={"brute_force":[(fail,1)]*6,"few_typos":[(fail,0)]*3,"encoded_powershell":[(ps("powershell -enc AAAA"),1)],
"short_flag_powershell":[(ps("powershell -e AAAA"),1)],"credential_dump":[(ps("mimikatz.exe sekurlsa::logonpasswords"),1)],
"new_account":[({"EventID":4720,"host":"A"},1)],"benign":[(ps("notepad.exe"),0),({"EventID":4624,"host":"A"},0)]}
def run():
    TP=FP=FN=0
    for name,s in S.items():
        hit={i for a in detect([{**e,"id":n} for n,(e,_) in enumerate(s)]) for i in a["event_ids"]}
        bad={n for n,(_,l) in enumerate(s) if l}
        tp,fp,fn=len(hit&bad),len(hit-bad),len(bad-hit); TP+=tp;FP+=fp;FN+=fn
        print(f"{name:24} tp={tp} fp={fp} missed={fn}")
    p=TP/(TP+FP);r=TP/(TP+FN); print(f"precision={p:.2f} recall={r:.2f} f1={2*p*r/(p+r):.2f}")
if __name__=="__main__": run()
