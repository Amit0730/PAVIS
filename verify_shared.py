import shared_qwen as q
from pavis_core import quick_check

if __name__=='__main__':
    started=[]
    start=q.start_server
    def launch():
        started.append(start())
        return started[-1]
    q.start_server=launch
    try:
        print(q.ensure(),[p.pid for p in started],flush=True)
        report=quick_check()
        print(q.scan_advice(report))
        assert len(started)<=1
    finally:
        for server in started:
            if server.poll() is None:
                server.terminate()
                server.wait(15)
