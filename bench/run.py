#!/usr/bin/env python3
"""Loopback benchmark: observer vs stock servers doing the same job.

    python3 bench/run.py [--seconds 5] [--only NAME,...] [--json out.json]

Client and servers share the machine, so absolute numbers are a floor, not a
capacity figure. The CPU-per-request column is the one that transfers.
Set OPENCANARY_VENV to a venv with `pip install opencanary` to include it.
"""
import argparse, json, os, pathlib, socket, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
B = ROOT / "bench"
LOADGEN = B / "loadgen/target/release/loadgen"
TICK = os.sysconf("SC_CLK_TCK")

# name, mode, client threads, idle held connections
SCENARIOS = [
    ("http c=16", "http", 16, 0),
    ("http c=128", "http", 128, 0),
    ("http c=512", "http", 512, 0),
    ("tcp c=128", "tcp", 128, 0),
    ("http c=64 + 1000 idle", "http", 64, 1000),
    ("http c=64 + 8000 idle", "http", 64, 8000),
]

def servers(tmp):
    def observer(p):
        # Default settings except the per-source record limit, which would otherwise
        # suppress nearly every record when all load comes from 127.0.0.1.
        d = pathlib.Path(tmp) / f"observer{p}"; d.mkdir()
        if os.geteuid() == 0:  # the observer drops root and must still own its journal directory
            os.chmod(tmp, 0o755); os.chown(d, 65534, 65534)
        (d / "observer.conf").write_text(f"listen = 127.0.0.1:{p} http\njournal = {d}/events.log\nrate_limit_per_minute = 0\n")
        return [str(ROOT / "target/release/observer"), "--config", str(d / "observer.conf")]
    s = {
        "observer": observer,
        "rust std threads": lambda p: [str(B / "baselines/rust_threads/target/release/rust_threads"), f"127.0.0.1:{p}", f"{tmp}/rt.log"],
        "go net/http": lambda p: [str(B / "baselines/go_nethttp/baseline-go"), f"127.0.0.1:{p}", f"{tmp}/go.log"],
        "python asyncio": lambda p: [sys.executable, str(B / "baselines/asyncio_server.py"), f"127.0.0.1:{p}", f"{tmp}/aio.log"],
    }
    venv = os.environ.get("OPENCANARY_VENV")
    if venv:
        def canary(p):
            d = pathlib.Path(tmp) / f"oc{p}"; d.mkdir(exist_ok=True)
            (d / "opencanary.conf").write_text(json.dumps({
                "device.node_id": "bench", "ip.ignorelist": [], "git.enabled": False, "ftp.enabled": False,
                "ssh.enabled": False, "http.enabled": True, "http.port": p, "http.banner": "Apache/2.2.22 (Ubuntu)",
                "http.skin": "basicLogin", "portscan.enabled": False,
                "logger": {"class": "PyLogger", "kwargs": {"formatters": {"plain": {"format": "%(message)s"}},
                    "handlers": {"file": {"class": "logging.FileHandler", "filename": str(d / "oc.log")}}}}}))
            return {"argv": [f"{venv}/bin/twistd", "-n", "--pidfile", str(d / "t.pid"), "-l", os.devnull, "-y", f"{venv}/bin/opencanary.tac"], "cwd": str(d)}
        s["opencanary 0.9 (http)"] = canary
    return s

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def cpu_seconds(pid):
    f = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / TICK

def peak_rss_kb(pid):
    for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmHWM"): return int(line.split()[1])
    return 0

def run(name, make, scenario, seconds):
    label, mode, threads, hold = scenario
    port = free_port(); spec = make(port)
    argv, cwd = (spec["argv"], spec["cwd"]) if isinstance(spec, dict) else (spec, None)
    proc = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if proc.poll() is not None: raise RuntimeError(f"{name} exited")
            try: socket.create_connection(("127.0.0.1", port), .2).close(); break
            except OSError: time.sleep(.1)
        else: raise RuntimeError(f"{name} not ready")
        time.sleep(.2)
        c0 = cpu_seconds(proc.pid)
        out = subprocess.run([str(LOADGEN), f"127.0.0.1:{port}", mode, str(threads), str(seconds), str(hold)],
                             capture_output=True, text=True, check=True).stdout
        r = json.loads(out); cpu = cpu_seconds(proc.pid) - c0
        r.update(server=name, scenario=label, cpu_us_per_req=round(cpu * 1e6 / max(r["ok"], 1), 1), peak_rss_mb=round(peak_rss_kb(proc.pid) / 1024, 1))
        return r
    finally:
        proc.kill(); proc.wait()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=5)
    ap.add_argument("--only"); ap.add_argument("--json")
    a = ap.parse_args()
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        table = servers(tmp)
        names = a.only.split(",") if a.only else list(table)
        for sc in SCENARIOS:
            print(f"\n### {sc[0]}\n\n| server | req/s | p50 ms | p99 ms | max ms | errors | server CPU µs/req | peak RSS MB |\n|---|--:|--:|--:|--:|--:|--:|--:|")
            for n in names:
                r = run(n, table[n], sc, a.seconds); results.append(r)
                if not r["ok"]:
                    print(f"| {n} | n/a (no request completed) | | | | {r['errors']} | | |", flush=True); continue
                print(f"| {n} | {r['rps']:,.0f} | {r['p50_us']/1000:.2f} | {r['p99_us']/1000:.1f} | {r['max_us']/1000:.0f} | {r['errors']} | {r['cpu_us_per_req']} | {r['peak_rss_mb']} |", flush=True)
    if a.json: pathlib.Path(a.json).write_text(json.dumps(results, indent=1))

if __name__ == "__main__":
    main()
