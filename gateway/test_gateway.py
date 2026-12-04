#!/usr/bin/env python3
"""Local end-to-end test for az1_gateway.py.

Spins up, on 127.0.0.1:
  - a tiny HTTP server on 18080
  - forwarder fw1 on 29001, forwarder fw2 on 29002
  - gateway on 15971 with upstreams [fw1, fw2]
Then curls through the gateway with different -session- suffixes and
checks the forwarder logs to prove deterministic split routing.
"""
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
GW = os.path.join(HERE, "az1_gateway.py")
PY = sys.executable

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


def write(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def start(args, logpath):
    log = open(logpath, "w", encoding="utf-8")
    proc = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
    return proc, log


def curl_socks(user, url, timeout=10, socks_flag="--socks5"):
    # clear proxy env vars: no_proxy lists 127.0.0.1, which makes curl
    # bypass --socks5 and connect directly
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy",
                                "no_proxy")}
    cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
           "--max-time", str(timeout), socks_flag,
           f"{user}@127.0.0.1:15971", url]
    out = subprocess.run(cmd, capture_output=True, text=True,
                         timeout=timeout + 5, env=env)
    return out.stdout.strip(), out.returncode


def log_hits(path, needle):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().count(needle)
    except FileNotFoundError:
        return 0


def main():
    os.chdir(HERE)
    write("test-fw1.json", {"listen": {"host": "127.0.0.1", "port": 29001},
                            "upstreams": [], "users": {"fw1": "pw1"}})
    write("test-fw2.json", {"listen": {"host": "127.0.0.1", "port": 29002},
                            "upstreams": [], "users": {"fw2": "pw2"}})
    write("test-gw.json", {
        "listen": {"host": "127.0.0.1", "port": 15971},
        "users": {"az1gw": "testpass"},
        "upstreams": [
            {"name": "fw1", "host": "127.0.0.1", "port": 29001,
             "user": "fw1", "pass": "pw1"},
            {"name": "fw2", "host": "127.0.0.1", "port": 29002,
             "user": "fw2", "pass": "pw2"},
        ]})
    procs = []
    try:
        http_proc, http_log = start(
            [PY, "-m", "http.server", "18080", "--bind", "127.0.0.1"],
            "test-http.log")
        procs.append((http_proc, http_log))
        fw1, fw1_log = start([PY, GW, "forwarder", "--config", "test-fw1.json"],
                             "test-fw1.log")
        procs.append((fw1, fw1_log))
        fw2, fw2_log = start([PY, GW, "forwarder", "--config", "test-fw2.json"],
                             "test-fw2.log")
        procs.append((fw2, fw2_log))
        gw, gw_log = start([PY, GW, "gateway", "--config", "test-gw.json"],
                           "test-gw.log")
        procs.append((gw, gw_log))
        time.sleep(2)

        # pick two suffixes that hash to different upstreams
        def idx(suffix):
            d = hashlib.sha256(suffix.encode()).digest()
            return int.from_bytes(d[:8], "big") % 2
        s_a, s_b = None, None
        for i in range(1, 50):
            suf = f"{i:04d}"
            if idx(suf) == 0 and s_a is None:
                s_a = suf
            if idx(suf) == 1 and s_b is None:
                s_b = suf
            if s_a and s_b:
                break
        print(f"session suffixes: A={s_a} -> fw1, B={s_b} -> fw2")

        # 1. session A twice -> both land on fw1, HTTP 200
        code, _ = curl_socks(f"az1gw-session-{s_a}:testpass",
                             "http://127.0.0.1:18080/")
        code2, _ = curl_socks(f"az1gw-session-{s_a}:testpass",
                              "http://127.0.0.1:18080/")
        time.sleep(0.5)
        check("session A -> fw1 twice, HTTP 200",
              code == "200" and code2 == "200" and
              log_hits("test-fw1.log", "OK peer=") == 2 and
              log_hits("test-fw2.log", "OK peer=") == 0,
              f"codes={code},{code2} fw1={log_hits('test-fw1.log', 'OK peer=')} "
              f"fw2={log_hits('test-fw2.log', 'OK peer=')}")

        # 2. session B once -> lands on fw2
        code, _ = curl_socks(f"az1gw-session-{s_b}:testpass",
                             "http://127.0.0.1:18080/")
        time.sleep(0.5)
        check("session B -> fw2, HTTP 200",
              code == "200" and log_hits("test-fw2.log", "OK peer=") == 1,
              f"code={code} fw2={log_hits('test-fw2.log', 'OK peer=')}")

        # 3. domain target works (SOCKS5 domain address type, like a browser:
        #    --socks5-hostname passes the hostname to the proxy unresolved)
        code, _ = curl_socks(f"az1gw-session-{s_a}:testpass",
                             "http://localhost:18080/",
                             socks_flag="--socks5-hostname")
        check("domain target (localhost) via gateway",
              code == "200", f"code={code}")

        # 4. no suffix -> upstream 0 (fw1)
        before = log_hits("test-fw1.log", "OK peer=")
        code, _ = curl_socks("az1gw:testpass", "http://127.0.0.1:18080/")
        time.sleep(0.5)
        check("no suffix -> fw1 (upstream 0)",
              code == "200" and log_hits("test-fw1.log", "OK peer=") == before + 1,
              f"code={code}")

        # 5. wrong password -> rejected
        code, rc = curl_socks("az1gw-session-{s_a}:wrongpass".format(s_a=s_a),
                              "http://127.0.0.1:18080/")
        check("wrong password rejected", code != "200" and rc != 0,
              f"code={code} rc={rc}")

        # 6. upstream down -> fast SOCKS error, no hang
        fw2.terminate()
        fw2.wait(timeout=5)
        t0 = time.time()
        code, rc = curl_socks(f"az1gw-session-{s_b}:testpass",
                              "http://127.0.0.1:18080/", timeout=10)
        dt = time.time() - t0
        check("dead upstream fails fast (no hang)",
              code != "200" and dt < 8, f"code={code} dt={dt:.1f}s")
    finally:
        for proc, log in procs:
            try:
                proc.terminate()
            except Exception:
                pass
        time.sleep(0.5)
        for proc, log in procs:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                log.close()
            except Exception:
                pass
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
