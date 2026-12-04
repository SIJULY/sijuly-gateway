#!/usr/bin/env python3
"""az1-gateway: SOCKS5 gateway / forwarder for AZ1 one-IP-per-account.

Modes:
  gateway   - SOCKS5 server with username/password auth. It parses the
              '-session-xxxx' suffix from the client username and routes
              the connection to one upstream SOCKS5 deterministically
              (sha256(suffix) % len(upstreams)). The same suffix always
              lands on the same upstream, so one AZ1 account keeps one
              exit IP for the whole run. No failover: a dead upstream
              fails fast instead of silently moving the session to
              another exit IP mid-run.
  forwarder - plain SOCKS5 server with auth that connects directly to
              the target. Used to expose a machine that has no SOCKS5
              port (e.g. a Hysteria2-only box) as a SOCKS5 upstream.

Config (JSON):
  {
    "listen": {"host": "0.0.0.0", "port": 15971},
    "users": {"az1gw": "password"},
    "upstreams": [
      {"name": "london", "host": "127.0.0.1", "port": 58711,
       "user": null, "pass": null},
      {"name": "paris", "host": "141.253.101.97", "port": 15972,
       "user": "parisgw", "pass": "..."}
    ]
  }
Forwarder mode ignores "upstreams".

Stdlib only (asyncio). Run under systemd; logs go to stdout (journald).
Passwords are never written to the log.
"""

import argparse
import asyncio
import hashlib
import json
import os
import random
import signal
import sys
import time

SOCKS_VER = 0x05
AUTH_NONE = 0x00
AUTH_USERPASS = 0x02
AUTH_NO_ACCEPTABLE = 0xFF
CMD_CONNECT = 0x01
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCESS = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_HOST_UNREACHABLE = 0x04
REP_REFUSED = 0x05
REP_CMD_NOT_SUPPORTED = 0x07

CONNECT_TIMEOUT = 15

# Usage tracking for the panel's "rotate after one account finishes"
# feature: per-upstream active/total connections, last start/end and
# last session suffix. Written atomically to usage.json next to the
# config file; the panel reads it (never the other way round).
_usage = {}
_usage_file = [None]


def _save_usage():
    path = _usage_file[0]
    if not path:
        return
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(_usage, fh, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def _note_usage(name, suffix, start):
    if name in ("-", ""):
        return
    now = time.time()
    u = _usage.setdefault(name, {"active": 0, "total": 0, "last_start": 0,
                                 "last_end": 0, "last_suffix": ""})
    if start:
        u["active"] += 1
        u["total"] += 1
        u["last_start"] = now
        if suffix:
            u["last_suffix"] = suffix
    else:
        u["active"] = max(0, u["active"] - 1)
        u["last_end"] = now
    _save_usage()


def log(msg):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}", flush=True)


async def read_exact(reader, n, timeout=30):
    return await asyncio.wait_for(reader.readexactly(n), timeout)


class SocksError(Exception):
    def __init__(self, rep):
        super().__init__(f"socks error {rep}")
        self.rep = rep


async def socks5_handshake(reader, writer, users):
    """Server-side SOCKS5 greeting + optional username/password auth.

    Returns the authenticated username. Raises SocksError on failure.
    """
    head = await read_exact(reader, 2)
    if head[0] != SOCKS_VER:
        raise SocksError(REP_GENERAL_FAILURE)
    nmethods = head[1]
    methods = await read_exact(reader, nmethods)
    if users:
        if AUTH_USERPASS not in methods:
            writer.write(bytes([SOCKS_VER, AUTH_NO_ACCEPTABLE]))
            await writer.drain()
            raise SocksError(REP_NOT_ALLOWED)
        writer.write(bytes([SOCKS_VER, AUTH_USERPASS]))
        await writer.drain()
        # auth subnegotiation: VER(0x01) ULEN UNAME PLEN PASSWD
        ahead = await read_exact(reader, 2)
        if ahead[0] != 0x01:
            raise SocksError(REP_GENERAL_FAILURE)
        ulen = ahead[1]
        uname = (await read_exact(reader, ulen)).decode("utf-8", "replace")
        plen = (await read_exact(reader, 1))[0]
        passwd = (await read_exact(reader, plen)).decode("utf-8", "replace")
        # AZ1 appends '-session-xxxx' (or '-sid-xxxx', depending on the
        # line's sticky syntax) to the username; authenticate the base
        # name, keep the full name for routing.
        base = uname
        for _m in ("-session-", "-sid-"):
            if _m in base:
                base = base.split(_m, 1)[0]
                break
        if users.get(base) != passwd:
            writer.write(bytes([0x01, 0x01]))
            await writer.drain()
            raise SocksError(REP_NOT_ALLOWED)
        writer.write(bytes([0x01, 0x00]))
        await writer.drain()
        return uname
    if AUTH_NONE not in methods:
        writer.write(bytes([SOCKS_VER, AUTH_NO_ACCEPTABLE]))
        await writer.drain()
        raise SocksError(REP_NOT_ALLOWED)
    writer.write(bytes([SOCKS_VER, AUTH_NONE]))
    await writer.drain()
    return ""


async def socks5_read_request(reader):
    """Server-side: read the CONNECT request. Returns (atyp, addr, port)."""
    head = await read_exact(reader, 4)
    if head[0] != SOCKS_VER:
        raise SocksError(REP_GENERAL_FAILURE)
    if head[1] != CMD_CONNECT:
        raise SocksError(REP_CMD_NOT_SUPPORTED)
    atyp = head[3]
    if atyp == ATYP_IPV4:
        raw = await read_exact(reader, 4)
        addr = ".".join(str(b) for b in raw)
    elif atyp == ATYP_DOMAIN:
        ln = (await read_exact(reader, 1))[0]
        addr = (await read_exact(reader, ln)).decode("utf-8", "replace")
    elif atyp == ATYP_IPV6:
        raw = await read_exact(reader, 16)
        addr = ":".join(f"{raw[i]:02x}{raw[i + 1]:02x}" for i in range(0, 16, 2))
    else:
        raise SocksError(REP_GENERAL_FAILURE)
    port = int.from_bytes(await read_exact(reader, 2), "big")
    return atyp, addr, port


async def socks5_send_reply(writer, rep):
    writer.write(bytes([SOCKS_VER, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
    await writer.drain()


async def socks5_client_connect(host, port, atyp, addr, dst_port,
                                user=None, passwd=None):
    """Client-side: open a connection THROUGH a SOCKS5 proxy.

    Returns (reader, writer) of the established tunnel.
    Raises SocksError / OSError on failure.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), CONNECT_TIMEOUT)
    except (OSError, asyncio.TimeoutError) as exc:
        raise SocksError(REP_HOST_UNREACHABLE) from exc
    try:
        if user is not None:
            writer.write(bytes([SOCKS_VER, 2, AUTH_NONE, AUTH_USERPASS]))
        else:
            writer.write(bytes([SOCKS_VER, 1, AUTH_NONE]))
        await writer.drain()
        resp = await read_exact(reader, 2)
        if resp[0] != SOCKS_VER:
            raise SocksError(REP_GENERAL_FAILURE)
        if resp[1] == AUTH_NO_ACCEPTABLE:
            raise SocksError(REP_NOT_ALLOWED)
        if resp[1] == AUTH_USERPASS:
            if user is None:
                raise SocksError(REP_NOT_ALLOWED)
            ub = user.encode()
            pb = (passwd or "").encode()
            writer.write(bytes([0x01, len(ub)]) + ub +
                         bytes([len(pb)]) + pb)
            await writer.drain()
            aresp = await read_exact(reader, 2)
            if aresp[0] != 0x01 or aresp[1] != 0x00:
                raise SocksError(REP_NOT_ALLOWED)
        elif resp[1] != AUTH_NONE:
            raise SocksError(REP_GENERAL_FAILURE)
        # CONNECT request, forwarded verbatim (domain stays a domain).
        if atyp == ATYP_IPV4:
            addr_b = bytes(int(x) for x in addr.split("."))
        elif atyp == ATYP_DOMAIN:
            ab = addr.encode()
            addr_b = bytes([len(ab)]) + ab
        else:  # IPv6
            import ipaddress
            addr_b = ipaddress.IPv6Address(addr).packed
        writer.write(bytes([SOCKS_VER, CMD_CONNECT, 0x00, atyp]) + addr_b +
                     dst_port.to_bytes(2, "big"))
        await writer.drain()
        rhead = await read_exact(reader, 4)
        if rhead[0] != SOCKS_VER:
            raise SocksError(REP_GENERAL_FAILURE)
        if rhead[1] != REP_SUCCESS:
            raise SocksError(rhead[1])
        ratyp = rhead[3]
        if ratyp == ATYP_IPV4:
            await read_exact(reader, 6)
        elif ratyp == ATYP_DOMAIN:
            ln = (await read_exact(reader, 1))[0]
            await read_exact(reader, ln + 2)
        elif ratyp == ATYP_IPV6:
            await read_exact(reader, 18)
        return reader, writer
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        raise


async def relay(src_reader, dst_writer, counter):
    try:
        while True:
            data = await src_reader.read(65536)
            if not data:
                break
            counter[0] += len(data)
            dst_writer.write(data)
            await dst_writer.drain()
    except (asyncio.CancelledError, ConnectionError, BrokenPipeError):
        pass
    except Exception:
        pass
    finally:
        try:
            dst_writer.close()
        except Exception:
            pass


async def pump(client_reader, client_writer, remote_reader, remote_writer):
    up = [0]
    down = [0]
    t1 = asyncio.create_task(relay(client_reader, remote_writer, up))
    t2 = asyncio.create_task(relay(remote_reader, client_writer, down))
    done, pending = await asyncio.wait(
        {t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    try:
        await asyncio.gather(*pending, return_exceptions=True)
    except asyncio.CancelledError:
        pass
    return up[0], down[0]


def pick_upstream(username, upstreams):
    """Deterministic routing by '-session-xxxx' suffix.

    Same suffix -> same upstream, always. No suffix -> first upstream.
    AZ1 uses '-session-xxxx' or '-sid-xxxx' depending on the line.
    Username 'az1gw-rand' (HY2 frontend random lane) -> one random
    upstream per connection.
    """
    if username == "az1gw-rand":
        return random.choice(upstreams), "rand"
    for _m in ("-session-", "-sid-"):
        if _m in username:
            suffix = username.rsplit(_m, 1)[1]
            digest = hashlib.sha256(suffix.encode()).digest()
            idx = int.from_bytes(digest[:8], "big") % len(upstreams)
            return upstreams[idx], suffix
    return upstreams[0], ""


class Server:
    def __init__(self, mode, config):
        self.mode = mode
        self.config = config
        self.users = config.get("users", {})
        # Panel-managed upstreams: honour "enabled" (absent == enabled).
        self.upstreams = [u for u in config.get("upstreams", [])
                          if u.get("enabled", True)]
        if mode == "gateway" and not self.upstreams:
            raise ValueError("gateway mode needs a non-empty upstreams list")

    async def handle(self, reader, writer):
        peer = writer.get_extra_info("peername")
        started = time.time()
        username = ""
        target = ""
        upstream_name = "-"
        suffix = ""
        try:
            username = await socks5_handshake(reader, writer, self.users)
            atyp, addr, port = await socks5_read_request(reader)
            target = f"{addr}:{port}"
            if self.mode == "forwarder":
                try:
                    remote_reader, remote_writer = await asyncio.wait_for(
                        asyncio.open_connection(addr, port), CONNECT_TIMEOUT)
                except (OSError, asyncio.TimeoutError) as exc:
                    raise SocksError(REP_HOST_UNREACHABLE) from exc
            else:
                upstream, suffix = pick_upstream(username, self.upstreams)
                upstream_name = upstream["name"]
                _note_usage(upstream_name, suffix, True)
                remote_reader, remote_writer = await socks5_client_connect(
                    upstream["host"], upstream["port"], atyp, addr, port,
                    upstream.get("user"), upstream.get("pass"))
            await socks5_send_reply(writer, REP_SUCCESS)
            up, down = await pump(reader, writer,
                                  remote_reader, remote_writer)
            try:
                remote_writer.close()
            except Exception:
                pass
            log(f"OK peer={peer} user={username} via={upstream_name} "
                f"target={target} up={up} down={down} "
                f"dur={time.time() - started:.1f}s")
        except SocksError as exc:
            try:
                await socks5_send_reply(writer, exc.rep)
            except Exception:
                pass
            log(f"FAIL peer={peer} user={username} via={upstream_name} "
                f"target={target} rep={exc.rep}")
        except (asyncio.TimeoutError, ConnectionError, OSError) as exc:
            log(f"FAIL peer={peer} user={username} via={upstream_name} "
                f"target={target} err={type(exc).__name__}")
        except Exception as exc:  # never kill the server on one client
            log(f"FAIL peer={peer} user={username} via={upstream_name} "
                f"target={target} err={type(exc).__name__}: {exc}")
        finally:
            if upstream_name not in ("-", ""):
                _note_usage(upstream_name, suffix, False)
            try:
                writer.close()
            except Exception:
                pass


def load_config(path):
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg.get("users"), dict) or not cfg["users"]:
        raise ValueError("config needs a non-empty users map")
    listen = cfg.get("listen", {})
    if "port" not in listen:
        raise ValueError("config needs listen.port")
    return cfg


async def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("mode", choices=["gateway", "forwarder"])
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    cfg = load_config(args.config)
    _usage_file[0] = os.path.join(os.path.dirname(
        os.path.abspath(args.config)), "usage.json")
    server = Server(args.mode, cfg)
    listen = cfg["listen"]
    host = listen.get("host", "0.0.0.0")
    port = int(listen["port"])
    srv = await asyncio.start_server(server.handle, host, port)
    log(f"az1-gateway {args.mode} listening on {host}:{port} "
        f"upstreams={[u['name'] for u in server.upstreams]}")
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    await stop.wait()
    srv.close()
    await srv.wait_closed()
    log("az1-gateway stopped")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
