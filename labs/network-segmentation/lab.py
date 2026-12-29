#!/usr/bin/env python3
"""Real routing and packet filtering between Linux network namespaces.

Topology (all inside one disposable container with no external network):

    app (10.1.0.2) --- [ fw: router + packet filter ] --- data (10.2.0.2)
         fd00:1::2                                              fd00:2::2
                    \\--- [ alt: second router with its own filter ] ---/
"""
import subprocess
import sys

results = []


def sh(command, ok=True):
    run = subprocess.run(command, shell=True, capture_output=True, text=True)
    if ok and run.returncode:
        sys.exit(f"setup failed: {command}\n{run.stderr}")
    return run


def ns(name, command, ok=True):
    return sh(f"ip netns exec {name} {command}", ok)


def check(claim, condition, detail=""):
    results.append(condition)
    print(f"{'PASS' if condition else 'FAIL'}  {claim}{'' if condition else f'  {detail}'}")


def build():
    for name in ("app", "data", "fw", "alt"):
        sh(f"ip netns add {name}")
        ns(name, "ip link set lo up")
    for router, third in (("fw", 0), ("alt", 9)):
        for side, net in (("app", 1), ("data", 2)):
            near, far = f"{router}-{side}", f"{side}-{router}"
            sh(f"ip link add {near} netns {router} type veth peer name {far} netns {side}")
            ns(router, f"ip addr add 10.{net + third}.0.1/24 dev {near}")
            ns(side, f"ip addr add 10.{net + third}.0.2/24 dev {far}")
            ns(router, f"ip -6 addr add fd00:{net + third}::1/64 dev {near} nodad")
            ns(side, f"ip -6 addr add fd00:{net + third}::2/64 dev {far} nodad")
            ns(router, f"ip link set {near} up")
            ns(side, f"ip link set {far} up")
        ns(router, "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
    # Stable service addresses live on loopback so either router can carry either direction.
    for side, net in (("app", 1), ("data", 2)):
        ns(side, f"ip addr add 10.10{net}.0.1/32 dev lo")
        ns(side, f"ip -6 addr add fd00:10{net}::1/128 dev lo nodad")
        ns(side, "sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0", ok=False)
    route("app", 2, "fw")
    route("data", 1, "fw")
    for router in ("fw", "alt"):
        third = 0 if router == "fw" else 9
        for side, net in (("app", 1), ("data", 2)):
            ns(router, f"ip route add 10.10{net}.0.1/32 via 10.{net + third}.0.2")
            ns(router, f"ip -6 route add fd00:10{net}::1/128 via fd00:{net + third}::2")


def route(side, target, router):
    """Point `side` at the other workload's service addresses through `router`."""
    mine, third = (1 if side == "app" else 2), (0 if router == "fw" else 9)
    ns(side, f"ip route replace 10.10{target}.0.1/32 via 10.{mine + third}.0.1 src 10.10{mine}.0.1")
    ns(side, f"ip -6 route replace fd00:10{target}::1/128 via fd00:{mine + third}::1 src fd00:10{mine}::1")


SERVER = """
import socket, threading, sys
def serve(family, address, port):
    s = socket.socket(family); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((address, port)); s.listen()
    while True:
        c, _ = s.accept()
        try:
            request = c.recv(200).decode(errors='replace')
            # An application decision, separate from reachability.
            c.sendall(b'200 record' if 'token=valid-workload' in request else b'401 unauthenticated')
        except OSError: pass
        c.close()
for port in (8080, 9090):
    threading.Thread(target=serve, args=(socket.AF_INET, '0.0.0.0', port), daemon=True).start()
    threading.Thread(target=serve, args=(socket.AF_INET6, '::', port), daemon=True).start()
print('ready', flush=True)
threading.Event().wait()
"""


def connect(source, address, port=8080, token="valid-workload"):
    code = (f"import socket;s=socket.create_connection(('{address}',{port}),timeout=1.5);"
            f"s.sendall(b'token={token}');print(s.recv(100).decode())")
    run = ns(source, f'python3 -c "{code}"', ok=False)
    return run.stdout.strip() if run.returncode == 0 else "unreachable"


def reset_filter():
    for tool in ("iptables", "ip6tables"):
        ns("fw", f"{tool} -F")
        ns("fw", f"{tool} -P FORWARD ACCEPT")


DATA, DATA6, APP = "10.102.0.1", "fd00:102::1", "10.101.0.1"


def main():
    build()
    servers = []
    for side in ("app", "data"):
        server = subprocess.Popen(["ip", "netns", "exec", side, "python3", "-c", SERVER], stdout=subprocess.PIPE, text=True)
        assert server.stdout.readline().strip() == "ready"
        servers.append(server)

    print("== separate subnets")
    check("separate subnets alone isolate nothing: app reaches data", connect("app", DATA) == "200 record")
    check("... and data can open connections back to app", connect("data", APP) == "200 record")

    print("== reachability is not identity")
    check("a routable destination can still reject the caller", connect("app", DATA, token="other").startswith("401"))
    ns("app", f"ip route del {DATA}/32")
    check("an accepted identity is useless without a route", connect("app", DATA) == "unreachable")
    route("app", 2, "fw")

    print("== stateful allow for one intent: app -> data tcp/8080")
    reset_filter()
    ns("fw", "iptables -P FORWARD DROP")
    ns("fw", "iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
    ns("fw", f"iptables -A FORWARD -s {APP} -d {DATA} -p tcp --dport 8080 -j ACCEPT")
    check("the intended flow is allowed, including its replies", connect("app", DATA) == "200 record")
    check("another port on the same destination is denied", connect("app", DATA, 9090) == "unreachable")
    check("a new connection in the reverse direction is denied", connect("data", APP) == "unreachable")

    print("== stateless rules")
    ns("fw", "iptables -F")
    ns("fw", f"iptables -A FORWARD -s {APP} -d {DATA} -p tcp --dport 8080 -j ACCEPT")
    check("without connection state the reply is dropped", connect("app", DATA) == "unreachable")
    ns("fw", f"iptables -A FORWARD -s {DATA} -d {APP} -p tcp --sport 8080 --dport 32768:60999 -j ACCEPT")
    check("an explicit return rule for ephemeral ports restores it", connect("app", DATA) == "200 record")

    print("== IPv4 and IPv6 are separate policies")
    reset_filter()
    ns("fw", "iptables -P FORWARD DROP")
    check("IPv4 is denied by the IPv4 policy", connect("app", DATA) == "unreachable")
    check("the same destination stays reachable over IPv6", connect("app", DATA6) == "200 record")
    ns("fw", "ip6tables -P FORWARD DROP")
    check("an IPv6 policy closes that path", connect("app", DATA6) == "unreachable")

    print("== name filtering is not egress control")
    reset_filter()

    zone, blocked = {"records.internal": DATA, "app.internal": APP}, {"records.internal"}

    def resolve(name):  # a stand-in for a filtering resolver
        return None if name in blocked else zone.get(name)

    check("the resolver still answers names that are not blocked", resolve("app.internal") == APP)
    check("the filtering resolver refuses the name", resolve("records.internal") is None)
    check("a client that already has the address connects anyway", connect("app", DATA) == "200 record")
    ns("fw", f"iptables -A FORWARD -d {DATA} -j REJECT")
    check("an address-level egress rule stops the direct connection", connect("app", DATA) == "unreachable")

    print("== asymmetric return path through a stateful filter")
    reset_filter()
    for router in ("fw", "alt"):
        ns(router, "iptables -F")
        ns(router, "iptables -P FORWARD DROP")
        ns(router, "iptables -A FORWARD -m conntrack --ctstate ESTABLISHED -j ACCEPT")
        ns(router, f"iptables -A FORWARD -s {APP} -d {DATA} -p tcp --syn --dport 8080 -j ACCEPT")
    check("symmetric path through one appliance works", connect("app", DATA) == "200 record")
    route("data", 1, "alt")
    check("replies sent through a second appliance with no flow state are dropped", connect("app", DATA) == "unreachable")
    route("data", 1, "fw")
    check("restoring the return route restores the flow (rollback)", connect("app", DATA) == "200 record")

    for server in servers:
        server.kill()
    failed = results.count(False)
    print(f"\n{results.count(True)} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
