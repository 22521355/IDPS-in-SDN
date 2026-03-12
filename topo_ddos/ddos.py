# Run inside Mininet CLI: py execfile('ddos_h5_fast.py', {'net': net})
from time import sleep

DURATION_ATTACK = 20
DURATION_NORMAL = 25
RATE_US = {
    "FASTER": 1000,    # ~100 pkt/s
    "FAST": 10000,     # ~10 pkt/s
    "FLOOD": 500,      # ~200 pkt/s
    "NORMAL": 100000,  # ~1 pkt/s
}
NORMAL_COUNT = 200


def hping_cmd(dst, interval_us, duration_s, proto="tcp", count=None):
    base = "timeout %ss hping3 %s" % (duration_s, dst)
    if proto == "tcp":
        cmd = "%s -i u%d" % (base, interval_us)
    elif proto == "udp":
        cmd = "%s -2 -i u%d" % (base, interval_us)
    elif proto == "icmp":
        cmd = "%s -1 -i u%d" % (base, interval_us)
    else:
        raise ValueError("Unsupported proto: %s" % proto)
    if count is not None:
        cmd += " -c %d" % int(count)
    return cmd


def launch_bg(host, cmd, tag):
    host.cmd("%s > /tmp/%s.log 2>&1 &" % (cmd, tag))


def stop_all(hosts):
    for h in hosts:
        h.cmd("pkill -f 'hping3' >/dev/null 2>&1 || true")


def run_attack(net):
    victim_h5 = net.get("h5")  # victim for faster attacks
    victim_h5_ip = victim_h5.IP()
    victim_h4 = net.get("h4")  # victim for flood attacks
    victim_h4_ip = victim_h4.IP()
    victim_h6 = net.get("h6")  # victim for fast attacks
    victim_h6_ip = victim_h6.IP()
    
    # Protocol assignment: h1=TCP, h2=UDP, h3=ICMP
    attacker_proto = {
        "h1": "tcp",
        "h2": "udp",
        "h3": "icmp"
    }
    
    attackers = [net.get("h1"), net.get("h2"), net.get("h3")]
    normal = []  # h6 no longer sends normal traffic

    print("[+] Victim h5 IP =", victim_h5_ip)
    print("[+] Victim h4 IP =", victim_h4_ip)
    print("[+] Victim h6 IP =", victim_h6_ip)

    # Faster-like attackers to h5
    for h in attackers:
        proto = attacker_proto[h.name]
        cmd = hping_cmd(victim_h5_ip, RATE_US["FASTER"], DURATION_ATTACK, proto=proto)
        tag = "%s_%s_faster_h5" % (h.name, proto)
        launch_bg(h, cmd, tag)
        print("  - %s attack -> h5 (%s, i=u%d)" % (h.name, proto.upper(), RATE_US["FASTER"]))

    # Flood-like attackers to h4
    for h in attackers:
        proto = attacker_proto[h.name]
        cmd = hping_cmd(victim_h4_ip, RATE_US["FLOOD"], DURATION_ATTACK, proto=proto)
        tag = "%s_%s_flood_h4" % (h.name, proto)
        launch_bg(h, cmd, tag)
        print("  - %s attack -> h4 (%s, i=u%d)" % (h.name, proto.upper(), RATE_US["FLOOD"]))

    # Fast-like attackers to h6
    for h in attackers:
        proto = attacker_proto[h.name]
        cmd = hping_cmd(victim_h6_ip, RATE_US["FAST"], DURATION_ATTACK, proto=proto)
        tag = "%s_%s_fast_h6" % (h.name, proto)
        launch_bg(h, cmd, tag)
        print("  - %s attack -> h6 (%s, i=u%d)" % (h.name, proto.upper(), RATE_US["FAST"]))

    # Normal traffic (keep one benign host h6 -> h4)
    for h in normal:
        cmd = hping_cmd(victim_h4_ip, RATE_US["NORMAL"], DURATION_NORMAL, proto="udp", count=NORMAL_COUNT)
        tag = "%s_udp_normal_h4" % h.name
        launch_bg(h, cmd, tag)
        print("  - %s normal -> h4 (i=u%d, c=%d)" % (h.name, RATE_US["NORMAL"], NORMAL_COUNT))

    print("[+] Scenario running...")
    sleep(max(DURATION_ATTACK, DURATION_NORMAL) + 2)
    print("[+] Stopping hping3")
    stop_all(attackers + normal + [victim_h5, victim_h4, victim_h6])
    print("[+] Done. Logs: /tmp/<tag>.log inside each host")


try:
    net  # noqa
    run_attack(net)
except Exception as e:
    print("Error: %s" % e)

