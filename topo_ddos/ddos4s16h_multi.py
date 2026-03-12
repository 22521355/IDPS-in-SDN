# ddos4s16h_multi.py (Mininet CLI / Python 2.7 compatible)
# Purpose: run multi-victim DDoS traffic scenario on an existing Mininet topology.
# This script attacks multiple victim hosts instead of just one.
#
# Recommended run (Python 2 Mininet CLI):
#   mininet> py execfile('ddos4s16h_multi.py', {'net': net})
#
# Alternative (single-expression import) if your Mininet CLI 'py' supports it:
#   mininet> py __import__('ddos4s16h_multi').run(net)

from time import sleep

# ========= CONFIG =========
DURATION_STRESS = 20      # seconds for stress groups (h1..h8)
DURATION_NORMAL = 25      # seconds for normal group (h13..h16)

# Rate profiles (rate-limited). Smaller interval => higher rate. "-i u<us>"
# NOTE: values are microseconds.
RATE_US = {
    "FLOOD_LIKE":  500,      # ~2000 pkt/s
    "FASTER_LIKE": 1000,     # ~1000 pkt/s
    "FAST_LIKE":   10000,    # ~100 pkt/s
    "NORMAL_LIKE": 100000,   # ~10 pkt/s
}

NORMAL_COUNT = 200         # finite packets for "normal"

# Multiple victims configuration
# List of victim host names to attack
VICTIM_HOSTS = ["h9", "h10", "h11", "h12"]  # You can modify this list
# =========================


def _must_have_hosts(net, names):
    """Verify that all required hosts exist in the current Mininet topology."""
    missing = []
    for n in names:
        try:
            net.get(n)   # net.get() has no 'default' kwarg
        except Exception:
            missing.append(n)

    if missing:
        raise RuntimeError("Missing hosts in current topology: %s" % missing)


def _has_timeout(host):
    """Check whether 'timeout' exists inside the host namespace."""
    out = host.cmd("sh -c 'command -v timeout 2>/dev/null'").strip()
    return out != ""


def hping_cmd(proto, dst_ip, interval_us, duration_s, count=None, use_timeout=True):
    """Build a bounded, rate-limited hping3 command."""
    prefix = ("timeout %ss " % duration_s) if use_timeout else ""
    base = "%shping3 %s" % (prefix, dst_ip)

    p = proto.lower()
    if p == "tcp":
        # TCP SYN to a fixed port (helps when you later push FlowMod rules by 5-tuple)
        cmd = "%s -i u%d" % (base, interval_us)
    elif p == "udp":
        cmd = "%s -2 -i u%d" % (base, interval_us)
    elif p == "icmp":
        cmd = "%s -1 -i u%d" % (base, interval_us)
    else:
        raise ValueError("Unsupported proto: %s" % proto)

    if count is not None:
        cmd = "%s -c %d" % (cmd, int(count))

    return cmd


def launch(host, cmd, tag):
    # Run in background, log to /tmp inside each host namespace
    host.cmd("%s >/tmp/%s.log 2>&1 &" % (cmd, tag))


def stop_all_hping(hosts):
    for h in hosts:
        h.cmd("pkill -f 'hping3' >/dev/null 2>&1 || true")


def distribute_attackers_to_victims(attackers, victims):
    """
    Distribute attackers across multiple victims in a round-robin fashion.
    Returns a dict: {attacker_name: victim_name}
    """
    assignment = {}
    num_victims = len(victims)
    for idx, attacker in enumerate(attackers):
        victim_idx = idx % num_victims
        assignment[attacker] = victims[victim_idx]
    return assignment


def run(net):
    # ---- Ensure topology has the expected hosts
    names_all = ["h%d" % i for i in range(1, 17)]
    _must_have_hosts(net, names_all)
    
    # Verify victim hosts exist
    _must_have_hosts(net, VICTIM_HOSTS)

    # Optional: reduce ARP noise
    try:
        net.staticArp()
    except Exception:
        pass

    # Get victim IPs
    victims = {}
    for vname in VICTIM_HOSTS:
        vhost = net.get(vname)
        victims[vname] = vhost.IP()
        print("[+] Victim %s IP = %s" % (vname, victims[vname]))

    use_timeout = _has_timeout(net.get(VICTIM_HOSTS[0]))
    print("[+] timeout available = %s" % ("yes" if use_timeout else "no"))
    print("[+] Number of victims: %d" % len(VICTIM_HOSTS))

    # ---- Protocol assignments (deterministic, round-robin)
    proto_1_8 = {
        "h1": "tcp",
        "h2": "udp",
        "h3": "icmp",
        "h4": "tcp",
        "h5": "udp",
        "h6": "icmp",
        "h7": "tcp",
        "h8": "udp",
    }

    proto_13_16 = {"h13": "tcp", "h14": "udp", "h15": "icmp", "h16": "tcp"}

    # ---- Intensity groups (rate-limited equivalents)
    # h1..h3 -> FLOOD_LIKE
    # h4, h5 -> FAST_LIKE
    # h6..h8 -> FASTER_LIKE
    profile_1_8 = {
        "h1": "FLOOD_LIKE",
        "h2": "FLOOD_LIKE",
        "h3": "FLOOD_LIKE",
        "h4": "FAST_LIKE",
        "h5": "FAST_LIKE",
        "h6": "FASTER_LIKE",
        "h7": "FASTER_LIKE",
        "h8": "FASTER_LIKE",
    }

    # Distribute attackers to victims (excluding victim hosts from attacker list)
    attackers_1_8 = ["h%d" % i for i in range(1, 9) if "h%d" % i not in VICTIM_HOSTS]
    attackers_13_16 = [hn for hn in ["h13", "h14", "h15", "h16"] if hn not in VICTIM_HOSTS]

    # Assign victims to attackers
    victim_assignment_1_8 = distribute_attackers_to_victims(attackers_1_8, VICTIM_HOSTS)
    victim_assignment_13_16 = distribute_attackers_to_victims(attackers_13_16, VICTIM_HOSTS)

    print("[+] Launching stress traffic h1..h8 -> multiple victims")
    for hn in attackers_1_8:
        h = net.get(hn)
        proto = proto_1_8[hn]
        prof = profile_1_8[hn]
        interval = RATE_US[prof]
        target_victim = victim_assignment_1_8[hn]
        victim_ip = victims[target_victim]

        # If 'timeout' is missing, bound by -c so the process still terminates.
        count = None
        if not use_timeout:
            count = max(1, int((DURATION_STRESS * 1000000.0) / float(interval)))

        cmd = hping_cmd(proto, victim_ip, interval, DURATION_STRESS, count=count, use_timeout=use_timeout)
        tag = "%s_%s_%s_%s" % (hn, proto, prof, target_victim)
        launch(h, cmd, tag)
        if count is None:
            print("  - %s -> %s: %s (%s, i=u%d)" % (hn, target_victim, proto, prof, interval))
        else:
            print("  - %s -> %s: %s (%s, i=u%d, c=%d)" % (hn, target_victim, proto, prof, interval, count))

    print("[+] Launching normal-like traffic h13..h16 -> multiple victims")
    for hn in attackers_13_16:
        h = net.get(hn)
        proto = proto_13_16[hn]
        interval = RATE_US["NORMAL_LIKE"]
        target_victim = victim_assignment_13_16[hn]
        victim_ip = victims[target_victim]

        # Normal is always bounded by -c
        cmd = hping_cmd(proto, victim_ip, interval, DURATION_NORMAL, count=NORMAL_COUNT, use_timeout=use_timeout)
        tag = "%s_%s_NORMAL_LIKE_%s" % (hn, proto, target_victim)
        launch(h, cmd, tag)
        print("  - %s -> %s: %s (NORMAL_LIKE, i=u%d, c=%d)" % (hn, target_victim, proto, interval, NORMAL_COUNT))

    print("[+] Scenario running...")
    sleep(max(DURATION_STRESS, DURATION_NORMAL) + 2)

    # Cleanup
    print("[+] Stopping hping3 processes (if any still running)")
    stop_all_hping([net.get(n) for n in names_all])

    print("[+] Done. Logs are under /tmp in each host namespace.")
    print("    Example: mininet> h1 tail -n 20 /tmp/h1_tcp_FLOOD_LIKE_h9.log")


# Auto-run when executed via execfile('ddos4s16h_multi.py', {'net': net})
try:
    net  # noqa
    run(net)
except Exception:
    # If imported as a module, call run(net) explicitly.
    pass

