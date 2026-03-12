# ddos.py (Mininet CLI / Python 2.7 compatible)
# Purpose: run traffic scenario on an existing Mininet topology (no topo build here).
#
# Recommended run (Python 2 Mininet CLI):
#   mininet> py execfile('ddos.py', {'net': net})
#
# Alternative (single-expression import) if your Mininet CLI 'py' supports it:
#   mininet> py __import__('ddos').run(net)

from time import sleep

# ========= CONFIG =========
DURATION_STRESS = 20      # seconds for stress groups (h1..h8, h10..h12)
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


def run(net):
    # ---- Ensure topology has the expected hosts
    names_all = ["h%d" % i for i in range(1, 17)]
    _must_have_hosts(net, names_all)

    # Optional: reduce ARP noise
    try:
        net.staticArp()
    except Exception:
        pass

    # Victim
    h9 = net.get("h9")
    victim_ip = h9.IP()
    print("[+] Victim h9 IP = %s" % victim_ip)

    use_timeout = _has_timeout(h9)
    print("[+] timeout available = %s" % ("yes" if use_timeout else "no"))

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

    proto_10_12 = {"h10": "tcp", "h11": "udp", "h12": "icmp"}
    proto_13_16 = {"h13": "tcp", "h14": "udp", "h15": "icmp", "h16": "tcp"}

    # ---- Intensity groups (rate-limited equivalents)
    # h1..h4 -> FLOOD_LIKE
    # h4..h8 -> FASTER_LIKE (h4 overlaps; we keep FLOOD_LIKE)
    profile_1_8 = {
        "h1": "FLOOD_LIKE",
        "h2": "FLOOD_LIKE",
        "h3": "FLOOD_LIKE",
        "h4": "FLOOD_LIKE",
        "h5": "FASTER_LIKE",
        "h6": "FASTER_LIKE",
        "h7": "FASTER_LIKE",
        "h8": "FASTER_LIKE",
    }

    print("[+] Launching stress traffic h1..h8 -> h9")
    for i in range(1, 9):
        hn = "h%d" % i
        h = net.get(hn)
        proto = proto_1_8[hn]
        prof = profile_1_8[hn]
        interval = RATE_US[prof]

        # If 'timeout' is missing, bound by -c so the process still terminates.
        count = None
        if not use_timeout:
            count = max(1, int((DURATION_STRESS * 1000000.0) / float(interval)))

        cmd = hping_cmd(proto, victim_ip, interval, DURATION_STRESS, count=count, use_timeout=use_timeout)
        launch(h, cmd, "%s_%s_%s" % (hn, proto, prof))
        if count is None:
            print("  - %s: %s (%s, i=u%d)" % (hn, proto, prof, interval))
        else:
            print("  - %s: %s (%s, i=u%d, c=%d)" % (hn, proto, prof, interval, count))

    print("[+] Launching fast-like traffic h10..h12 -> h9")
    for hn in ["h10", "h11", "h12"]:
        h = net.get(hn)
        proto = proto_10_12[hn]
        interval = RATE_US["FAST_LIKE"]

        count = None
        if not use_timeout:
            count = max(1, int((DURATION_STRESS * 1000000.0) / float(interval)))

        cmd = hping_cmd(proto, victim_ip, interval, DURATION_STRESS, count=count, use_timeout=use_timeout)
        launch(h, cmd, "%s_%s_FAST_LIKE" % (hn, proto))
        if count is None:
            print("  - %s: %s (FAST_LIKE, i=u%d)" % (hn, proto, interval))
        else:
            print("  - %s: %s (FAST_LIKE, i=u%d, c=%d)" % (hn, proto, interval, count))

    print("[+] Launching normal-like traffic h13..h16 -> h9")
    for hn in ["h13", "h14", "h15", "h16"]:
        h = net.get(hn)
        proto = proto_13_16[hn]
        interval = RATE_US["NORMAL_LIKE"]

        # Normal is always bounded by -c
        cmd = hping_cmd(proto, victim_ip, interval, DURATION_NORMAL, count=NORMAL_COUNT, use_timeout=use_timeout)
        launch(h, cmd, "%s_%s_NORMAL_LIKE" % (hn, proto))
        print("  - %s: %s (NORMAL_LIKE, i=u%d, c=%d)" % (hn, proto, interval, NORMAL_COUNT))

    print("[+] Scenario running...")
    sleep(max(DURATION_STRESS, DURATION_NORMAL) + 2)

    # Cleanup
    print("[+] Stopping hping3 processes (if any still running)")
    stop_all_hping([net.get(n) for n in names_all])

    print("[+] Done. Logs are under /tmp in each host namespace.")
    print("    Example: mininet> h1 tail -n 20 /tmp/h1_tcp_FLOOD_LIKE.log")


# Auto-run when executed via execfile('ddos.py', {'net': net})
try:
    net  # noqa
    run(net)
except Exception:
    # If imported as a module, call run(net) explicitly.
    pass
