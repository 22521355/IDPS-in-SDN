from mininet.topo import Topo

class MyTopo(Topo):
    def build(self):
        hosts = [self.addHost('h{}'.format(i)) for i in range(1, 14)]  # 13 hosts
        switches = [self.addSwitch('s{}'.format(i)) for i in range(1, 5)]  # 4 switches

        # Link switches in a line: s1-s2-s3-s4
        for i in range(len(switches) - 1):
            self.addLink(switches[i], switches[i + 1])

        # Attach hosts to switches (round-robin)
        for idx, h in enumerate(hosts):
            sw = switches[idx % len(switches)]
            self.addLink(sw, h)

topos = {'mytopo': (lambda: MyTopo())}
