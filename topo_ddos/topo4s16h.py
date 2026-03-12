from mininet.topo import Topo

class MyTopo(Topo):
    "Simple topology example."

    def build(self):
        "Create custom topo."

        # Add hosts and switches
        hosts = [self.addHost('h{}'.format(i)) for i in range(1, 17)]
        switches = [self.addSwitch('s{}'.format(i)) for i in range(1, 5)]

        # Add links switches
        for i in range(3):
            self.addLink(switches[i], switches[i + 1])

        # Add links hosts
        for i in range(4):
            for j in range(4):
                self.addLink(switches[i], hosts[i * 4 + j])

topos = {'mytopo': (lambda: MyTopo())}

