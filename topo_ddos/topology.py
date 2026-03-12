from mininet.topo import Topo

class TwoSwitchThreeHost(Topo):
    def build(self):
        # Switches
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')

        # Hosts
        h1 = self.addHost('h1')
        h2 = self.addHost('h2')
        h3 = self.addHost('h3')
        h4 = self.addHost('h4')
        h5 = self.addHost('h5')
        h6 = self.addHost('h6')

        # Links host-switch
        for h in (h1, h2, h3):
            self.addLink(h, s1)
        for h in (h4, h5, h6):
            self.addLink(h, s2)

        # Inter-switch link
        self.addLink(s1, s2)

topos = {'mytopo': TwoSwitchThreeHost}
