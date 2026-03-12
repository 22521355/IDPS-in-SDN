import time


class TopologyMixin:
    """Các method liên quan đến quản lý topology mạng."""
    
    def _cleanup_switch_topology(self, dpid):
        """Xóa tất cả topology data liên quan đến switch."""
        if dpid in self.topology_switches:
            del self.topology_switches[dpid]
        
        # Xóa links liên quan
        self.topology_links = [
            link for link in self.topology_links 
            if link['src_dpid'] != dpid and link['dst_dpid'] != dpid
        ]
        
        # Xóa hosts kết nối với switch này
        hosts_to_remove = [
            mac for mac, host in self.topology_hosts.items() 
            if host['port']['dpid'] == dpid
        ]
        for mac in hosts_to_remove:
            del self.topology_hosts[mac]
        
        self._update_topology()
    
    def reset_topology(self):
        """Reset toàn bộ topology data - gọi từ Web API"""
        self.topology_switches.clear()
        self.topology_links.clear()
        self.topology_hosts.clear()
        self.logger.info("[TOPOLOGY] Đã reset toàn bộ topology data")
        self._update_topology()

    def _update_topology(self):
        """Cập nhật topology và emit WebSocket event"""
        try:
            if self.socketio:
                topology_data = self.get_topology_data()
                self.socketio.emit('topology_update', topology_data)
        except Exception as e:
            self.logger.debug(f"Không thể emit topology update: {str(e)}")

    def get_topology_data(self):
        """Lấy dữ liệu topology cho Web API"""
        nodes = []
        edges = []
        
        # Thêm switches
        for dpid, switch_info in self.topology_switches.items():
            nodes.append({
                'id': f's{dpid}',
                'label': f'Switch {dpid}',
                'type': 'switch',
                'dpid': dpid,
                'ports': len(switch_info.get('ports', []))
            })
        
        # Thêm links giữa các switch (mỗi link chỉ hiển thị 1 lần)
        added_links = set()
        for link in self.topology_links:
            # Tạo key unique cho link (bất kể hướng)
            link_key = tuple(sorted([(link['src_dpid'], link['src_port']), 
                                      (link['dst_dpid'], link['dst_port'])]))
            if link_key not in added_links:
                added_links.add(link_key)
                edges.append({
                    'from': f's{link["src_dpid"]}',
                    'to': f's{link["dst_dpid"]}',
                    'label': f'{link["src_port"]}-{link["dst_port"]}',
                    'type': 'switch_link'
                })
        
        # Thêm hosts
        for mac, host_info in self.topology_hosts.items():
            ip_list = host_info.get('ipv4', [])
            ip_str = ip_list[0] if ip_list else mac[-8:]
            
            nodes.append({
                'id': f'h_{mac.replace(":", "")}',
                'label': f'{ip_str}',
                'type': 'host',
                'mac': mac,
                'ipv4': ip_list,
                'dpid': host_info['port']['dpid'],
                'port': host_info['port']['port_no']
            })
            
            # Link từ host đến switch
            edges.append({
                'from': f'h_{mac.replace(":", "")}',
                'to': f's{host_info["port"]["dpid"]}',
                'label': f'port {host_info["port"]["port_no"]}',
                'type': 'host_link'
            })
        
        return {
            'nodes': nodes,
            'edges': edges,
            'switches': len(self.topology_switches),
            'hosts': len(self.topology_hosts),
            'links': len(added_links),
            'timestamp': time.time()
        }

    # ==================== TOPOLOGY EVENT HANDLER HELPERS ====================
    # Các method này được gọi từ event handlers trong controller.py
    
    def handle_switch_enter(self, switch):
        """Xử lý khi switch mới kết nối"""
        dpid = switch.dp.id
        self.topology_switches[dpid] = {
            'dpid': dpid,
            'ports': [{'port_no': p.port_no, 'hw_addr': p.hw_addr, 'name': p.name.decode() if isinstance(p.name, bytes) else p.name} 
                      for p in switch.ports]
        }
        self.logger.info(f"[TOPOLOGY] Switch {dpid} đã kết nối với {len(switch.ports)} ports")
        self._update_topology()

    def handle_switch_leave(self, dpid):
        """Xử lý khi switch ngắt kết nối - xóa switch, links và hosts liên quan"""
        # Xóa switch
        if dpid in self.topology_switches:
            del self.topology_switches[dpid]
        
        # Xóa tất cả links liên quan đến switch này
        self.topology_links = [
            link for link in self.topology_links 
            if link['src_dpid'] != dpid and link['dst_dpid'] != dpid
        ]
        
        # Xóa tất cả hosts kết nối với switch này
        hosts_to_remove = [
            mac for mac, host in self.topology_hosts.items() 
            if host['port']['dpid'] == dpid
        ]
        for mac in hosts_to_remove:
            del self.topology_hosts[mac]
        
        self.logger.info(f"[TOPOLOGY] Switch {dpid} ngắt kết nối - đã xóa {len(hosts_to_remove)} hosts")
        self._update_topology()

    def handle_link_add(self, link):
        """Xử lý khi link mới được phát hiện"""
        link_info = {
            'src_dpid': link.src.dpid,
            'src_port': link.src.port_no,
            'dst_dpid': link.dst.dpid,
            'dst_port': link.dst.port_no
        }
        # Tránh trùng lặp
        if link_info not in self.topology_links:
            self.topology_links.append(link_info)
        self.logger.info(f"[TOPOLOGY] Link: Switch {link.src.dpid}:{link.src.port_no} -> Switch {link.dst.dpid}:{link.dst.port_no}")
        self._update_topology()

    def handle_link_delete(self, link):
        """Xử lý khi link bị xóa"""
        link_info = {
            'src_dpid': link.src.dpid,
            'src_port': link.src.port_no,
            'dst_dpid': link.dst.dpid,
            'dst_port': link.dst.port_no
        }
        if link_info in self.topology_links:
            self.topology_links.remove(link_info)
        self.logger.info(f"[TOPOLOGY] Link removed: Switch {link.src.dpid}:{link.src.port_no} -> Switch {link.dst.dpid}:{link.dst.port_no}")
        self._update_topology()

    def handle_host_add(self, host):
        """Xử lý khi host mới được phát hiện"""
        mac = host.mac
        self.topology_hosts[mac] = {
            'mac': mac,
            'ipv4': host.ipv4 if hasattr(host, 'ipv4') else [],
            'ipv6': host.ipv6 if hasattr(host, 'ipv6') else [],
            'port': {
                'dpid': host.port.dpid,
                'port_no': host.port.port_no
            }
        }
        self.logger.info(f"[TOPOLOGY] Host {mac} kết nối tại Switch {host.port.dpid}:{host.port.port_no}")
        self._update_topology()
