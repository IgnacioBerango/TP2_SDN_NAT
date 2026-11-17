MIN_NUM_PORT = 1024
MAX_NUM_PORT = 65535

class Nat(object):
    def __init__(self, ip_router):
        self.ip_router = ip_router
        # (protocolo, IP privada, puerto privado, IP remota, puerto remoto)
        # -> (IP pública, puerto público)
        self.table_out = {}
        self.total_ports = set(list(range(MIN_NUM_PORT, MAX_NUM_PORT+1)))

    def create_table_entry(self, flow_key):
        available_port = self._get_available_port()
        if available_port is None:
            return False
        self.table_out[flow_key] = (self.ip_router, available_port)
        return True

    def _get_available_port(self):
        if len(self.total_ports) == 0:
            print("No ports available")
            return None

        port = self.total_ports.pop()
        return port

    def get_router_port(self, flow_key):
        return self.table_out[flow_key][1]

    def __contains__(self, flow_key):
        return flow_key in self.table_out

    def remove_entry(self, flow_key):
        entry = self.table_out.pop(flow_key, None)
        if entry is None:
            return None
        _, port = entry
        self.total_ports.add(port)
        return port


