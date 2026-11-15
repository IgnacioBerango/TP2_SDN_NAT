# Import some POX stuff
from pox.core import core                       # Main POX object
import pox.openflow.libopenflow_01 as of        # OpenFlow 1.0 library
from pox.lib.addresses import EthAddr, IPAddr   # Address types
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp

log = core.getLogger()
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RESET = "\033[0m"


def log_color(color, msg):
    log.info(f"{color}{msg}{RESET}")


PRIVATE_SUBNET = IPAddr("192.168.1.0")      # Red interna
PRIVATE_MASK = 24                           # Máscara de la red interna
PRIVATE_IP = IPAddr("192.168.1.254")        # IP del router en la red privada
PUBLIC_IP = IPAddr("200.0.0.254")           # IP del router en la red pública
PUBLIC_MAC = EthAddr("00:00:00:aa:aa:aa")   # MAC del router hacia la red pública
PRIVATE_MAC = EthAddr("00:00:00:bb:bb:bb")  # MAC del router hacia la red privada
PUBLIC_PORT = 1                             # Puerto del switch conectado a la red pública


class ProtoRouter(object):
    def __init__(self, connection):
        self.connection = connection
        self.arp_table = {} # (IP de interfaz del NAT, IP del vecino) -> (MAC del vecino, puerto).
        self.pending = {}   # (IP de interfaz del NAT, IP a resolver) -> [eventos esperando la MAC].
        connection.addListeners(self)

    def _handle_PacketIn(self, event):
        if not event.parsed.parsed:
            log.warning("[DROP] PacketIn con trama no reconocida. POX no pudo decodificar el paquete.")
            return

        if event.parsed.type == ethernet.IP_TYPE:
            self.handle_ip(event)
        elif event.parsed.type == ethernet.ARP_TYPE:
            self.handle_arp(event)
        else:
            log_color(YELLOW, "Paquete ignorado: protocolo distinto de IPv4 o ARP.")

    def learn_arp(self, ip, mac, in_port):
        """Punto de integración para registrar o actualizar un vecino ARP."""
        if ip == IPAddr("0.0.0.0") or ip in (PRIVATE_IP, PUBLIC_IP):
            return

        interface_ip = PUBLIC_IP if in_port == PUBLIC_PORT else PRIVATE_IP

        key = (interface_ip, ip)
        nueva = (mac, in_port)
        anterior = self.arp_table.get(key)
        self.arp_table[key] = nueva

        if anterior is None:
            log_color(GREEN, f"ARP APRENDIDO: {ip} → {mac} | Interfaz: {interface_ip} | Puerto: {in_port}")
        elif anterior != nueva:
            mac_ant, puerto_ant = anterior
            log_color(GREEN, f"ARP ACTUALIZADO: {ip} → {mac} | Puerto: {in_port} "
                             f"(antes: {mac_ant} | Puerto: {puerto_ant})")
        else:
            log.debug(f"ARP sin cambios: {ip} → {mac} | Puerto: {in_port}")

    def handle_arp(self, event):
        arp_pkt = event.parsed.payload
        if not isinstance(arp_pkt, arp) or not arp_pkt.parsed:
            log.warning("[DROP] Paquete ARP incompleto o no reconocido.")
            return
        if arp_pkt.hwtype != arp.HW_TYPE_ETHERNET or \
                arp_pkt.prototype != arp.PROTO_TYPE_IP:
            return

        self.learn_arp(arp_pkt.protosrc, arp_pkt.hwsrc, event.port)
        self.dispatch_pending(arp_pkt.protosrc, event.port)

        if arp_pkt.opcode == arp.REPLY:
            # Si es para el router, ya se aprendió arriba. Si es entre hosts de
            # la LAN, se lo entregamos al host que hizo la consulta.
            if arp_pkt.protodst not in (PRIVATE_IP, PUBLIC_IP) and event.port != PUBLIC_PORT:
                self.forward_reply(event, arp_pkt)
            return
        if arp_pkt.opcode != arp.REQUEST:
            return

        if event.port == PUBLIC_PORT:
            interface_ip, interface_mac = PUBLIC_IP, PUBLIC_MAC
        else:
            interface_ip, interface_mac = PRIVATE_IP, PRIVATE_MAC

        # En caso de que el paquete ARP no esté destinado al switch, entonces
        # solo hacemos FLOOD interno a los demás hosts de la LAN para que ellos
        # mismos lo manejen.
        if arp_pkt.protodst != interface_ip:
            if event.port != PUBLIC_PORT:
                self.forward_request(event, arp_pkt)
            return

        reply = arp()
        reply.opcode = arp.REPLY
        reply.protosrc = interface_ip
        reply.hwsrc = interface_mac
        reply.protodst = arp_pkt.protosrc
        reply.hwdst = arp_pkt.hwsrc

        frame = ethernet()
        frame.type = ethernet.ARP_TYPE
        frame.src = interface_mac
        frame.dst = arp_pkt.hwsrc
        frame.payload = reply

        msg = of.ofp_packet_out()
        msg.data = frame.pack()
        msg.actions.append(of.ofp_action_output(port=event.port))
        self.connection.send(msg)
        log_color(CYAN, f"ARP RESPUESTA: {interface_ip} → {arp_pkt.protosrc} | Puerto: {event.port}")

    def forward_request(self, event, arp_pkt):
        """Reenvía un ARP request a todos los puertos privados, salvo el de entrada."""
        msg = of.ofp_packet_out(data=event.ofp)
        for port_no in self.connection.ports:
            if port_no not in (event.port, PUBLIC_PORT):
                msg.actions.append(of.ofp_action_output(port=port_no))
        self.connection.send(msg)
        log_color(CYAN, f"ARP REQUEST REENVIADO: {arp_pkt.protosrc} pregunta por {arp_pkt.protodst} | In Port: {event.port}")

    def forward_reply(self, event, arp_pkt):
        """Entrega un ARP reply al puerto del host que hizo la consulta."""
        entry = self.arp_table.get((PRIVATE_IP, arp_pkt.protodst))
        if entry is None:
            log_color(RED, f"[DROP] ARP reply para {arp_pkt.protodst}: no está en la tabla ARP")
            return
        _, out_port = entry
        msg = of.ofp_packet_out(data=event.ofp)
        msg.actions.append(of.ofp_action_output(port=out_port))
        self.connection.send(msg)
        log_color(CYAN, f"ARP REPLY ENTREGADO: {arp_pkt.protosrc} → {arp_pkt.protodst} | Out Port: {out_port}")

    def send_arp_request(self, interface_ip, target_ip):
        """El router tiene que ser capáz de hacer sus requests cuando no conoce una MAC"""
        interface_mac = PUBLIC_MAC if interface_ip == PUBLIC_IP else PRIVATE_MAC

        request = arp()
        request.opcode = arp.REQUEST
        request.hwsrc = interface_mac
        request.protosrc = interface_ip
        request.protodst = target_ip

        frame = ethernet()
        frame.type = ethernet.ARP_TYPE
        frame.src = interface_mac
        frame.dst = EthAddr("ff:ff:ff:ff:ff:ff")
        frame.payload = request

        if interface_ip == PUBLIC_IP:
            out_ports = [PUBLIC_PORT]
        else:
            out_ports = [p for p in self.connection.ports if p != PUBLIC_PORT]

        msg = of.ofp_packet_out()
        msg.data = frame.pack()
        for port_no in out_ports:
            msg.actions.append(of.ofp_action_output(port=port_no))
        self.connection.send(msg)
        log_color(CYAN, f"ARP REQUEST ENVIADO: {interface_ip} pregunta por {target_ip} | Out Port: {out_ports}")

    def resolve(self, event, interface_ip, ip):
        """Devuelve (mac, puerto) de ip. Si no se conoce, guarda el paquete y pregunta por ARP."""
        entry = self.arp_table.get((interface_ip, ip))
        if entry is None:
            self.pending.setdefault((interface_ip, ip), []).append(event)
            self.send_arp_request(interface_ip, ip)
        return entry

    def dispatch_pending(self, ip, port):
        """Si había paquetes esperando la MAC de ip, se vuelven a procesar."""
        interface_ip = PUBLIC_IP if port == PUBLIC_PORT else PRIVATE_IP
        for pendiente in self.pending.pop((interface_ip, ip), []):
            log_color(GREEN, f"PENDIENTE DESPACHADO: {pendiente.parsed.payload.srcip} → {ip} | In Port: {pendiente.port}")
            self.handle_ip(pendiente)

    def handle_ip(self, event):
        packet = event.parsed
        ip_pkt = packet.payload
        in_port = event.port

        log_color(
            YELLOW, f"RECIBIDO: {ip_pkt.srcip} → {ip_pkt.dstip} | "
            f"MAC: {packet.src} → {packet.dst} | In Port: {in_port}")

        if ip_pkt.srcip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK) and \
                ip_pkt.dstip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK):
            entry = self.resolve(event, PRIVATE_IP, ip_pkt.dstip)
            if entry is None:
                return
            mac_destino, puerto_destino = entry

            fm = of.ofp_flow_mod()
            fm.match.dl_type = 0x800
            fm.match.nw_dst = ip_pkt.dstip
            fm.actions.append(of.ofp_action_output(port=puerto_destino))
            self.connection.send(fm)

            msg = of.ofp_packet_out()
            msg.data = packet.pack()
            msg.actions.append(of.ofp_action_output(port=puerto_destino))
            log_color(CYAN, f"LOCAL: {ip_pkt.srcip} → {ip_pkt.dstip} | MAC: {packet.src} → {mac_destino} | Out Port: {puerto_destino}")
            self.connection.send(msg)

        elif ip_pkt.srcip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK):

            log_color(GREEN, f"MATCH: {ip_pkt.srcip} pertenece a la red privada {PRIVATE_SUBNET}/{PRIVATE_MASK}")

            # Los flujos necesitan la MAC del destino: si no la conocemos, se
            # pregunta por ARP y el paquete espera en pending.
            entry = self.resolve(event, PUBLIC_IP, ip_pkt.dstip)
            if entry is None:
                return
            mac_destino, _ = entry

            # Instalar Flujo Saliente
            fm = of.ofp_flow_mod()
            fm.idle_timeout = 10

            # Filtro (Saliente)
            fm.match.nw_src = ip_pkt.srcip
            fm.match.nw_dst = ip_pkt.dstip
            fm.match.dl_type = 0x800  # IPv4
            fm.match.in_port = in_port

            # Acción (Saliente)
            fm.actions.append(of.ofp_action_dl_addr.set_src(PUBLIC_MAC))
            fm.actions.append(of.ofp_action_dl_addr.set_dst(mac_destino))
            fm.actions.append(of.ofp_action_output(port=PUBLIC_PORT))
            self.connection.send(fm)

            # Instalar Flujo Entrante (para respuesta)
            fm_back = of.ofp_flow_mod()
            fm_back.idle_timeout = 10

            # Filtro (Entrante)
            fm_back.match.nw_src = ip_pkt.dstip
            fm_back.match.nw_dst = ip_pkt.srcip
            fm_back.match.dl_type = 0x800  # IPv4
            fm_back.match.in_port = PUBLIC_PORT

            # Acción (Entrante)
            fm_back.actions.append(of.ofp_action_dl_addr.set_src(PRIVATE_MAC))
            fm_back.actions.append(of.ofp_action_dl_addr.set_dst(packet.src))
            fm_back.actions.append(of.ofp_action_output(port=in_port))
            self.connection.send(fm_back)

            # Reenviar paquete actual con MACs actualizadas (Los posteriores pasan por flujo)
            packet.src = PUBLIC_MAC
            packet.dst = mac_destino
            msg = of.ofp_packet_out()
            msg.data = packet.pack()
            msg.actions.append(of.ofp_action_output(port=PUBLIC_PORT))
            log_color(CYAN, f"ENVIANDO: {ip_pkt.srcip} → {ip_pkt.dstip} | MAC: {PUBLIC_MAC} → {mac_destino} | Out Port: {PUBLIC_PORT}")
            self.connection.send(msg)

        else:
            log_color(RED, f"NO MATCH: {ip_pkt.srcip} no pertenece a {PRIVATE_SUBNET}/{PRIVATE_MASK}")


def launch():

    def start_switch(event):
        log_color(YELLOW, f"Iniciando ProtoRouter para Switch {event.connection.dpid}")
        ProtoRouter(event.connection)

    core.openflow.addListenerByName("ConnectionUp", start_switch)
