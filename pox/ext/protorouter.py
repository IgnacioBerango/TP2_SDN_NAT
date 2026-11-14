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

H1_MAC = EthAddr("00:00:00:00:00:01")       # MAC del host externo (TODO: resolver mediante ARP)

# TODO: Cambiar cuando tengamos la tabla ARP dinámica.
HOSTS_PRIVADOS = {
    IPAddr("192.168.1.2"): (EthAddr("00:00:00:00:00:02"), 2),
    IPAddr("192.168.1.3"): (EthAddr("00:00:00:00:00:03"), 3),
    IPAddr("192.168.1.4"): (EthAddr("00:00:00:00:00:04"), 4),
    IPAddr("192.168.1.5"): (EthAddr("00:00:00:00:00:05"), 5),
}


class ProtoRouter(object):
    def __init__(self, connection):
        self.connection = connection
        self.arp_table = {} # (IP de interfaz del NAT, IP del vecino) -> (MAC del vecino, puerto).

        self.nat_table_out = {} # para saliente (h a s)
        self.nat_table_in = {} # para entrante (s a h)
        self.used_nat_ports = set()
        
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
        self.arp_table[(interface_ip, ip)] = (mac, in_port)
        log_color(GREEN, f"ARP APRENDIDO: {ip} → {mac} | Interfaz: {interface_ip} | Puerto: {in_port}")

    def handle_arp(self, event):
        arp_pkt = event.parsed.payload
        if not isinstance(arp_pkt, arp) or not arp_pkt.parsed:
            log.warning("[DROP] Paquete ARP incompleto o no reconocido.")
            return
        if arp_pkt.hwtype != arp.HW_TYPE_ETHERNET or \
                arp_pkt.prototype != arp.PROTO_TYPE_IP:
            return

        if arp_pkt.opcode == arp.REPLY:
            self.learn_arp(arp_pkt.protosrc, arp_pkt.hwsrc, event.port)
            return
        if arp_pkt.opcode != arp.REQUEST:
            return

        if event.port == PUBLIC_PORT:
            interface_ip, interface_mac = PUBLIC_IP, PUBLIC_MAC
        else:
            interface_ip, interface_mac = PRIVATE_IP, PRIVATE_MAC

        # Solo anunciamos la IP propia del lado donde llegó la consulta.
        if arp_pkt.protodst != interface_ip:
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

    def handle_ip(self, event):
        packet = event.parsed
        ip_pkt = packet.payload
        in_port = event.port

        log_color(
            YELLOW, f"RECIBIDO: {ip_pkt.srcip} → {ip_pkt.dstip} | "
            f"MAC: {packet.src} → {packet.dst} | In Port: {in_port}")

        if ip_pkt.srcip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK) and \
                ip_pkt.dstip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK):
            mac_destino, puerto_destino = HOSTS_PRIVADOS[ip_pkt.dstip]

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

            # este chequeo podríamos moverlo al 'elif' como condición si después queremos permitir el uso de ping en otro if
            if ip_pkt.protocol != ip_pkt.TCP_PROTOCOL and ip_pkt.protocol != ip_pkt.UDP_PROTOCOL:
                return

            tp_segment = ip_pkt.payload
            # TODO:
            # paquete en buffer, mando ARP Request y espero ARP reply si no conozco la MAC del servidor
            # si la conozco:
            #
            # me fijo en tabla NAT si hay una regla de traducción para este flujo, si no está la creo, si está uso los datos
            # (asumo por alguna particularidad puede pasar que entre un paquete que ya tiene entrada)
            if (ip_pkt.protocol, ip_pkt.srcip, tp_segment.srcport) not in self.nat_table_out:
                self.nat_table_out[(ip_pkt.protocol, ip_pkt.srcip, tp_segment.srcport)] = (PUBLIC_IP, 30000)
                                                                                                      #####
                                                                                                      #OJO
                self.nat_table_in[(ip_pkt.protocol, PUBLIC_IP, 30000)] = (ip_pkt.srcip, tp_segment.srcport)
                                                               #####
                                                               #OJO
            
            # TODO: sistema para chequear asignación de puertos, imagino set de los que están en uso, agarro uno del rango y sin usar
            # -> incluye forma de identificar cuando: se libera un flujo -> se libera una entrada -> se libera un puerto

            # Instalar Flujo Saliente
            fm = of.ofp_flow_mod()
            fm.idle_timeout = 10

            # Filtro (Saliente)
            fm.match.dl_type = 0x800  # IPv4
            fm.match.in_port = in_port
            fm.match.protocol = ip_pkt.protocol # Matchea con el protocolo
            fm.match.nw_src = ip_pkt.srcip
            fm.match.nw_dst = ip_pkt.dstip
            fm.match.tp_src = tp_segment.srcport
            fm.match.tp_dst = tp_segment.dstport

            # Acción (Saliente)
            fm.actions.append(of.ofp_action_dl_addr.set_src(PUBLIC_MAC))
            fm.actions.append(of.ofp_action_dl_addr.set_dst(H1_MAC)) # TODO: usar MAC dinámica

            fm.actions.append(of.ofp_action_nw_addr.set_src(PUBLIC_IP)) # TODO: obtener de tabla
            fm.actions.append(of.ofp_action_tp_port.set_src(30000)) # TODO: obtener de tabla
            
            fm.actions.append(of.ofp_action_output(port=PUBLIC_PORT))
            self.connection.send(fm)

            # Instalar Flujo Entrante (para respuesta)
            fm_back = of.ofp_flow_mod()
            fm_back.idle_timeout = 10

            # Filtro (Entrante)
            fm_back.match.dl_type = 0x800  # IPv4
            fm_back.match.in_port = PUBLIC_PORT
            fm_back.match.protocol = ip_pkt.protocol
            fm_back.match.nw_src = ip_pkt.dstip
            fm_back.match.nw_dst = PUBLIC_IP
            fm_back.match.tp_src = tp_segment.dstport
            fm_back.match.tp_dst = 30000 # TODO: obtener de tabla

            # Acción (Entrante)
            fm_back.actions.append(of.ofp_action_dl_addr.set_src(PRIVATE_MAC))
            fm_back.actions.append(of.ofp_action_dl_addr.set_dst(packet.src))

            fm_back.actions.append(of.ofp_action.nw_addr.set_dst(ip_pkt.srcip)) # obtener de tabla?
            fm_back.actions.append(of.ofp_action.tp_port.set_dst(tp_segment.srcport)) # obtener de tabla?

            fm_back.actions.append(of.ofp_action_output(port=in_port))

            self.connection.send(fm_back)


            # Reenviar paquete actual con MACs actualizadas (Los posteriores pasan por flujo)
            packet.src = PUBLIC_MAC
            packet.payload.srcip = PUBLIC_IP # Agregamos la dirección IP del router al paquete
            packet.dst = H1_MAC # TODO: usar MAC dinámica

            # TODO: mismo procedimiento que las actions del flujo saliente
            packet.payload.payload.srcport = 30000 #TODO: usar la tabla

            msg = of.ofp_packet_out()
            msg.data = packet.pack()
            msg.actions.append(of.ofp_action_output(port=PUBLIC_PORT))
            log_color(CYAN, f"ENVIANDO: {ip_pkt.srcip} → {ip_pkt.dstip} | MAC: {PUBLIC_MAC} → {H1_MAC} | Out Port: {PUBLIC_PORT}")
            self.connection.send(msg)

        else:
            log_color(RED, f"NO MATCH: {ip_pkt.srcip} no pertenece a {PRIVATE_SUBNET}/{PRIVATE_MASK}")


def launch():

    def start_switch(event):
        log_color(YELLOW, f"Iniciando ProtoRouter para Switch {event.connection.dpid}")
        ProtoRouter(event.connection)

    core.openflow.addListenerByName("ConnectionUp", start_switch)
