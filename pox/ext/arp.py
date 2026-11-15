import time

from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp
from pox.lib.recoco import Timer

from nat_config import (
    PRIVATE_IP,
    PUBLIC_IP,
    PRIVATE_MAC,
    PUBLIC_MAC,
    PUBLIC_PORT,
)

log = core.getLogger()
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RESET = "\033[0m"


def log_color(color, msg):
    log.info(f"{color}{msg}{RESET}")


class Arp(object):
    def __init__(self, connection):
        self.connection = connection
        self.table = {}

    def handle_arp(self, event):
        arp_pkt = event.parsed.payload
        if not isinstance(arp_pkt, arp) or not arp_pkt.parsed:
            log.warning("[DROP] Paquete ARP incompleto o no reconocido.")
            return
        if (
            arp_pkt.hwtype != arp.HW_TYPE_ETHERNET
            or arp_pkt.prototype != arp.PROTO_TYPE_IP
        ):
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
        log_color(
            CYAN,
            f"ARP RESPUESTA: {interface_ip} → {arp_pkt.protosrc} | Puerto: {event.port}",
        )

    def learn_arp(self, ip, mac, in_port):
        """Punto de integración para registrar o actualizar un vecino ARP."""
        if ip == IPAddr("0.0.0.0") or ip in (PRIVATE_IP, PUBLIC_IP):
            return

        interface_ip = PUBLIC_IP if in_port == PUBLIC_PORT else PRIVATE_IP

        self.table[(interface_ip, ip)] = (mac, in_port)

        log_color(
            GREEN,
            f"ARP APRENDIDO: {ip} → {mac} | Interfaz: {interface_ip} | Puerto: {in_port}",
        )
