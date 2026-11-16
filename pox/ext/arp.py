import time

from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp
from pox.lib.recoco import Timer

# TODO: crear archivo de configuracion para constantes.
PRIVATE_SUBNET = IPAddr("192.168.1.0")
PRIVATE_MASK = 24
PRIVATE_IP = IPAddr("192.168.1.254")
PUBLIC_IP = IPAddr("200.0.0.254")
PRIVATE_MAC = EthAddr("00:00:00:bb:bb:bb")
PUBLIC_MAC = EthAddr("00:00:00:aa:aa:aa")
PUBLIC_PORT = 1
ARP_ENTRY_TTL = 60
ARP_REQUEST_TIMEOUT = 1
ARP_MAX_RETRIES = 3

log = core.getLogger()
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RESET = "\033[0m"


def _log_color(color, msg):
    log.info(f"{color}{msg}{RESET}")


class ArpManager(object):
    def __init__(self, connection):
        self.connection = connection
        # (IP de interfaz del NAT, IP del vecino) -> (MAC, puerto, timestamp)
        self.table = {}
        # IP -> {"events": [PacketIn], "retries": int, "timer": Timer}
        self.pending = {}

    def handle_arp(self, event):
        arp_pkt = event.parsed.payload
        if not isinstance(arp_pkt, arp) or not arp_pkt.parsed:
            log.warning("[DROP] Paquete ARP incompleto o no reconocido.")
            return []
        if (
            arp_pkt.hwtype != arp.HW_TYPE_ETHERNET
            or arp_pkt.prototype != arp.PROTO_TYPE_IP
            or arp_pkt.opcode not in (arp.REQUEST, arp.REPLY)
        ):
            return []

        release_events = self._learn_arp(arp_pkt.protosrc, arp_pkt.hwsrc, event.port)

        if arp_pkt.opcode == arp.REPLY:
            if self._ip_is_for_private_host(arp_pkt.protodst, event.port):
                self._forward_reply(event, event.port)
            return release_events

        if arp_pkt.opcode == arp.REQUEST:
            interface_ip, interface_mac = self._get_interface_for_port(event.port)

            if arp_pkt.protodst == interface_ip:
                self._send_arp_reply(arp_pkt, event.port, interface_ip, interface_mac)

            elif self._ip_is_for_private_host(arp_pkt.protodst, event.port):
                self._forward_request(event, event.port)

        return release_events

    def resolve_mac(self, ip, event):
        """Devuelve (mac, puerto) o encola el evento mientras resuelve la IP."""
        if event is None:
            raise ValueError("resolve_mac requiere el evento PacketIn pendiente")

        entry = self._lookup_mac_and_port(ip)
        if entry is not None:
            return entry

        pending = self.pending.get(ip)
        if pending is None:
            pending = {"events": [], "retries": 0, "timer": None}
            self.pending[ip] = pending
            first_request = True
        else:
            first_request = False

        pending["events"].append(event)
        if first_request:
            self._send_request_and_schedule_timeout(ip)
        return None

    # ------------- Metodos privados -----------------------

    # Logica principal de ARP

    def _learn_arp(self, ip, mac, in_port):
        """Punto de integración para registrar o actualizar un vecino ARP."""
        if ip == IPAddr("0.0.0.0") or ip in (PRIVATE_IP, PUBLIC_IP):
            return []

        interface_ip = PUBLIC_IP if in_port == PUBLIC_PORT else PRIVATE_IP

        self.table[(interface_ip, ip)] = (mac, in_port, time.time())

        _log_color(
            GREEN,
            f"ARP APRENDIDO: {ip} -> {mac} | Interfaz: {interface_ip} | Puerto: {in_port}",
        )

        return self._release_pending_events(ip)

    def _send_arp_reply(self, arp_pkt, out_port, interface_ip, interface_mac):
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
        msg.actions.append(of.ofp_action_output(port=out_port))
        self.connection.send(msg)
        _log_color(
            CYAN,
            f"ARP RESPUESTA: {interface_ip} -> {arp_pkt.protosrc} | Puerto: {out_port}",
        )
        return []

    def _send_arp_request(self, ip):
        """Arma y envía un ARP Request por la interfaz que corresponde a la ip."""
        interface_ip, interface_mac = self._get_interface_for_ip(ip)

        req = arp()
        req.opcode = arp.REQUEST
        req.protosrc = interface_ip
        req.hwsrc = interface_mac
        req.protodst = ip
        req.hwdst = EthAddr("00:00:00:00:00:00")

        frame = ethernet()
        frame.type = ethernet.ARP_TYPE
        frame.src = interface_mac
        frame.dst = EthAddr("ff:ff:ff:ff:ff:ff")
        frame.payload = req

        if self._is_private_ip(ip):
            out_ports = (
                self._get_private_ports()
            )  # probamos en todos los privados
        else:
            out_ports = [PUBLIC_PORT]

        msg = of.ofp_packet_out()
        msg.data = frame.pack()
        for port in out_ports:
            msg.actions.append(of.ofp_action_output(port=port))
        self.connection.send(msg)
        _log_color(
            CYAN,
            f"ARP REQUEST: quién tiene {ip}? | Desde: {interface_ip} | Puertos: {out_ports}",
        )

    def _forward_request(self, event, in_port):
        private_ports = [
            port
            for port in self._get_private_ports()
            if port != in_port
        ]
        if not private_ports:
            return

        msg = of.ofp_packet_out(data=event.ofp)
        for out_port in private_ports:
            msg.actions.append(of.ofp_action_output(port=out_port))
        self.connection.send(msg)

        arp_pkt = event.parsed.payload
        _log_color(
            CYAN,
            f"ARP REQUEST REENVIADO: {arp_pkt.protosrc} pregunta por "
            f"{arp_pkt.protodst} | In Port: {in_port} | Out Ports: {private_ports}",
        )

    def _forward_reply(self, event, in_port):
        arp_pkt = event.parsed.payload
        entry = self._lookup_mac_and_port(arp_pkt.protodst)
        if entry is None:
            _log_color(
                RED,
                f"[DROP] ARP reply para {arp_pkt.protodst}: "
                "no está en la tabla ARP",
            )
            return

        _, out_port = entry
        msg = of.ofp_packet_out(data=event.ofp)
        msg.actions.append(of.ofp_action_output(port=out_port))
        self.connection.send(msg)
        _log_color(
            CYAN,
            f"ARP REPLY ENTREGADO: {arp_pkt.protosrc} -> "
            f"{arp_pkt.protodst} | In Port: {in_port} | Out Port: {out_port}",
        )

    def _release_pending_events(self, ip):
        pending = self.pending.pop(ip, None)
        if pending is None:
            return []
        if pending["timer"] is not None:
            pending["timer"].cancel()
        return pending["events"]

    def _send_request_and_schedule_timeout(self, ip):
        pending = self.pending[ip]
        pending["retries"] += 1
        self._send_arp_request(ip)
        pending["timer"] = Timer(
            ARP_REQUEST_TIMEOUT,
            self._handle_resolution_timeout,
            args=[ip],
        )

    def _handle_resolution_timeout(self, ip):
        pending = self.pending.get(ip)
        if pending is None:
            return  # ya se resolvio o se descarto
        if pending["retries"] < ARP_MAX_RETRIES:
            _log_color(
                YELLOW,
                f"ARP REINTENTO {pending['retries'] + 1}/{ARP_MAX_RETRIES}: {ip}",
            )
            self._send_request_and_schedule_timeout(ip)
        else:
            _log_color(
                RED,
                f"ARP SIN RESPUESTA: {ip} -> "
                f"se descartan {len(pending['events'])} pendientes",
            )
            del self.pending[ip]

    # Utilidad

    def _lookup_mac_and_port(self, ip):
        """Devuelve (mac, port) si la entrada existe y no expiró. None en caso contrario."""
        interface_ip, _ = self._get_interface_for_ip(ip)
        entry = self.table.get((interface_ip, ip))
        if entry is None:
            return None
        mac, port, ts = entry
        if time.time() - ts > ARP_ENTRY_TTL:
            del self.table[(interface_ip, ip)]
            _log_color(YELLOW, f"ARP EXPIRADO: {ip}")
            return None
        return mac, port

    def _get_private_ports(self):
        """Devuelve los puertos físicos privados del switch."""
        return [
            p.port_no
            for p in self.connection.features.ports
            if p.port_no < of.OFPP_MAX and p.port_no != PUBLIC_PORT
        ]

    def _get_interface_for_port(self, port):
        if port == PUBLIC_PORT:
            return PUBLIC_IP, PUBLIC_MAC
        return PRIVATE_IP, PRIVATE_MAC

    def _get_interface_for_ip(self, ip):
        """Devuelve la IP y MAC del NAT que corresponden a la red de ip."""
        if self._is_private_ip(ip):
            return PRIVATE_IP, PRIVATE_MAC
        return PUBLIC_IP, PUBLIC_MAC

    def _ip_is_for_private_host(self, ip, in_port):
        """Devuelve True si la IP es de un host privado (no del NAT)."""
        return in_port != PUBLIC_PORT and self._is_private_ip(ip) and ip != PRIVATE_IP

    def _is_private_ip(self, ip):
        return ip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK)