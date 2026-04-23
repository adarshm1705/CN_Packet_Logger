from pox.core import core
import pox.openflow.libopenflow_01 as of

from pox.lib.packet import ipv4, tcp, udp, icmp

log = core.getLogger()

def _handle_PacketIn(event):
    packet = event.parsed

    if not packet.parsed:
        return

    ip_pkt = packet.find('ipv4')

    if ip_pkt:
        log.info("---- Packet Captured ----")
        log.info("Source IP: %s", ip_pkt.srcip)
        log.info("Destination IP: %s", ip_pkt.dstip)

        if packet.find('tcp'):
            tcp_pkt = packet.find('tcp')
            log.info("Protocol: TCP | Src Port: %s | Dst Port: %s",
                     tcp_pkt.srcport, tcp_pkt.dstport)

        elif packet.find('udp'):
            udp_pkt = packet.find('udp')
            log.info("Protocol: UDP | Src Port: %s | Dst Port: %s",
                     udp_pkt.srcport, udp_pkt.dstport)

        elif packet.find('icmp'):
            log.info("Protocol: ICMP (Ping)")

        else:
            log.info("Protocol: Other")

        log.info("--------------------------\n")

    # 🔥 ALWAYS FORWARD (this prevents connection drop)
    msg = of.ofp_packet_out()
    msg.data = event.ofp
    msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
    event.connection.send(msg)


def launch():
    core.openflow.addListenerByName("PacketIn", _handle_PacketIn)
    log.info("Packet Logger Started 🚀")
