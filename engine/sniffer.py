import collections
import logging
import random
import threading
import time
from typing import Dict, List, Optional, Tuple, Any

# Scapy imports with graceful exception handling
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, conf, AsyncSniffer
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

from engine.features import extract_features
from engine.firewall import AutonomousFirewallSupervisor
from engine import traffic_sim

logger = logging.getLogger("IPS.Sniffer")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")


class PacketIngestionEngine:
    """
    Non-blocking asynchronous packet ingestion and feature extraction worker.
    
    Supports:
    1. Live network adapter sniffing via Scapy (if root/Npcap available).
    2. Local loopback / synthetic packet pipeline with realistic background traffic,
       ensuring smooth operation on Windows dev machines without root privileges.
    3. Per-200ms tick metrics extraction:
       - Packets Per Second (PPS)
       - Inter-arrival delta (delta_t in ms)
       - TCP SYN ratio
       - Destination port Shannon entropy
    """

    def __init__(
        self,
        firewall: AutonomousFirewallSupervisor,
        mode: str = "auto",  # 'live', 'synthetic', or 'auto'
        interface: Optional[str] = None,
        max_recent_packets: int = 60,
    ):
        self.firewall = firewall
        self.mode = mode.lower()
        self.interface = interface
        self.max_recent_packets = max_recent_packets

        self.running: bool = False
        self.active_mode: str = "synthetic"  # 'live' or 'synthetic'

        # Thread-safe buffer for raw ingested packets
        self.lock = threading.Lock()
        self.packet_queue = collections.deque()
        self.recent_packets = collections.deque(maxlen=max_recent_packets)

        # Worker threads
        self.capture_thread: Optional[threading.Thread] = None
        self.synthetic_thread: Optional[threading.Thread] = None
        self.async_sniffer = None

        # Tick tracking
        self.last_tick_time: float = time.time()
        self.total_packets_seen: int = 0
        self.total_dropped_seen: int = 0

        # Latest extracted 200ms window metrics
        self.current_metrics: Dict[str, Any] = {
            "pps": 0.0,
            "delta_t_ms": 0.0,
            "syn_ratio": 0.0,
            "port_entropy": 0.0,
            "packet_count": 0,
            "dropped_count": 0,
            "top_talker": None,
        }

    def start(self) -> str:
        """Start packet capture worker based on selected mode."""
        self.running = True

        if self.mode in ("live", "auto") and SCAPY_AVAILABLE:
            try:
                logger.info("Attempting to initialize live Scapy AsyncSniffer...")
                self._start_live_sniffer()
                self.active_mode = "live"
                logger.info("Live packet capture worker started successfully.")
                return "live"
            except Exception as e:
                if self.mode == "live":
                    logger.error(f"Failed to start live sniffer: {e}")
                    raise
                logger.warning(
                    f"Live packet capture not available ({e}). Falling back to local synthetic pipeline."
                )

        # Fallback to local loopback/synthetic pipeline
        self.active_mode = "synthetic"
        self.synthetic_thread = threading.Thread(target=self._synthetic_worker, daemon=True)
        self.synthetic_thread.start()
        logger.info("Autonomous synthetic packet pipeline worker started.")
        return "synthetic"

    def stop(self) -> None:
        """Stop capture workers."""
        self.running = False
        if self.async_sniffer:
            try:
                self.async_sniffer.stop()
            except Exception:
                pass
            self.async_sniffer = None

    def _start_live_sniffer(self) -> None:
        """Initialize Scapy live sniffer."""
        kwargs = {
            "prn": self._handle_scapy_packet,
            "store": False,
        }
        if self.interface:
            kwargs["iface"] = self.interface

        self.async_sniffer = AsyncSniffer(**kwargs)
        self.async_sniffer.start()

    def _handle_scapy_packet(self, pkt) -> None:
        """Callback for incoming Scapy packets."""
        now = time.time()
        try:
            if not pkt.haslayer(IP):
                return

            ip_layer = pkt[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            size = len(pkt)
            proto = "OTHER"
            src_port = None
            dst_port = None
            flags = ""

            if pkt.haslayer(TCP):
                proto = "TCP"
                tcp_layer = pkt[TCP]
                src_port = tcp_layer.sport
                dst_port = tcp_layer.dport
                flags = str(tcp_layer.flags)
            elif pkt.haslayer(UDP):
                proto = "UDP"
                udp_layer = pkt[UDP]
                src_port = udp_layer.sport
                dst_port = udp_layer.dport
            elif pkt.haslayer(ICMP):
                proto = "ICMP"

            # Check firewall rule
            is_dropped = self.firewall.is_blocked(src_ip)
            action = "DROPPED" if is_dropped else "ALLOWED"
            if is_dropped:
                self.firewall.record_dropped_packet()

            packet_info = {
                "timestamp": now,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "proto": proto,
                "src_port": src_port,
                "dst_port": dst_port,
                "flags": flags,
                "size": size,
                "action": action,
            }

            with self.lock:
                self.packet_queue.append(packet_info)
                self.recent_packets.append(packet_info)
                self.total_packets_seen += 1
                if is_dropped:
                    self.total_dropped_seen += 1

        except Exception as e:
            logger.debug(f"Error parsing packet: {e}")

    def _stamp_and_enqueue(self, packets: List[Dict[str, Any]]) -> None:
        """Apply current firewall verdict to each packet and queue it for the next tick."""
        with self.lock:
            for pkt in packets:
                dropped = self.firewall.is_blocked(pkt["src_ip"])
                pkt["action"] = "DROPPED" if dropped else "ALLOWED"
                if dropped:
                    self.firewall.record_dropped_packet()
                    self.total_dropped_seen += 1
                self.packet_queue.append(pkt)
                self.recent_packets.append(pkt)
                self.total_packets_seen += 1

    def _synthetic_worker(self) -> None:
        """
        SIMULATED background traffic (browsing, API calls, DNS, SSH).
        Used when live capture is unavailable. Clearly labelled mode='synthetic'.
        """
        while self.running:
            self._stamp_and_enqueue(traffic_sim.normal_batch(random, time.time()))
            time.sleep(random.uniform(0.12, 0.22))

    def inject_burst(self, count: int = 150, src_ip: Optional[str] = None) -> None:
        """Inject an instantaneous high-volume burst of packets (SIMULATED)."""
        ip = src_ip or "203.0.113.50"
        self._stamp_and_enqueue(traffic_sim.burst_packets(random, time.time(), count, ip))
        logger.warning(f"[INJECTION] Injected burst of {count} packets from {ip}")

    def inject_syn_flood(self, count: int = 180, src_ip: str = "198.51.100.42") -> None:
        """Inject a simulated TCP SYN Flood attack."""
        self._stamp_and_enqueue(traffic_sim.syn_flood_packets(random, time.time(), count, src_ip))
        logger.warning(f"[INJECTION] Injected SYN Flood attack ({count} pkts) from {src_ip}")

    def inject_port_scan(self, count: int = 120, src_ip: str = "203.0.113.88") -> None:
        """Inject a simulated port-scan (many destination ports)."""
        self._stamp_and_enqueue(traffic_sim.port_scan_packets(random, time.time(), count, src_ip))
        logger.warning(f"[INJECTION] Injected port scan ({count} probes across ports) from {src_ip}")

    def tick(self) -> Dict[str, Any]:
        """
        Process the packets of the last window and return the feature dictionary
        (PPS, inter-arrival delta, SYN ratio, port entropy, top-talker stats...).
        Feature maths lives in engine.features so tests can use it directly.
        """
        now = time.time()
        delta_tick = max(0.001, now - self.last_tick_time)
        self.last_tick_time = now

        with self.lock:
            packets = list(self.packet_queue)
            self.packet_queue.clear()

        self.current_metrics = extract_features(packets, delta_tick, mode=self.active_mode)
        return self.current_metrics

    def get_recent_packets(self, limit: int = 25) -> List[Dict[str, Any]]:
        """Return the most recent captured packets."""
        with self.lock:
            items = list(self.recent_packets)
        return items[-limit:]
