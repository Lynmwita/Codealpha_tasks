#!/usr/bin/env python3
"""
Network Packet Capture Tool with GUI
Beautiful interface for capturing and analyzing network traffic
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Ether
from datetime import datetime
import threading

class PacketCaptureGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("🌐 Network Packet Capture Tool")
        self.root.geometry("1400x900")
        self.root.configure(bg="#1a1a2e")
        
        # Variables
        self.is_capturing = False
        self.packet_count = 0
        self.stats = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'ARP': 0, 'Other': 0}
        
        self.setup_ui()
        
    def setup_ui(self):
        """Setup the user interface"""
        
        # Header Frame
        header_frame = tk.Frame(self.root, bg="#16213e", height=120)
        header_frame.pack(fill=tk.X, pady=(0, 10))
        header_frame.pack_propagate(False)
        
        # Title
        title_label = tk.Label(
            header_frame, 
            text="🌐 Network Packet Capture", 
            font=("Arial", 32, "bold"),
            bg="#16213e",
            fg="#00ff88"
        )
        title_label.pack(pady=10)
        
        subtitle_label = tk.Label(
            header_frame,
            text="Real-time packet analysis and monitoring",
            font=("Arial", 14),
            bg="#16213e",
            fg="#aaaaaa"
        )
        subtitle_label.pack()
        
        # Main Container
        main_container = tk.Frame(self.root, bg="#1a1a2e")
        main_container.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # Left Panel - Controls and Stats
        left_panel = tk.Frame(main_container, bg="#16213e", width=350)
        left_panel.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        left_panel.pack_propagate(False)
        
        # Control Panel
        control_frame = tk.LabelFrame(
            left_panel,
            text="⚙️ Capture Controls",
            font=("Arial", 14, "bold"),
            bg="#16213e",
            fg="#00ff88",
            bd=2,
            relief=tk.GROOVE
        )
        control_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Interface
        tk.Label(
            control_frame,
            text="Network Interface:",
            font=("Arial", 11),
            bg="#16213e",
            fg="#ffffff"
        ).pack(anchor=tk.W, padx=10, pady=(10, 5))
        
        self.interface_entry = tk.Entry(
            control_frame,
            font=("Arial", 11),
            bg="#2a2a3e",
            fg="#ffffff",
            insertbackground="#00ff88",
            bd=0,
            relief=tk.FLAT
        )
        self.interface_entry.pack(fill=tk.X, padx=10, pady=(0, 10))
        self.interface_entry.insert(0, "All interfaces")
        
        # Filter
        tk.Label(
            control_frame,
            text="BPF Filter:",
            font=("Arial", 11),
            bg="#16213e",
            fg="#ffffff"
        ).pack(anchor=tk.W, padx=10, pady=(5, 5))
        
        self.filter_entry = tk.Entry(
            control_frame,
            font=("Arial", 11),
            bg="#2a2a3e",
            fg="#ffffff",
            insertbackground="#00ff88",
            bd=0,
            relief=tk.FLAT
        )
        self.filter_entry.pack(fill=tk.X, padx=10, pady=(0, 10))
        self.filter_entry.insert(0, "")
        
        # Packet Count
        tk.Label(
            control_frame,
            text="Packet Limit (0 = unlimited):",
            font=("Arial", 11),
            bg="#16213e",
            fg="#ffffff"
        ).pack(anchor=tk.W, padx=10, pady=(5, 5))
        
        self.count_entry = tk.Entry(
            control_frame,
            font=("Arial", 11),
            bg="#2a2a3e",
            fg="#ffffff",
            insertbackground="#00ff88",
            bd=0,
            relief=tk.FLAT
        )
        self.count_entry.pack(fill=tk.X, padx=10, pady=(0, 15))
        self.count_entry.insert(0, "0")
        
        # Start/Stop Buttons
        button_frame = tk.Frame(control_frame, bg="#16213e")
        button_frame.pack(fill=tk.X, padx=10, pady=(0, 15))
        
        self.start_button = tk.Button(
            button_frame,
            text="▶ Start Capture",
            font=("Arial", 12, "bold"),
            bg="#00ff88",
            fg="#000000",
            activebackground="#00cc66",
            bd=0,
            relief=tk.FLAT,
            cursor="hand2",
            command=self.start_capture
        )
        self.start_button.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        
        self.stop_button = tk.Button(
            button_frame,
            text="⏹ Stop",
            font=("Arial", 12, "bold"),
            bg="#ff4444",
            fg="#ffffff",
            activebackground="#cc0000",
            bd=0,
            relief=tk.FLAT,
            cursor="hand2",
            state=tk.DISABLED,
            command=self.stop_capture
        )
        self.stop_button.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(5, 0))
        
        # Clear Button
        self.clear_button = tk.Button(
            control_frame,
            text="🗑 Clear Display",
            font=("Arial", 11),
            bg="#444466",
            fg="#ffffff",
            activebackground="#333355",
            bd=0,
            relief=tk.FLAT,
            cursor="hand2",
            command=self.clear_display
        )
        self.clear_button.pack(fill=tk.X, padx=10, pady=(0, 15))
        
        # Statistics Panel
        stats_frame = tk.LabelFrame(
            left_panel,
            text="📊 Statistics",
            font=("Arial", 14, "bold"),
            bg="#16213e",
            fg="#00ff88",
            bd=2,
            relief=tk.GROOVE
        )
        stats_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Total Packets
        self.total_label = tk.Label(
            stats_frame,
            text="Total Packets: 0",
            font=("Arial", 16, "bold"),
            bg="#16213e",
            fg="#ffffff"
        )
        self.total_label.pack(pady=15)
        
        # Protocol Stats
        self.tcp_label = self.create_stat_label(stats_frame, "TCP", "#3b82f6")
        self.udp_label = self.create_stat_label(stats_frame, "UDP", "#10b981")
        self.icmp_label = self.create_stat_label(stats_frame, "ICMP", "#f59e0b")
        self.arp_label = self.create_stat_label(stats_frame, "ARP", "#8b5cf6")
        self.other_label = self.create_stat_label(stats_frame, "Other", "#6b7280")
        
        # Status
        self.status_label = tk.Label(
            left_panel,
            text="⏸ Ready to capture",
            font=("Arial", 12, "bold"),
            bg="#16213e",
            fg="#ffaa00",
            pady=10
        )
        self.status_label.pack(fill=tk.X, padx=10, pady=10)
        
        # Right Panel - Packet Display
        right_panel = tk.Frame(main_container, bg="#16213e")
        right_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # Packet Display Label
        display_label = tk.Label(
            right_panel,
            text="📦 Captured Packets",
            font=("Arial", 16, "bold"),
            bg="#16213e",
            fg="#00ff88"
        )
        display_label.pack(pady=10)
        
        # Scrolled Text for Packets
        self.packet_display = scrolledtext.ScrolledText(
            right_panel,
            font=("Courier New", 10),
            bg="#0f0f1e",
            fg="#00ff88",
            insertbackground="#00ff88",
            bd=0,
            relief=tk.FLAT,
            wrap=tk.WORD
        )
        self.packet_display.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        
        # Configure text tags for colors
        self.packet_display.tag_config("header", foreground="#ffaa00", font=("Courier New", 10, "bold"))
        self.packet_display.tag_config("tcp", foreground="#3b82f6")
        self.packet_display.tag_config("udp", foreground="#10b981")
        self.packet_display.tag_config("icmp", foreground="#f59e0b")
        self.packet_display.tag_config("arp", foreground="#8b5cf6")
        self.packet_display.tag_config("timestamp", foreground="#aaaaaa")
        
    def create_stat_label(self, parent, protocol, color):
        """Create a colored statistics label"""
        frame = tk.Frame(parent, bg="#16213e")
        frame.pack(fill=tk.X, padx=15, pady=5)
        
        color_box = tk.Label(frame, bg=color, width=3, height=1)
        color_box.pack(side=tk.LEFT, padx=(0, 10))
        
        label = tk.Label(
            frame,
            text=f"{protocol}: 0",
            font=("Arial", 12),
            bg="#16213e",
            fg="#ffffff",
            anchor=tk.W
        )
        label.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        return label
    
    def start_capture(self):
        """Start packet capture"""
        if self.is_capturing:
            return
        
        self.is_capturing = True
        self.packet_count = 0
        self.stats = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'ARP': 0, 'Other': 0}
        
        # Update UI
        self.start_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.status_label.config(text="▶ Capturing packets...", fg="#00ff88")
        
        # Get parameters
        interface = self.interface_entry.get()
        if interface == "All interfaces":
            interface = None
        
        filter_str = self.filter_entry.get()
        if not filter_str:
            filter_str = None
            
        try:
            count = int(self.count_entry.get())
        except:
            count = 0
        
        # Start capture in thread
        capture_thread = threading.Thread(
            target=self.capture_packets,
            args=(interface, filter_str, count),
            daemon=True
        )
        capture_thread.start()
    
    def stop_capture(self):
        """Stop packet capture"""
        self.is_capturing = False
        self.start_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
        self.status_label.config(text="⏹ Capture stopped", fg="#ff4444")
    
    def capture_packets(self, interface, filter_str, count):
        """Capture packets in background thread"""
        try:
            def packet_handler(packet):
                if not self.is_capturing:
                    return False
                self.process_packet(packet)
                if count > 0 and self.packet_count >= count:
                    return False
                return True
            
            sniff(
                iface=interface,
                prn=packet_handler,
                filter=filter_str,
                store=False,
                stop_filter=lambda x: not self.is_capturing
            )
            
        except PermissionError:
            self.root.after(0, lambda: messagebox.showerror(
                "Permission Error",
                "Administrator/root privileges required!\n\nRun as:\n- Windows: Right-click → Run as Administrator\n- Linux/Mac: sudo python script.py"
            ))
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror(
                "Error",
                f"Capture error: {str(e)}"
            ))
        finally:
            self.root.after(0, self.stop_capture)
    
    def process_packet(self, packet):
        """Process and display captured packet"""
        self.packet_count += 1
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        
        # Build packet info
        packet_info = f"\n{'='*80}\n"
        packet_info += f"[{timestamp}] Packet #{self.packet_count}\n"
        packet_info += f"{'='*80}\n"
        
        protocol = "Other"
        
        # Ethernet
        if packet.haslayer(Ether):
            eth = packet[Ether]
            packet_info += f"Ethernet: {eth.src} → {eth.dst}\n"
        
        # IP Layer
        if packet.haslayer(IP):
            ip = packet[IP]
            src_port = getattr(packet, 'sport', 'N/A')
            dst_port = getattr(packet, 'dport', 'N/A')
            packet_info += f"IP: {ip.src}:{src_port} → {ip.dst}:{dst_port}\n"
            packet_info += f"    Protocol: {ip.proto}, TTL: {ip.ttl}, Length: {ip.len}\n"
            
            # TCP
            if packet.haslayer(TCP):
                protocol = "TCP"
                tcp = packet[TCP]
                flags = tcp.sprintf('%TCP.flags%')
                packet_info += f"TCP: Flags={flags}, Seq={tcp.seq}, Ack={tcp.ack}, Window={tcp.window}\n"
                
                if tcp.payload:
                    payload = bytes(tcp.payload)
                    if len(payload) > 0:
                        packet_info += f"    Payload: {payload[:50]}{'...' if len(payload) > 50 else ''}\n"
            
            # UDP
            elif packet.haslayer(UDP):
                protocol = "UDP"
                udp = packet[UDP]
                packet_info += f"UDP: Length={udp.len}, Checksum={hex(udp.chksum)}\n"
                
                if udp.payload:
                    payload = bytes(udp.payload)
                    if len(payload) > 0:
                        packet_info += f"    Payload: {payload[:50]}{'...' if len(payload) > 50 else ''}\n"
            
            # ICMP
            elif packet.haslayer(ICMP):
                protocol = "ICMP"
                icmp = packet[ICMP]
                packet_info += f"ICMP: Type={icmp.type}, Code={icmp.code}\n"
        
        # ARP
        elif packet.haslayer(ARP):
            protocol = "ARP"
            arp = packet[ARP]
            op = "Request" if arp.op == 1 else "Reply"
            packet_info += f"ARP {op}: {arp.psrc} ({arp.hwsrc}) → {arp.pdst} ({arp.hwdst})\n"
        
        # Update stats
        self.stats[protocol] = self.stats.get(protocol, 0) + 1
        
        # Update GUI
        self.root.after(0, self.update_display, packet_info, protocol)
    
    def update_display(self, packet_info, protocol):
        """Update the display with new packet info"""
        # Update packet display
        self.packet_display.insert(tk.END, packet_info)
        
        # Color code by protocol
        tag = protocol.lower()
        start_line = self.packet_display.index("end-1c linestart")
        self.packet_display.tag_add(tag, start_line, "end-1c")
        
        # Auto-scroll
        self.packet_display.see(tk.END)
        
        # Update statistics
        self.total_label.config(text=f"Total Packets: {self.packet_count}")
        self.tcp_label.config(text=f"TCP: {self.stats['TCP']}")
        self.udp_label.config(text=f"UDP: {self.stats['UDP']}")
        self.icmp_label.config(text=f"ICMP: {self.stats['ICMP']}")
        self.arp_label.config(text=f"ARP: {self.stats['ARP']}")
        self.other_label.config(text=f"Other: {self.stats['Other']}")
    
    def clear_display(self):
        """Clear the packet display"""
        self.packet_display.delete(1.0, tk.END)
        self.packet_count = 0
        self.stats = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'ARP': 0, 'Other': 0}
        
        self.total_label.config(text="Total Packets: 0")
        self.tcp_label.config(text="TCP: 0")
        self.udp_label.config(text="UDP: 0")
        self.icmp_label.config(text="ICMP: 0")
        self.arp_label.config(text="ARP: 0")
        self.other_label.config(text="Other: 0")

def main():
    root = tk.Tk()
    app = PacketCaptureGUI(root)
    root.mainloop()

if __name__ == '__main__':
    main()