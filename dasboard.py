# On importe la librairie Streamlit pour créer l'interface web interactive
import streamlit as st  

# On importe pandas pour manipuler et analyser les données sous forme de tableaux (DataFrames)
import pandas as pd  

# On importe Plotly pour créer des graphiques interactifs
import plotly.express as px  
import plotly.graph_objects as go  

# On importe Scapy, qui permet de capturer et d'analyser les paquets réseau
from scapy.all import *  

# On importe defaultdict, une version améliorée de dictionnaire qui crée automatiquement des valeurs par défaut
from collections import defaultdict  

# On importe le module time pour gérer les temporisations et mesurer le temps écoulé
import time  

# On importe datetime pour manipuler les dates et heures
from datetime import datetime  

# On importe threading pour exécuter plusieurs tâches en parallèle (ex : capture de paquets en arrière-plan)
import threading  

# On importe warnings pour gérer les avertissements de Python (et éviter d'afficher des messages gênants)
import warnings  

# On importe logging pour écrire des messages de suivi et débogage dans la console
import logging  

# On importe des types pour le typage statique (utile pour préciser le type de variables dans les fonctions)
from typing import Dict, List, Optional  

# On importe socket pour travailler avec les adresses IP et les ports réseau
import socket



# Configuration du logging (mettre ici, tout de suite après les imports)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class PacketProcessor:
    """Process and analyze network packets"""

    def __init__(self):
        self.protocol_map = {
            1: 'ICMP',
            6: 'TCP',
            17: 'UDP'
        }
        self.packet_data = []
        self.start_time = datetime.now()
        self.packet_count = 0
        self.lock = threading.Lock()

    def get_protocol_name(self, protocol_num: int) -> str:
        """Convert protocol number to name"""
        return self.protocol_map.get(protocol_num, f'OTHER({protocol_num})')

    def process_packet(self, packet) -> None:
        """Process a single packet and extract relevant information"""
        try:
            if IP in packet:
                with self.lock:
                    packet_info = {
                        'timestamp': datetime.now(),
                        'source': packet[IP].src,
                        'destination': packet[IP].dst,
                        'protocol': self.get_protocol_name(packet[IP].proto),
                        'size': len(packet),
                        'time_relative': (datetime.now() - self.start_time).total_seconds()
                    }

                    # Add TCP-specific information
                    if TCP in packet:
                        packet_info.update({
                            'src_port': packet[TCP].sport,
                            'dst_port': packet[TCP].dport,
                            'tcp_flags': packet[TCP].flags
                        })

                    # Add UDP-specific information
                    elif UDP in packet:
                        packet_info.update({
                            'src_port': packet[UDP].sport,
                            'dst_port': packet[UDP].dport
                        })

                    self.packet_data.append(packet_info)
                    self.packet_count += 1

                    # Keep only last 10000 packets to prevent memory issues
                    if len(self.packet_data) > 10000:
                        self.packet_data.pop(0)

        except Exception as e:
            logger.error(f"Error processing packet: {str(e)}")

    def get_dataframe(self) -> pd.DataFrame:
        """Convert packet data to pandas DataFrame"""
        with self.lock:
            return pd.DataFrame(self.packet_data)
   
    def create_visualizations(self, df: pd.DataFrame):
        """Create all dashboard visualizations"""
        if len(df) > 0:
            # Protocol distribution
            protocol_counts = df['protocol'].value_counts()
            fig_protocol = px.pie(
                values=protocol_counts.values,
                names=protocol_counts.index,
                title="Protocol Distribution"
            )
            st.plotly_chart(fig_protocol, use_container_width=True)

            # Packets timeline
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            df_grouped = df.groupby(df['timestamp'].dt.floor('S')).size()
            fig_timeline = px.line(
                x=df_grouped.index,
                y=df_grouped.values,
                title="Packets per Second"
            )
            st.plotly_chart(fig_timeline, use_container_width=True)

            # Top source IPs
            top_sources = df['source'].value_counts().head(10)
            fig_sources = px.bar(
                x=top_sources.index,
                y=top_sources.values,
                title="Top Source IP Addresses"
            )
            st.plotly_chart(fig_sources, use_container_width=True) 


def start_packet_capture():
    """Start packet capture in a separate thread"""
    processor = PacketProcessor()

    def capture_packets():
        sniff(prn=processor.process_packet, store=False)

    capture_thread = threading.Thread(target=capture_packets, daemon=True)
    capture_thread.start()

    return processor    


def main():
    """Main function to run the dashboard"""
    st.set_page_config(page_title="Network Traffic Analysis", layout="wide")
    st.title("Real-time Network Traffic Analysis")

    # Initialize packet processor in session state
    if 'processor' not in st.session_state:
        st.session_state.processor = start_packet_capture()
        st.session_state.start_time = time.time()

    # Create dashboard layout
    col1, col2 = st.columns(2)

    # Get current data
    df = st.session_state.processor.get_dataframe()

    # Display metrics
    with col1:
        st.metric("Total Packets", len(df))
    with col2:
        duration = time.time() - st.session_state.start_time
        st.metric("Capture Duration", f"{duration:.2f}s")

    # Display visualizations
    st.session_state.processor.create_visualizations(df)

    # Display recent packets
    st.subheader("Recent Packets")
    if len(df) > 0:
        st.dataframe(
            df.tail(10)[['timestamp', 'source', 'destination', 'protocol', 'size']],
            use_container_width=True
        )

    # Add refresh button
    if st.button('Refresh Data'):
        st.rerun()

    # Auto refresh
    time.sleep(2)
    st.rerun()


if __name__ == "__main__":
    main()
