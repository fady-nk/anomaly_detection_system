import subprocess
import os
import time
import logging
import pandas as pd
import json
import numpy as np
from collections import deque
from datetime import datetime
from typing import Dict, List, Optional, Union, Any
from concurrent.futures import ThreadPoolExecutor
import logging.handlers
from pathlib import Path
import aiofiles
import asyncio
import argparse
import pymongo
from pymongo import MongoClient
import ipaddress
import signal
import sys
from main import handle_new_scenario

class SnortMonitor:
    def __init__(self, 
                 queue_file: str = "/var/log/snort/alert",
                 mongo_uri: str = "mongodb://localhost:27017/",
                 db_name: str = "anomaly-detection",
                 traffic_collection: str = "traffic",
                 alerts_collection: str = "alerts",
                 batch_size: int = 100,
                 max_workers: int = 4,
                 buffer_size: int = 1000,
                 interface: str = "wlan0",
                 ads_enabled: bool = True):  # Add ads_enabled parameter
        """Initialize Snort Monitor with queue file path and MongoDB connection"""
        self.queue_file = queue_file
        self.logger = self._setup_logger()
        self.buffer = deque(maxlen=buffer_size)  # Circular buffer for real-time data
        self.last_processed_time = None
        self.executor = ThreadPoolExecutor(max_workers=max_workers)  # For parallel processing
        self._monitor_task = None  # Store the monitoring task
        self.batch_size = batch_size
        self.interface = interface  # Store the interface parameter
        self.ads_enabled = ads_enabled  # Store ads_enabled flag
        
        # MongoDB connection
        self.mongo_uri = mongo_uri
        self.db_name = db_name
        self.traffic_collection = traffic_collection
        self.alerts_collection = alerts_collection
        self._setup_mongodb()
        
        self.traffic_collection = traffic_collection
        self.alerts_collection = alerts_collection
        self._setup_mongodb()
        
        self.stats = {
            'processed_packets': 0,
            'anomalies_detected': 0,
            'processing_time': [],
            'db_operations': 0,
            'failed_db_operations': 0
        }
        self.last_seen_traffic = {}  # Track last seen traffic to avoid duplicates
        self.min_traffic_interval = 2  # Minimum seconds between similar traffic entries
        self.traffic_detection_threshold = {
            "min_packet_size": 40,  # Minimum packet size to consider as real traffic
            "min_fields_populated": 4  # Minimum number of fields that must have values
        }
        
        # Add validation thresholds for traffic data
        self.traffic_validation = {
            "min_fields_populated": 3,  # Minimum number of fields that must have values
            "required_fields": ["Source IP Address", "Destination IP Address", "Protocol"]
        }
        
        # Add unified2 alert file monitoring
        self.unified2_file = f"{os.path.dirname(queue_file)}/unified2.alert"
        
    def _setup_logger(self):
        """Enhanced logging configuration"""
        logger = logging.getLogger('SnortMonitor')
        logger.setLevel(logging.INFO)
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        
        # Create handlers with rotation
        c_handler = logging.StreamHandler()
        f_handler = logging.handlers.RotatingFileHandler(
            'snort_monitor.log',
            maxBytes=10*1024*1024,  # 10MB
            backupCount=5
        )
        
        c_handler.setFormatter(formatter)
        f_handler.setFormatter(formatter)
        
        logger.addHandler(c_handler)
        logger.addHandler(f_handler)
        return logger
    
    def _setup_mongodb(self):
        """Setup MongoDB connection and collections"""
        try:
            self.client = MongoClient(self.mongo_uri)
            self.db = self.client[self.db_name]
            self.traffic_coll = self.db[self.traffic_collection]
            self.alerts_coll = self.db[self.alerts_collection]
            
            # Create indexes for better query performance
            self.traffic_coll.create_index([("Timestamp", pymongo.ASCENDING)])
            self.traffic_coll.create_index([("Source IP Address", pymongo.ASCENDING)])
            self.traffic_coll.create_index([("Destination IP Address", pymongo.ASCENDING)])
            self.traffic_coll.create_index([(" Label", pymongo.ASCENDING)])
            
            self.alerts_coll.create_index([("timestamp", pymongo.ASCENDING)])
            self.alerts_coll.create_index([("source_ip", pymongo.ASCENDING)])
            self.alerts_coll.create_index([("alert_type", pymongo.ASCENDING)])
            
            self.logger.info(f"Successfully connected to MongoDB: {self.db_name}")
        except Exception as e:
            self.logger.error(f"Failed to connect to MongoDB: {e}")
            raise

    def parse_traffic_data(self, traffic_data: Union[str, Dict]) -> Optional[Dict]:
        """Parse traffic data with enhanced error handling"""
        try:
            start_time = time.time()
            
            # Convert string data to dictionary
            if isinstance(traffic_data, str):
                try:
                    traffic_dict = json.loads(traffic_data)
                except json.JSONDecodeError:
                    # Try parsing non-JSON formatted data
                    traffic_dict = self._parse_raw_snort_data(traffic_data)
            else:
                traffic_dict = traffic_data
            
            # Add timestamp if not present
            if "Timestamp" not in traffic_dict:
                traffic_dict["Timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            # Calculate processing latency
            processing_time = time.time() - start_time
            self.stats['processing_time'].append(processing_time)
            
            return traffic_dict
            
        except Exception as e:
            self.logger.error(f"Error parsing traffic data: {e}")
            return None

    def _parse_raw_snort_data(self, raw_data: str) -> Dict[str, Any]:
        """Parse raw Snort alert data into structured format with IPv4, IPv6, and MAC extraction"""
        traffic_dict = {
            "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "Source IP Address": "",
            "Destination IP Address": "",
            "Source Port": 0,
            "Destination Port": 0,
            "Protocol": "",
            "Label": "NORMAL",
            "attack_cat": "",
            "Source MAC": "",
            "Destination MAC": "",
            "Fwd Packet Length Max": 0,
            "Fwd Packet Length Min": 0,
            "Fwd Packet Length Mean": 0,
            "Fwd Packet Length Std": 0,
            "Bwd Packet Length Max": 0,
            "Bwd Packet Length Min": 0,
            "Bwd Packet Length Mean": 0,
            "Bwd Packet Length Std": 0,
            "Flow Bytes/s": 0,
            "Flow Packets/s": 0,
            "raw_alert": raw_data
        }
        
        try:
            import re, socket

            # Extract MAC addresses
            mac_regex = r'([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})'
            macs = re.findall(mac_regex, raw_data)
            if macs:
                if len(macs) >= 2:
                    traffic_dict["Source MAC"] = macs[0]
                    traffic_dict["Destination MAC"] = macs[1]
                else:
                    traffic_dict["Source MAC"] = macs[0]
            # If ARP is in the raw data, directly mark Protocol as ARP
            if "ARP" in raw_data.upper():
                traffic_dict["Protocol"] = "ARP"
            
            # Classification parsing (e.g. setting label & attack category)
            if "[Classification:" in raw_data:
                traffic_dict["Label"] = "MALICIOUS"
                class_start = raw_data.find("[Classification:") + len("[Classification:")
                class_end = raw_data.find("]", class_start)
                if class_start > 0 and class_end > class_start:
                    traffic_dict["attack_cat"] = raw_data[class_start:class_end].strip().lower()
            elif "msg:" in raw_data:
                traffic_dict["Label"] = "MALICIOUS"
                msg_start = raw_data.find('msg:"') + len('msg:"')
                msg_end = raw_data.find('";', msg_start)
                traffic_dict["attack_cat"] = raw_data[msg_start:msg_end].strip()
            
            # Extract IP addresses and ports
            if "->" in raw_data:
                ip_section = raw_data.split("->")
                source = ip_section[0].strip().split()[-1]
                dest = ip_section[1].strip().split()[0]
                if ":" in source:
                    src_parts = source.split(":")
                    traffic_dict["Source IP Address"] = src_parts[0]
                    try:
                        traffic_dict["Source Port"] = int(src_parts[1])
                    except ValueError:
                        traffic_dict["Source Port"] = 0
                else:
                    traffic_dict["Source IP Address"] = source
                if ":" in dest:
                    dst_parts = dest.split(":")
                    traffic_dict["Destination IP Address"] = dst_parts[0]
                    try:
                        traffic_dict["Destination Port"] = int(dst_parts[1])
                    except ValueError:
                        traffic_dict["Destination Port"] = 0
                else:
                    traffic_dict["Destination IP Address"] = dest
            else:
                # First try using a regex match for common IPv4 alert format:
                m = re.search(r'IP\s+(\d+\.\d+\.\d+\.\d+)\.(\d+)\s*>\s*(\d+\.\d+\.\d+\.\d+)\.(\d+)', raw_data)
                if m:
                    traffic_dict["Source IP Address"] = m.group(1)
                    traffic_dict["Source Port"] = int(m.group(2))
                    traffic_dict["Destination IP Address"] = m.group(3)
                    traffic_dict["Destination Port"] = int(m.group(4))
                    if not traffic_dict["Protocol"]:
                        traffic_dict["Protocol"] = "IP"
                 # First try using a regex match for common IPv4 alert format:
                elif m:
                    traffic_dict["Source IP Address"] = m.group(1)
                    traffic_dict["Source Port"] = int(m.group(2))
                    traffic_dict["Destination IP Address"] = m.group(3)
                    traffic_dict["Destination Port"] = int(m.group(4))
                    if not traffic_dict["Protocol"]:
                        traffic_dict["Protocol"] = "IP"
                else:
                    # Fallback: use re.findall to get all IPv4 addresses
                    ipv4_matches = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', raw_data)
                    if ipv4_matches and len(ipv4_matches) >= 2:
                        traffic_dict["Source IP Address"] = ipv4_matches[0]
                        traffic_dict["Destination IP Address"] = ipv4_matches[1]
            
            # Enhanced protocol detection: use port numbers to resolve service when necessary.
            if not traffic_dict["Protocol"] or traffic_dict["Protocol"] == "IP":
                if traffic_dict["Source Port"]:
                    try:
                        service = socket.getservbyport(traffic_dict["Source Port"])
                        traffic_dict["Protocol"] = service.upper()
                    except Exception:
                        pass
                if (not traffic_dict["Protocol"] or traffic_dict["Protocol"] == "IP") and traffic_dict["Destination Port"]:
                    try:
                        service = socket.getservbyport(traffic_dict["Destination Port"])
                        traffic_dict["Protocol"] = service.upper()
                    except Exception:
                        pass
                if not traffic_dict["Protocol"] or traffic_dict["Protocol"] == "IP":
                    protocols = ["TCP", "UDP", "ICMP", "ARP", "HTTP", "DNS", "SSH", "TLS",
                                "GRE", "IPSEC", "BGP", "OSPF", "FTP", "SMTP", "SNMP"]
                    for proto in protocols:
                        if proto in raw_data.upper():
                            traffic_dict["Protocol"] = proto
                            break
                    if not traffic_dict["Protocol"]:
                        traffic_dict["Protocol"] = "IP"
            
            # Populate placeholder packet statistics fields with raw alert length as a simple example.
            packet_len = len(raw_data)
            traffic_dict["Fwd Packet Length Max"] = packet_len
            traffic_dict["Fwd Packet Length Min"] = packet_len
            traffic_dict["Fwd Packet Length Mean"] = packet_len
            traffic_dict["Fwd Packet Length Std"] = 0
            traffic_dict["Bwd Packet Length Max"] = packet_len
            traffic_dict["Bwd Packet Length Min"] = packet_len
            traffic_dict["Bwd Packet Length Mean"] = packet_len
            traffic_dict["Bwd Packet Length Std"] = 0
            traffic_dict["Flow Bytes/s"] = packet_len
            traffic_dict["Flow Packets/s"] = 1
                    
        except Exception as e:
            self.logger.error(f"Error parsing raw Snort data: {e}")
            
        return traffic_dict
    async def process_batch(self, batch: List[Union[str, Dict]]):
        """Process a batch of traffic data in parallel"""
        try:
            processed_data = []
            normal_entries = []
            for traffic in batch:
                parsed = self.parse_traffic_data(traffic)
                if parsed and self._is_valid_traffic(parsed):
                    processed_data.append(parsed)
                    # If already flagged by Snort then block…
                    if parsed.get(" Label", "").upper() in ["MALICIOUS", "ATTACK"]:
                        if self.ads_mode:
                            await self.block_traffic(parsed)
                    else:
                        normal_entries.append(parsed)
            
            if not normal_entries:
                return

            # Skip ADS analysis if ADS is disabled
            if self.ads_enabled:
                results = await self.analyze_traffic_with_ads(normal_entries)
            else:
                results = ["normal"] * len(normal_entries)
            
            # Depending on ADS mode ('detection' or 'prevention') process the results
            for entry, result in zip(normal_entries, results):
                if result == "anomalous":
                    if self.ads_mode  == "prevention":
                        await self.block_traffic(entry)
                        await self.save_alert(entry)
                    else:
                        # In detection mode, just log/save alert without blocking
                        await self.save_alert(entry)
                elif result == "normal":
                    await self.forward_traffic(entry)
            
            await self.save_to_mongodb(processed_data)
        except Exception as e:
            self.logger.error(f"Error processing batch: {e}")

    async def monitor_snort_queue(self):
        """Enhanced real-time monitoring with batching"""
        self.logger.info(f"Starting to monitor Snort alerts and traffic at {self.queue_file}")
        batch = []
        last_batch_time = time.time()
        traffic_process = None
        last_file_size = 0
        last_check_time = time.time()

        try:
            # Start tcpdump process for all traffic monitoring
            traffic_process = await asyncio.create_subprocess_exec(
                'tcpdump', '-l', '-n', '-i', self.interface,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            self.logger.info("Started tcpdump process successfully")
        except Exception as e:
            self.logger.error(f"Failed to start tcpdump: {e}")

        try:
            while True:
                try:
                    # Monitor Snort alert file
                    if os.path.exists(self.queue_file):
                        # Check if file has been modified
                        current_size = os.path.getsize(self.queue_file)
                        current_time = time.time()
                        
                        # Only read if file size changed or it's been a while since last check
                        if current_size != last_file_size or (current_time - last_check_time > 5):
                            async with aiofiles.open(self.queue_file, 'r') as f:
                                content = await f.read()
                                for line in content.splitlines():
                                    if line.strip():
                                        self.logger.debug(f"Alert line: {line}")
                                        parsed = self.parse_traffic_data(line)
                                        if parsed and self._is_valid_traffic(parsed):
                                            self.logger.info(f"Valid alert found: {parsed.get('Source IP Address')} -> {parsed.get('Destination IP Address')}")
                                            batch.append(parsed)
                            
                            last_file_size = current_size
                            last_check_time = current_time
                    else:
                        if current_time - last_check_time > 10:  # Check every 10 seconds if file doesn't exist
                            self.logger.warning(f"Alert file does not exist: {self.queue_file}")
                            last_check_time = current_time

                    # Monitor traffic from tcpdump
                    if traffic_process and not traffic_process.stdout.at_eof():
                        try:
                            data = await asyncio.wait_for(
                                traffic_process.stdout.readline(), 
                                timeout=0.1
                            )
                            if data:
                                line = data.decode('utf-8', errors='replace').strip()
                                if line and not line.startswith("tcpdump:"):
                                    traffic_dict = self._parse_raw_snort_data(line)
                                    if traffic_dict and self._is_valid_traffic(traffic_dict):
                                        self.logger.debug(f"Traffic detected: {traffic_dict}")
                                        batch.append(traffic_dict)
                        except asyncio.TimeoutError:
                            pass

                    # Process batch if needed
                    current_time = time.time()
                    if batch and (len(batch) >= self.batch_size or 
                                current_time - last_batch_time > 1.0):
                        self.logger.info(f"Processing batch of {len(batch)} entries")
                        await self.process_batch(batch)
                        batch = []
                        last_batch_time = current_time

                    await asyncio.sleep(0.1)

                except Exception as e:
                    self.logger.error(f"Error in monitoring loop: {e}")
                    await asyncio.sleep(1)
                    continue

        except asyncio.CancelledError:
            self.logger.info("Monitoring task cancelled")
        finally:
            # Cleanup
            if traffic_process:
                traffic_process.terminate()
                await traffic_process.wait()
            self.logger.info("Monitoring stopped")

    def _is_valid_traffic(self, traffic: Dict) -> bool:
        """Validate that traffic data has essential fields populated"""
        if not traffic:
            return False
        
        has_mac = bool(traffic.get("Source MAC")) or bool(traffic.get("Destination MAC"))
        has_protocol = bool(traffic.get("Protocol")) or bool(traffic.get("Protocol Type"))
        has_ip = bool(traffic.get("Source IP Address")) or bool(traffic.get("Destination IP Address"))
        # Allow traffic if raw alert exists even if IP/MAC info is missing
        has_raw_alert = bool(traffic.get("raw_alert"))
        
        return ((has_mac and has_protocol) or has_ip) or has_raw_alert
    def group_packets_by_sequence(self, traffic_data: List[Dict]) -> Dict:
        """
        Group packets into sequences using a tuple of:
        (Source IP, Destination IP, Source Port, Destination Port, Protocol)
        Each group is sorted by timestamp.
        """
        groups = {}
        for entry in traffic_data:
            # Use a grouping key. Adjust fields as needed.
            key = (
                entry.get("Source IP Address", ""),
                entry.get("Destination IP Address", ""),
                entry.get("Source Port", 0),
                entry.get("Destination Port", 0),
                entry.get("Protocol", "").upper()
            )
            groups.setdefault(key, []).append(entry)
        # Sort each group by timestamp (assumes timestamp is in ISO 8601 or numeric format)
        for key, entries in groups.items():
            try:
                groups[key] = sorted(entries, key=lambda x: datetime.datetime.fromisoformat(x.get("Timestamp", "1970-01-01T00:00:00")))
            except Exception:
                # In case timestamp conversion fails, fall back to not sorting
                groups[key] = entries
        return groups
    async def analyze_traffic_with_ads(self, traffic_data: List[Dict]) -> List[str]:
        """Analyze traffic using the external Anomaly Detection System"""
        try:
            self.logger.info(f"Analyzing batch of {len(traffic_data)} traffic entries with ADS")
            self.buffer.extend(traffic_data)
            ads_input_data = []
            for entry in traffic_data:
                transformed_entry = {
                    "src_ip": entry.get("Source IP Address", ""),
                    "dst_ip": entry.get("Destination IP Address", ""),
                    "src_port": entry.get("Source Port", 0),
                    "dst_port": entry.get("Destination Port", 0),
                    "protocol": entry.get("Protocol", ""),
                    "timestamp": entry.get("Timestamp", ""),
                    "fwd_pkt_len_max": entry.get(" Fwd Packet Length Max", 0),
                    "fwd_pkt_len_min": entry.get(" Fwd Packet Length Min", 0),
                    "fwd_pkt_len_mean": entry.get(" Fwd Packet Length Mean", 0),
                    "fwd_pkt_len_std": entry.get(" Fwd Packet Length Std", 0),
                    "bwd_pkt_len_max": entry.get("Bwd Packet Length Max", 0),
                    "bwd_pkt_len_min": entry.get(" Bwd Packet Length Min", 0),
                    "bwd_pkt_len_mean": entry.get(" Bwd Packet Length Mean", 0),
                    "bwd_pkt_len_std": entry.get(" Bwd Packet Length Std", 0),
                    "flow_bytes_s": entry.get("Flow Bytes/s", 0),
                    "flow_pkts_s": entry.get(" Flow Packets/s", 0)
                }
                ads_input_data.append(transformed_entry)
            
            #sequence group packets
                
            #groups = self.group_packets_by_sequence(ads_input_data) 
            #detection_results = []
            #for group_key, group_entries in groups.items():
            #    self.logger.info(f"Analyzing group {group_key} with {len(group_entries)} packets")
            #    result = await asyncio.get_event_loop().run_in_executor(
            #        self.executor, 
            #        handle_new_scenario,
            #        group_entries
            #    )
            #    # Check if the result is a dict and contains the key "is_anomaly"
            #    if not isinstance(result, dict) or "is_anomaly" not in result:
            #        self.logger.error(f"handle_new_scenario returned unexpected result: {result}")
            #        for entry in group_entries:
            #            detection_results.append("normal")
            #            entry["_analysis_result"] = "normal"
            #    else:
            #        for entry in group_entries:
            #            if result["is_anomaly"]:
            #                detection_results.append("anomalous")
            #                entry["_analysis_result"] = "anomalous"
            #                entry["_detection_confidence"] = result.get("confidence", 0)
            #                entry["_anomaly_type"] = result.get("anomaly_type", "unknown")
            #            else:
            #                detection_results.append("normal")
            #                entry["_analysis_result"] = "normal"


            #single packets
            results = await asyncio.get_event_loop().run_in_executor(
                self.executor, 
                handle_new_scenario,
                ads_input_data
            )
            
            detection_results = []
            for idx, (entry, result) in enumerate(zip(traffic_data, results)):
                # Comment out forced ICMP anomaly override:
                if entry.get("Protocol", "").upper() == "ICMP":
                    result = {"is_anomaly": True, "confidence": 1.0, "anomaly_type": "ping"}
                if result["is_anomaly"]:
                    detection_results.append("anomalous")
                    entry["_analysis_result"] = "anomalous"
                    entry["_detection_confidence"] = result.get("confidence", 0)
                    entry["_anomaly_type"] = result.get("anomaly_type", "unknown")
                else:
                    detection_results.append("normal")
                    entry["_analysis_result"] = "normal"
            self.logger.info(f"ADS analysis complete: {detection_results.count('anomalous')} anomalies detected")
            return detection_results
            
        except Exception as e:
            self.logger.error(f"Error analyzing traffic with ADS: {e}")
            return ["error"] * len(traffic_data)

    async def save_to_mongodb(self, traffic_data: List[Dict]):
        """Save processed traffic data to MongoDB"""
        try:
            # Split entries into traffic records and alerts
            traffic_to_save = []
            alerts_to_save = []
            
            for entry in traffic_data:
                # Make a copy for MongoDB insertion and remove internal fields
                mongo_entry = entry.copy()
                mongo_entry.pop("_analysis_result", None)
                
                # Normalize port fields: for protocols like ARP, leave ports empty.
                protocol = entry.get("Protocol", "").upper()
                mongo_entry["Source Port"] = "" if protocol == "ARP" else entry.get("Source Port", 0)
                mongo_entry["Destination Port"] = "" if protocol == "ARP" else entry.get("Destination Port", 0)
                
                # The traffic record includes both IP and MAC address information.
                traffic_to_save.append(mongo_entry)
                
                # If the entry is flagged as anomalous or has a malicious label, create an alert entry.
                #if entry.get("_analysis_result") == "anomalous" or entry.get("Label", "").upper() in ["MALICIOUS", "ATTACK"]:

                    #alerts_to_save.append(alert_entry)
            
            # Insert traffic records into the traffic collection
            if traffic_to_save:
                result = self.traffic_coll.insert_many(traffic_to_save, ordered=False)
                self.stats['db_operations'] += len(result.inserted_ids)
                self.logger.info(f"Saved {len(result.inserted_ids)} traffic records to MongoDB")
            
            # Insert alerts into the alerts collection
            if alerts_to_save:
                result = self.alerts_coll.insert_many(alerts_to_save, ordered=False)
                self.logger.info(f"Saved {len(result.inserted_ids)} alerts to MongoDB")
                
        except Exception as e:
            self.logger.error(f"Error saving to MongoDB: {e}")
            self.stats['failed_db_operations'] += len(traffic_data)

    def _log_statistics(self):
        """Log monitoring statistics"""
        stats = {
            'processed_packets': self.stats['processed_packets'],
            'anomalies_detected': self.stats['anomalies_detected'],
            'avg_processing_time': np.mean(self.stats['processing_time'][-1000:]) if self.stats['processing_time'] else 0,
            'buffer_size': len(self.buffer),
            'db_operations': self.stats['db_operations'],
            'failed_db_operations': self.stats['failed_db_operations']
        }
        self.logger.info(f"Monitoring statistics: {stats}")

    

    async def forward_traffic(self, traffic_data):
        """Forward normal traffic when in ads mode"""
        try:
            src_ip = traffic_data.get('Source IP Address', 'unknown')
            dst_ip = traffic_data.get('Destination IP Address', 'unknown')
            self.logger.debug(f"Forwarding normal traffic: {src_ip} -> {dst_ip}")
            
            # In a real IPS deployment, this would interface with packet forwarding mechanisms
            # For example, via netfilter/iptables ACCEPT rules
            if self.ads_mode:
                # Example: Remove any existing blocks for this traffic
                src_ip_valid = self._is_valid_ip(src_ip)
                if src_ip_valid:
                    try:
                        # Check if the IP is blocked
                        check_result = subprocess.run(
                            ["iptables", "-C", "INPUT", "-s", src_ip, "-j", "DROP"],
                            stderr=subprocess.PIPE,
                            check=False
                        )
                        
                        # If the IP is blocked (returncode == 0), remove the block
                        if check_result.returncode == 0:
                            subprocess.run(
                                ["iptables", "-D", "INPUT", "-s", src_ip, "-j", "DROP"],
                                stderr=subprocess.PIPE,
                                check=False
                            )
                            self.logger.info(f"Removed block for IP: {src_ip}")
                        else:
                            self.logger.debug(f"IP {src_ip} is not blocked, no action needed")
                    except Exception as e:
                        self.logger.error(f"Error managing iptables for forward: {e}")
        except Exception as e:
            self.logger.error(f"Error forwarding traffic: {e}")

    async def _schedule_rule_removal(self, src_ip: str, duration: int):
        """Remove DROP iptables rule after a set duration"""
        await asyncio.sleep(duration)
        try:
            result = subprocess.run(
                ["sudo", "iptables", "-D", "INPUT", "-s", src_ip, "-j", "DROP"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            if result.returncode == 0:
                self.logger.info(f"Removed drop rule for IP: {src_ip} after {duration} seconds")
            else:
                self.logger.error(f"Failed to remove drop rule: {result.stderr.strip()}")
        except Exception as e:
            self.logger.error(f"Error removing drop rule for {src_ip}: {e}")

    async def block_traffic(self, traffic_data):
        """Temporarily drop anomalous traffic when in ads mode"""
        try:
            src_ip = traffic_data.get('Source IP Address', 'unknown')
            dst_ip = traffic_data.get('Destination IP Address', 'unknown')
            anomaly_type = traffic_data.get('_anomaly_type', 'unknown')
            confidence = traffic_data.get('_detection_confidence', 0)
            block_duration = 30  # Duration in seconds to drop packets
            
            self.logger.warning(
                f"Dropping packets from malicious traffic: {src_ip} -> {dst_ip} "
                f"(Type: {anomaly_type}, Confidence: {confidence:.2f}) for {block_duration} seconds"
            )
            
            if self.ads_mode:
                src_ip_valid = self._is_valid_ip(src_ip)
                if src_ip_valid:
                    try:
                        # Check if IP is already blocked
                        check_result = subprocess.run(
                            ["sudo", "iptables", "-C", "INPUT", "-s", src_ip, "-j", "DROP"],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True
                        )
                        
                        # If IP is not already blocked (returncode != 0), add the rule
                        if check_result.returncode != 0:
                            result = subprocess.run(
                                ["sudo", "iptables", "-A", "INPUT", "-s", src_ip, "-j", "DROP"],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                text=True
                            )
                            if result.returncode == 0:
                                self.logger.info(f"Dropping packets from {src_ip} temporarily")
                                asyncio.create_task(self._schedule_rule_removal(src_ip, block_duration))
                                await self.save_alert(traffic_data, blocked=True)
                            else:
                                self.logger.error(f"iptables command failed: {result.stderr.strip()}")
                        else:
                            self.logger.info(f"IP {src_ip} is already blocked, skipping")
                    except Exception as e:
                        self.logger.error(f"Error executing iptables: {e}")
                else:
                    self.logger.warning(f"Invalid IP address format: {src_ip}, cannot drop packets")
        except Exception as e:
            self.logger.error(f"Error dropping traffic: {e}")

    def _is_valid_ip(self, ip_str):
        """Validate if the string is a valid IP address"""
        try:
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False

    async def quarantine_traffic(self, traffic_data):
        """Quarantine suspicious traffic for further analysis"""
        self.logger.info(f"Quarantining suspicious traffic: {traffic_data.get('Source IP Address', 'unknown')} -> {traffic_data.get('Destination IP Address', 'unknown')}")
        # Implementation would depend on your network infrastructure

    async def save_alert(self, traffic_data, blocked=False):
        """Save alert with additional blocking and traffic information"""
        try:
            protocol = traffic_data.get("Protocol", "").upper()
            # For ARP, ports are not applicable so leave them blank
            src_port = "" if protocol == "ARP" else traffic_data.get("Source Port", 0)
            dst_port = "" if protocol == "ARP" else traffic_data.get("Destination Port", 0)
            
            alert = {
                "timestamp": traffic_data.get("Timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                "source_ip": traffic_data.get("Source IP Address", ""),
                "dest_ip": traffic_data.get("Destination IP Address", ""),
                "source_mac": traffic_data.get("Source MAC", ""),
                "dest_mac": traffic_data.get("Destination MAC", ""),
                "source_port": src_port,
                "dest_port": dst_port,
                "protocol": protocol,
                "alert_type": traffic_data.get("attack_cat", "UNKNOWN"),
                "severity": "HIGH",
                "blocked": blocked,
                "raw_data": traffic_data.get("raw_alert", ""),
                "details": traffic_data
            }
            
            self.logger.debug(f"Attempting to insert alert into MongoDB: {alert}")
            result = self.alerts_coll.insert_one(alert)
            self.logger.info(f"Alert saved with ID: {result.inserted_id}")
            
            # Send alert notifications (e.g. email, Slack, etc.)
            await self.send_alert_notification(alert)
            
        except Exception as e:
            self.logger.error(f"Error saving alert to MongoDB: {e}")
            self.logger.debug(f"Failed alert data: {traffic_data}")

    async def send_alert_notification(self, alert):
        """Send alert notifications to external systems"""
        # Example implementation - in production this would connect to your notification system
        self.logger.warning(f"ALERT: {alert['alert_type']} from {alert['source_ip']}:{alert['source_port']} to {alert['dest_ip']}:{alert['dest_port']}")
        

    def cleanup(self):
        """Clean up SnortMonitor resources."""
        try:
            # Close the MongoDB client (or other client)
            if hasattr(self, "client") and self.client:
                self.client.close()

            # Shutdown thread pool executor if available
            if hasattr(self, "executor") and self.executor:
                self.executor.shutdown(wait=False)

            # Cancel monitoring task if it exists and is not done
            if hasattr(self, "_monitor_task") and self._monitor_task and not self._monitor_task.done():
                self._monitor_task.cancel()

            self.logger.info("SnortMonitor cleanup complete")
        except Exception as e:
            self.logger.error(f"Error during cleanup: {e}")


class SnortConfigEditor:
    def __init__(self, config_path: str = "/etc/snort/snort.lua"):
        """Initialize Snort Configuration Editor for Snort3 Lua config"""
        self.config_path = config_path
        self.logger = self._setup_logger()
        
    def _setup_logger(self) -> logging.Logger:
        """Configure logging"""
        logger = logging.getLogger('SnortConfigEditor')
        logger.setLevel(logging.INFO)
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        
        handler = logging.StreamHandler()
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        
        return logger

    def edit_network_config(self, home_net: str, external_net: str = None) -> bool:
        try:
            with open(self.config_path, 'r') as f:
                lines = f.readlines()

            self._create_backup()
            
            new_lines = []
            # Add network definitions FIRST
            new_lines.append(f'HOME_NET = "{home_net}"\n')
            if external_net:
                new_lines.append(f'EXTERNAL_NET = "{external_net}"\n')
            
            # Copy the rest of the config, skipping existing network lines
            for line in lines:
                if line.strip().startswith('HOME_NET') or line.strip().startswith('EXTERNAL_NET'):
                    continue
                new_lines.append(line)
                    
            self._write_config(new_lines)
            self.logger.info("Network configuration updated successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Error updating network configuration: {e}")
            return False
            
        

    def edit_inspection_settings(self, 
                               stream_tcp_config: Dict = None,
                               http_inspect_config: Dict = None) -> bool:
        """Edit inspection settings for stream and HTTP"""
        try:
            with open(self.config_path, 'r') as f:
                lines = f.readlines()

            self._create_backup()
            
            # Update stream_tcp settings
            if stream_tcp_config:
                stream_section = []
                stream_section.append("stream_tcp = {\n")
                for key, value in stream_tcp_config.items():
                    if isinstance(value, str):
                        stream_section.append(f"    {key} = '{value}',\n")
                    else:
                        stream_section.append(f"    {key} = {value},\n")
                stream_section.append("}\n")
                
                # Replace existing stream_tcp section
                new_lines = []
                in_stream_section = False
                for line in lines:
                    if line.strip().startswith('stream_tcp'):
                        in_stream_section = True
                        continue
                    elif in_stream_section and line.strip() == '}':
                        in_stream_section = False
                        continue
                    elif not in_stream_section:
                        new_lines.append(line)
                
                # Add new stream_tcp section
                new_lines.extend(stream_section)
                
            # Update http_inspect settings
            if http_inspect_config:
                http_section = []
                http_section.append("http_inspect = {\n")
                for key, value in http_inspect_config.items():
                    if isinstance(value, str):
                        http_section.append(f"    {key} = '{value}',\n")
                    else:
                        http_section.append(f"    {key} = {value},\n")
                http_section.append("}\n")
                
                # Replace existing http_inspect section
                new_lines = []
                in_http_section = False
                for line in lines:
                    if line.strip().startswith('http_inspect'):
                        in_http_section = True
                        continue
                    elif in_http_section and line.strip() == '}':
                        in_http_section = False
                        continue
                    elif not in_http_section:
                        new_lines.append(line)
                
                # Add new http_inspect section
                new_lines.extend(http_section)
                
            self._write_config(new_lines)
            self.logger.info("Inspection settings updated successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Error updating inspection settings: {e}")
            return False
    def edit_detection_settings(self, 
                            enable_builtin_rules: bool = None,
                            rule_paths: List[str] = None,
                            custom_rules: List[str] = None) -> bool:
        """Edit IPS detection settings for Snort compatibility"""
        try:
            # Ensure the rules directory exists
            rules_dir = "/etc/snort/rules"
            os.makedirs(rules_dir, exist_ok=True)

            # If custom rules are provided, write them to a new file in the rules directory
            if custom_rules and len(custom_rules) > 0:
                custom_rules_path = f"{rules_dir}/custom.rules"
                with open(custom_rules_path, 'w') as f:
                    for rule in custom_rules:
                        if not rule.endswith('\n'):
                            rule += '\n'
                        f.write(rule)
                self.logger.info(f"Custom rules written to {custom_rules_path}")

            # Update the Snort configuration file to include the rules directory
            with open(self.config_path, 'r') as f:
                lines = f.readlines()

            self._create_backup()

            ips_section = []
            ips_section.append("ips = {\n")
            ips_section.append(f"    include = {{\n")
            ips_section.append(f"        \"{rules_dir}\"\n")
            ips_section.append(f"    }},\n")
            if enable_builtin_rules is not None:
                ips_section.append(f"    enable_builtin_rules = {str(enable_builtin_rules).lower()},\n")
            ips_section.append("}\n")

            # Replace the existing ips section in the configuration file
            new_lines = []
            in_ips_section = False
            for line in lines:
                if line.strip().startswith('ips'):
                    in_ips_section = True
                    continue
                elif in_ips_section and line.strip() == '}':
                    in_ips_section = False
                    continue
                elif not in_ips_section:
                    new_lines.append(line)

            new_lines.extend(ips_section)
            self._write_config(new_lines)

            self.logger.info("Snort configuration updated successfully")
            return True

        except Exception as e:
            self.logger.error(f"Error updating Snort configuration: {e}")
            return False
    def _log_debug(self, message: str):
        """Helper to output debug messages if needed"""
        self.logger.debug(message)

    def _create_backup(self):
        """Create backup of current config file"""
        backup_path = f"{self.config_path}.backup"
        shutil.copy2(self.config_path, backup_path)
        self.logger.info(f"Created backup at {backup_path}")

    def _write_config(self, lines: List[str]):
        """Write configuration lines to file"""
        with open(self.config_path, 'w') as f:
            f.writelines(lines)


class TrafficManager:
    def __init__(self, 
                 interface="eth0", 
                 config_path="/etc/snort/snort.lua", 
                 log_dir="/var/log/snort",
                 mongo_uri="mongodb://localhost:27017/",
                 db_name="anomaly-detection",
                 pcap_capture=False,
                 pcap_dir="/var/log/snort/pcap",
                 batch_size=100,
                 daq_mode="afpacket",
                 daq_vars=None,
                 rule_paths=None,
                 enable_builtin_rules=True,
                 custom_rules=None,
                 home_net=None,
                 external_net="!$HOME_NET",
                 alert_mode="fast",
                 alert_file=None,
                 syslog_facility="LOG_AUTH",
                 syslog_priority="LOG_INFO",
                 snort_options=None,
                 mode="both",
                 ads_mode="detection"):  # Directly pass ads_mode
        """Initialize TrafficManager with configuration"""
        self.interface = interface
        self.config_path = config_path
        self.log_dir = log_dir
        self.mongo_uri = mongo_uri
        self.db_name = db_name
        self.pcap_capture = pcap_capture
        self.pcap_dir = pcap_dir
        self.batch_size = batch_size
        self.daq_mode = daq_mode
        self.daq_vars = daq_vars or {"buffer_size_mb": "256"}
        self.rule_paths = rule_paths or []  # This stores paths to rule files
        self.enable_builtin_rules = enable_builtin_rules
        self.custom_rules = custom_rules or []  # This stores custom rules as strings
        self.home_net = home_net
        self.external_net = external_net
        self.mode = mode  # Store the mode (snort, ads, or both)
        self.ads_mode = ads_mode  # Directly store ads_mode
        self.alert_mode = alert_mode
        self.alert_file = alert_file
        self.syslog_facility = syslog_facility
        self.syslog_priority = syslog_priority
        self.snort_options = snort_options or []
        self.ads_enabled = mode in ["ads", "both"]  # Enable ADS only if mode is ads or both
        
        self.snort_process = None
        self.monitor_task = None
        self._shutdown = asyncio.Event()  # Event to signal shutdown
        self.logger = self._setup_logger()
        
    def _setup_logger(self) -> logging.Logger:
        """Configure logging"""
        logger = logging.getLogger('TrafficManager')
        logger.setLevel(logging.INFO)
        formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')

        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)

        # File handler with rotation
        file_handler = logging.handlers.RotatingFileHandler(
            'traffic_manager.log',
            maxBytes=10*1024*1024,  # 10MB
            backupCount=5
        )
        file_handler.setFormatter(formatter)

        logger.addHandler(console_handler)
        logger.addHandler(file_handler)
        return logger

    def _shutdown_handler(self, signum, frame):
        """Handle shutdown signals (SIGINT, SIGTERM)"""
        self.logger.info("Shutdown signal received")
        self._shutdown.set()  # Set the shutdown event

    async def start_traffic_management(self):
        """Start the traffic management system"""
        signal.signal(signal.SIGINT, self._shutdown_handler)  # Register SIGINT handler
        signal.signal(signal.SIGTERM, self._shutdown_handler)  # Register SIGTERM handler

        try:
            # Configure Snort if needed
            if self.mode in ["snort", "both"] and self.home_net:
                editor = SnortConfigEditor(config_path=self.config_path)
                editor.edit_network_config(
                    home_net=self.home_net,
                    external_net=self.external_net
                )
                
                if self.rule_paths or self.custom_rules:
                    editor.edit_detection_settings(
                        enable_builtin_rules=self.enable_builtin_rules,
                        rule_paths=self.rule_paths,
                        custom_rules=self.custom_rules
                    )
            
            # Validate Snort config before starting
            if self.mode in ["snort", "both"] and not self.validate_config():
                return False
            
            # Create necessary directories
            self._create_directories()

            # Initialize monitor with proper queue file path
            if self.mode in ["snort", "both", "ads"]:
                self.logger.info("Starting Snort Monitor...")
                self.monitor = SnortMonitor(
                    queue_file=f"{self.log_dir}/alert",
                    mongo_uri=self.mongo_uri,
                    db_name=self.db_name,
                    batch_size=self.batch_size,
                    interface=self.interface,
                    ads_enabled=self.ads_enabled
                )
                self.monitor.ads_mode = self.ads_mode
                self.logger.info(f"IPS mode set to: {self.ads_mode}")
                self.monitor_task = asyncio.create_task(self.monitor.monitor_snort_queue())
            
            # Start Snort if mode includes Snort
            if self.mode in ["snort", "both"] and not await self.start_snort():
                return False
            
            # Log ADS-only mode
            if self.mode == "ads":
                self.logger.info("Running in ADS-only mode. Snort is disabled.")
            
            self.logger.info("Traffic Management System is running")

            while not self._shutdown.is_set():
                await asyncio.sleep(0.1)  # Check for shutdown signal frequently

            self.logger.info("Shutting down gracefully...")
            return True

        except Exception as e:
            self.logger.error(f"Error starting traffic management: {e}")
            return False

    def _create_directories(self):
        """Create necessary directories for logs and pcaps"""
        try:
            # Create log directory
            os.makedirs(self.log_dir, exist_ok=True)
            os.chmod(self.log_dir, 0o755)
            
            # Create pcap directory if needed
            if self.pcap_capture:
                os.makedirs(self.pcap_dir, exist_ok=True)
                os.chmod(self.pcap_dir, 0o755)
                
            self.logger.info("Directories created successfully")
        except Exception as e:
            self.logger.error(f"Error creating directories: {e}")
            raise
    async def _monitor_snort_output(self):
        """Monitor Snort output"""
        try:
            while self.snort_process and not self.snort_process.stdout.at_eof():
                line = await self.snort_process.stdout.readline()
                if line:
                    self.logger.info(f"SNORT OUTPUT: {line.decode().strip()}")
        except Exception as e:
            self.logger.error(f"Error monitoring Snort output: {e}")

    async def _log_snort_errors(self):
        """Log any errors from Snort's stderr."""
        while self.snort_process and not self.snort_process.stderr.at_eof():
            line = await self.snort_process.stderr.readline()
            if line:
                error_line = line.decode('utf-8').strip()
                self.logger.error(f"SNORT ERROR: {error_line}")
            await asyncio.sleep(0.1)

    async def start_snort(self):
        """Start Snort process using the provided configuration and rule paths"""
        try:
            if self.snort_process and self.snort_process.poll() is None:
                self.logger.warning("Snort process already running")
                return True

            # Build the Snort command
            cmd = [
                "sudo", "snort",  # Run Snort with sudo for permissions
                "-c", self.config_path,
                "-i", self.interface,
                "-R", "/etc/snort/rules",
                "-A", "json",  # Output alerts to console
                "-l", self.log_dir,  # Log directory
                "-Q",  # Enable inline mode (if using IPS)
                "-v",  # Verbose mode
                "-d",  # Debug mode
            ]

            # Add additional Snort options
            if self.snort_options:
                cmd.extend(self.snort_options)

            self.logger.info(f"Starting Snort with command: {' '.join(cmd)}")
            self.snort_process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            # Monitor Snort output
            self.monitor_task = asyncio.create_task(self._monitor_snort_output())
            self.logger.info(f"Snort started with PID {self.snort_process.pid}")
            return True
        except Exception as e:
            self.logger.error(f"Failed to start Snort: {e}")
            return False

    def validate_config(self):
        """Validate Snort configuration"""
        try:
            result = subprocess.run(
                ['snort', '-c', self.config_path, '-T'],
                capture_output=True,
                text=True
            )
            
            if result.returncode == 0:
                self.logger.info("Snort configuration validated successfully")
                return True
            else:
                self.logger.error(f"Snort configuration validation failed: {result.stderr}")
                return False
        except Exception as e:
            self.logger.error(f"Error validating Snort configuration: {e}")
            return False

    async def stop(self):
        """Stop traffic management system"""
        try:
            # Stop Snort process
            if self.snort_process and self.snort_process.pid:
                try:
                    # Send SIGTERM signal
                    os.kill(self.snort_process.pid, signal.SIGTERM)
                    self.logger.info(f"SIGTERM sent to Snort process (PID: {self.snort_process.pid})")
                    
                    # Wait for process to terminate
                    await asyncio.sleep(2)
                    
                    # Check if still running and force kill if necessary
                    try:
                        os.kill(self.snort_process.pid, 0)
                        os.kill(self.snort_process.pid, signal.SIGKILL)
                        self.logger.info(f"SIGKILL sent to Snort process (PID: {self.snort_process.pid})")
                    except ProcessLookupError:
                        pass  # Process already terminated
                except ProcessLookupError:
                    self.logger.info("Snort process already terminated")
        
            """Stop traffic management system"""
            # Stop monitor
            if self.monitor and self.monitor._monitor_task:
                self.monitor._monitor_task.cancel()
                try:
                    await self.monitor._monitor_task
                except asyncio.CancelledError:
                    pass
                    
                # Cleanup monitor resources
                self.monitor.cleanup()
                
            self.logger.info("Traffic Management System stopped")
            return True
            
        except Exception as e:
            self.logger.error(f"Error stopping traffic management: {e}")
            return False
    
    async def get_statistics(self):
        """Get current statistics from the monitor"""
        if self.monitor:
            stats = {
                'processed_packets': self.monitor.stats['processed_packets'],
                'anomalies_detected': self.monitor.stats['anomalies_detected'],
                'avg_processing_time': np.mean(self.monitor.stats['processing_time'][-1000:]) if self.monitor.stats['processing_time'] else 0,
                'db_operations': self.monitor.stats['db_operations'],
                'failed_db_operations': self.monitor.stats['failed_db_operations'],
                'runtime': time.time() - time.time(),  # This will be implemented properly
                'snort_pid': self.snort_process.pid if self.snort_process else None
            }
            return stats
        return None
    
    async def update_rules(self, rules_to_add=None, rules_to_remove=None):
        """Update Snort rules dynamically"""
        try:
            self.logger.info("Updating Snort rules")
            
            # Get current custom rules
            editor = SnortConfigEditor(config_path=self.config_path)
            
            # Add new rules
            if rules_to_add:
                self.custom_rules.extend(rules_to_add)
            
            # Remove specified rules
            if rules_to_remove:
                for rule in rules_to_remove:
                    if rule in self.custom_rules:
                        self.custom_rules.remove(rule)
            
            # Update config with new rules
            editor.edit_detection_settings(
                enable_builtin_rules=self.enable_builtin_rules,
                rule_paths=self.rule_paths,
                custom_rules=self.custom_rules
            )
            
            # Validate new configuration
            if not self.validate_config():
                self.logger.error("Rule update validation failed")
                return False
            
            # Restart Snort to apply changes
            await self.stop()
            await asyncio.sleep(1)
            await self.start_traffic_management()
            
            self.logger.info("Snort rules updated successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Error updating Snort rules: {e}")
            return False

    async def kill_snort(self):
        """Kill the Snort process if it is running."""
        if self.snort_process and self.snort_process.pid:
            try:
                logging.info(f"Killing Snort process (PID: {self.snort_process.pid})")
                os.kill(self.snort_process.pid, signal.SIGTERM)  # Send SIGTERM to gracefully terminate
                await asyncio.sleep(2)  # Wait for a moment to allow it to terminate
                
                # Check if the process is still running and force kill if necessary
                try:
                    os.kill(self.snort_process.pid, 0)  # Check if the process is still running
                    os.kill(self.snort_process.pid, signal.SIGKILL)  # Force kill
                    logging.info(f"Force killed Snort process (PID: {self.snort_process.pid})")
                except ProcessLookupError:
                    logging.info("Snort process terminated successfully.")
            except Exception as e:
                logging.error(f"Error killing Snort process: {e}")
        else:
            logging.info("No Snort process is running.")


async def handle_signals(traffic_manager):
    """Handle termination signals"""
    loop = asyncio.get_running_loop()
    
    def signal_handler():
        asyncio.create_task(shutdown(traffic_manager, loop))
    
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, signal_handler)


async def shutdown(traffic_manager, loop):
    """Shutdown the application gracefully"""
    logging.info("Shutting down...")
    
    # Stop traffic management
    if traffic_manager:
        await traffic_manager.stop()
    
    # Cancel all pending tasks
    tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    for task in tasks:
        task.cancel()
    
    # Wait for tasks to complete
    await asyncio.gather(*tasks, return_exceptions=True)
    
    # Stop the event loop
    loop.stop()

    

def parse_arguments():
    """Parse command line arguments with improved Snort integration"""
    parser = argparse.ArgumentParser(description="Snort-based Traffic Analysis System with ADS Integration")
    
    # Core arguments
    parser.add_argument('--interface', '-i', required=True, help='Network interface to monitor')
    parser.add_argument('--config', '-c', required=True, help='Path to Snort configuration file (snort.lua)')
    parser.add_argument('--log-dir', '-l', default='/var/log/snort', help='Directory to store logs')
    
    # Integration mode arguments
    parser.add_argument('--mode', choices=['snort', 'ads', 'both'], default='both',
                        help='Operation mode: snort=Snort only, ads=ADS only, both=Snort+ADS integration (default)')
    parser.add_argument('--ads-mode', choices=['detection', 'prevention'], default='detection',
                        help='ADS operation mode: detection=alert only, prevention=block threats')
    
    # MongoDB related arguments for ADS
    parser.add_argument('--mongo-uri', default='mongodb://localhost:27017/', help='MongoDB URI')
    parser.add_argument('--db-name', default='anomaly-detection', help='MongoDB database name')
    parser.add_argument('--batch-size', type=int, default=100, help='Batch size for processing traffic data')
    
    # Optional network settings
    parser.add_argument('--home-net', default='any', help='Home network (e.g., 192.168.1.0/24)')
    parser.add_argument('--external-net', default='any', help='External network (e.g., 0.0.0.0/0)')
    
    # Basic Snort options
    parser.add_argument('--rule-path', action='append', dest='rule_paths',
                      help='Additional rule paths (can be specified multiple times)')
    parser.add_argument('--custom-rule', action='append', dest='custom_rules',
                      help='Custom rules to add (can be specified multiple times)')
    parser.add_argument('--daq-mode', default='afpacket', help='DAQ mode (afpacket, pcap, etc.)')
    parser.add_argument('--pcap-capture', action='store_true', help='Enable PCAP capture of traffic')
    parser.add_argument('--pcap-dir', default='/var/log/snort/capture', help='Directory for PCAP files')
    
    # Direct Snort argument passthrough
    parser.add_argument('--snort-args', nargs=argparse.REMAINDER,
                      help='Arguments passed directly to Snort (format: -- -arg1 -arg2 value etc)')
    
    # Parse the arguments
    args = parser.parse_args()
    
    # Validate --ads-mode based on --mode
    if args.mode == 'snort' and args.ads_mode != 'detection':
        parser.error("--ads-mode can only be used when --mode is 'ads' or 'both'")
    
    # Process Snort args if provided
    if args.snort_args and args.snort_args[0] == '--':
        # Remove the '--' separator
        args.snort_args = args.snort_args[1:]
    
    return args


async def main():
    """Main function to start the application"""
    # Set up logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Parse command line arguments
    args = parse_arguments()
    
    # Process Snort args if provided
    snort_options = []
    if hasattr(args, 'snort_args') and args.snort_args:
        snort_options = args.snort_args
        logging.info(f"Direct Snort arguments: {' '.join(snort_options)}")
    
    # Process DAQ variables
    daq_vars = {}
    if hasattr(args, 'daq_vars') and args.daq_vars:
        for var in args.daq_vars:
            try:
                name, value = var.split('=', 1)
                daq_vars[name] = value
            except ValueError:
                logging.error(f"Invalid DAQ variable format: {var}")
    
    # Process rule paths - fixed implementation
    processed_rule_paths = []
    if hasattr(args, 'rule_paths') and args.rule_paths:
        for path in args.rule_paths:
            # Handle path normalization
            path = os.path.abspath(os.path.expanduser(path))
            
            # Check if path exists
            if not os.path.exists(path):
                try:
                    # Create parent directory if it doesn't exist
                    parent_dir = os.path.dirname(path)
                    if not os.path.exists(parent_dir):
                        os.makedirs(parent_dir)
                        logging.info(f"Created directory: {parent_dir}")
                    
                    # Create empty rule file
                    with open(path, 'w') as f:
                        f.write("# Custom Snort rules\n")
                    logging.info(f"Created rule file: {path}")
                    processed_rule_paths.append(path)
                except Exception as e:
                    logging.error(f"Failed to create rule path {path}: {e}")
            else:
                processed_rule_paths.append(path)
    
    # Initialize traffic manager with settings
    traffic_manager = TrafficManager(
        interface=args.interface,
        config_path=args.config,
        log_dir=args.log_dir,
        mongo_uri=args.mongo_uri,
        db_name=args.db_name,
        pcap_capture=getattr(args, 'pcap_capture', False),
        pcap_dir=getattr(args, 'pcap_dir', '/var/log/snort/capture'),
        batch_size=args.batch_size,
        daq_mode=getattr(args, 'daq_mode', 'afpacket'),
        daq_vars=daq_vars,
        rule_paths=processed_rule_paths,
        enable_builtin_rules=getattr(args, 'enable_builtin_rules', True),
        custom_rules=getattr(args, 'custom_rules', []),
        home_net=args.home_net,
        external_net=args.external_net,
        mode=args.mode,
        ads_mode=args.ads_mode  # Pass ads_mode directly
    )
    
    # Set up signal handlers
    await handle_signals(traffic_manager)
    
    # Start traffic management
    if await traffic_manager.start_traffic_management():
        logging.info("Traffic management system started successfully")
        
        # Keep running until interrupted
        try:
            while True:
                await asyncio.sleep(1)  # Reduced sleep time for better responsiveness
                
                # Get and log statistics
                stats = await traffic_manager.get_statistics()
                if stats:
                    logging.info(f"Current statistics: {stats}")
                    
        except Exception as e:
            logging.error(f"Error in main loop: {e}")
    else:
        logging.error("Failed to start traffic management system")
    
    # Final cleanup
    await traffic_manager.stop()


if __name__ == "__main__":
    try:
        # Check for required imports
        required_modules = ["pymongo", "numpy", "pandas"]
        missing_modules = []

        for module in required_modules:
            try:
                __import__(module)
            except ImportError:
                missing_modules.append(module)

        if missing_modules:
            print("Missing required modules: " + ", ".join(missing_modules))
            print("Please install them using: pip install " + " ".join(missing_modules))
            sys.exit(1)

        # Check for Snort installation
        try:
            result = subprocess.run(['snort', '--version'], capture_output=True, text=True)
            if result.returncode != 0:
                print("Snort does not appear to be installed or is not in the PATH")
                print("Please install Snort and try again")
                sys.exit(1)
        except FileNotFoundError:
            print("Snort is not installed or not in the PATH")
            print("Please install Snort and try again")
            sys.exit(1)

        # Run the main async function
        import shutil
        asyncio.run(main())

    except KeyboardInterrupt:
        print("\nApplication terminated by user")
        sys.exit(0)

    except Exception as e:
        logging.error(f"Error in main loop: {e}")
        sys.exit(1)






