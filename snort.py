import subprocess
import os
import time
import logging
import pandas as pd
import json
import numpy as np
from collections import deque
from datetime import datetime
from typing import Dict, List, Optional
from concurrent.futures import ThreadPoolExecutor
import logging.handlers
from main import handle_new_scenario
import shutil
from pathlib import Path
import asyncio

class SnortMonitor:
    def __init__(self, queue_file: str = "/var/log/snort/alert"):
        """Initialize Snort Monitor with queue file path"""
        self.queue_file = queue_file
        self.logger = self._setup_logger()
        self.buffer = deque(maxlen=1000)  # Circular buffer for real-time data
        self.last_processed_time = None
        self.executor = ThreadPoolExecutor(max_workers=4)  # For parallel processing
        self._monitor_task = None  # Store the monitoring task
        self.stats = {
            'processed_packets': 0,
            'anomalies_detected': 0,
            'processing_time': []
        }
        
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

    def parse_traffic_data(self, traffic_data: str) -> Optional[pd.DataFrame]:
        """Parse traffic data with enhanced error handling"""
        try:
            start_time = time.time()
            
            # Convert string data to dictionary/DataFrame
            if isinstance(traffic_data, str):
                traffic_dict = json.loads(traffic_data)
            else:
                traffic_dict = traffic_data
            
            # Convert to DataFrame and add timestamp
            df = pd.DataFrame([traffic_dict])
            df['processed_timestamp'] = datetime.now()
            
            # Calculate processing latency
            processing_time = time.time() - start_time
            self.stats['processing_time'].append(processing_time)
            
            return df
            
        except Exception as e:
            self.logger.error(f"Error parsing traffic data: {e}")
            return None

    async def process_batch(self, batch: List[Dict]):
        """Process a batch of traffic data in parallel"""
        try:
            # Convert batch to DataFrame
            df_batch = pd.DataFrame(batch)
            
            # Analyze batch
            results = await self.analyze_traffic_with_ads(df_batch)
            
            # Handle results
            for traffic, result in zip(batch, results):
                await self.handle_traffic(traffic, result)
                
            self.stats['processed_packets'] += len(batch)
            
        except Exception as e:
            self.logger.error(f"Error processing batch: {e}")

    async def monitor_snort_queue(self):
        """Enhanced real-time monitoring with batching"""
        self.logger.info(f"Starting to monitor Snort queue at {self.queue_file}")
        batch = []
        batch_size = 100  # Adjust based on your needs
        last_batch_time = time.time()
        
        while True:
            try:
                if os.path.exists(self.queue_file):
                    with open(self.queue_file, 'r') as f:
                        for traffic in f:
                            batch.append(traffic)
                            
                            # Process batch if size threshold reached or time threshold exceeded
                            current_time = time.time()
                            if len(batch) >= batch_size or (current_time - last_batch_time) > 1.0:
                                await self.process_batch(batch)
                                batch = []
                                last_batch_time = current_time
                                
                            # Log statistics periodically
                            if self.stats['processed_packets'] % 1000 == 0:
                                self._log_statistics()
                                
                time.sleep(0.1)  # Reduced sleep time for better responsiveness
                
            except Exception as e:
                self.logger.error(f"Error monitoring Snort queue: {e}")
                time.sleep(5)

    async def analyze_traffic_with_ads(self, traffic_data: pd.DataFrame):
        """Analyze traffic using the Anomaly Detection System with enhanced features"""
        try:
            self.logger.info("Analyzing traffic with ADS")
            
            # Add to buffer for temporal analysis
            self.buffer.extend(traffic_data.to_dict('records'))
            
            # Create temporal features
            if len(self.buffer) > 1:
                traffic_data['packet_rate'] = self._calculate_packet_rate()
                traffic_data['time_since_last'] = self._calculate_time_delta()
            
            result = await handle_new_scenario(traffic_data)
            
            if result == "anomalous":
                self.stats['anomalies_detected'] += 1
                
            self.logger.info(f"Analysis result: {result}")
            return result
            
        except Exception as e:
            self.logger.error(f"Error analyzing traffic: {e}")
            return "error"

    def _calculate_packet_rate(self) -> float:
        """Calculate packet rate from buffer"""
        if len(self.buffer) < 2:
            return 0.0
        
        time_window = (self.buffer[-1]['timestamp'] - self.buffer[0]['timestamp']).total_seconds()
        return len(self.buffer) / time_window if time_window > 0 else 0.0

    def _calculate_time_delta(self) -> float:
        """Calculate time since last packet"""
        if len(self.buffer) < 2:
            return 0.0
        
        return (self.buffer[-1]['timestamp'] - self.buffer[-2]['timestamp']).total_seconds()

    def _log_statistics(self):
        """Log monitoring statistics"""
        stats = {
            'processed_packets': self.stats['processed_packets'],
            'anomalies_detected': self.stats['anomalies_detected'],
            'avg_processing_time': np.mean(self.stats['processing_time'][-1000:]),
            'buffer_size': len(self.buffer)
        }
        self.logger.info(f"Monitoring statistics: {stats}")

    async def handle_traffic(self, traffic_data, analysis_result):
        """Enhanced traffic handling with rate limiting"""
        try:
            if analysis_result == "normal":
                await self.forward_traffic(traffic_data)
            elif analysis_result == "anomalous":
                await self.block_traffic(traffic_data)
            else:
                self.logger.warning(f"Unknown analysis result: {analysis_result}")
                await self.quarantine_traffic(traffic_data)
        except Exception as e:
            self.logger.error(f"Error handling traffic: {e}")

    def forward_traffic(self, traffic_data):
        """Forward normal traffic"""
        try:
            self.logger.info(f"Forwarding normal traffic: {traffic_data}")
            # Implement your traffic forwarding logic here
            # Example: Update firewall rules, forward to next hop, etc.
            pass
        except Exception as e:
            self.logger.error(f"Error forwarding traffic: {e}")

    def block_traffic(self, traffic_data):
        """Block anomalous traffic"""
        try:
            self.logger.info(f"Blocking anomalous traffic: {traffic_data}")
            # Implement your traffic blocking logic here
            # Example: Update firewall rules, send alerts, etc.
            self.send_alert(traffic_data)
        except Exception as e:
            self.logger.error(f"Error blocking traffic: {e}")

    def quarantine_traffic(self, traffic_data):
        """Quarantine suspicious traffic for further analysis"""
        try:
            self.logger.info(f"Quarantining suspicious traffic: {traffic_data}")
            # Implement your quarantine logic here
            # Example: Move to quarantine VLAN, log for further analysis, etc.
            pass
        except Exception as e:
            self.logger.error(f"Error quarantining traffic: {e}")

    def send_alert(self, traffic_data):
        """Send alerts for anomalous traffic"""
        try:
            alert_message = f"ALERT: Anomalous traffic detected\n{traffic_data}"
            self.logger.warning(alert_message)
            # Implement your alert mechanism here
            # Example: Send email, SMS, or integrate with SIEM
            pass
        except Exception as e:
            self.logger.error(f"Error sending alert: {e}")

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
        """Edit network configuration settings"""
        try:
            with open(self.config_path, 'r') as f:
                lines = f.readlines()

            # Create backup
            self._create_backup()
            
            new_lines = []
            for line in lines:
                if line.strip().startswith('HOME_NET'):
                    new_lines.append(f'HOME_NET = "{home_net}"\n')
                elif line.strip().startswith('EXTERNAL_NET') and external_net:
                    new_lines.append(f'EXTERNAL_NET = "{external_net}"\n')
                else:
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
                
            # Update http_inspect settings similarly
            if http_inspect_config:
                # Similar implementation for HTTP inspection settings
                pass
                
            self._write_config(new_lines)
            self.logger.info("Inspection settings updated successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Error updating inspection settings: {e}")
            return False

    def edit_detection_settings(self, 
                              enable_builtin_rules: bool = None,
                              rule_paths: List[str] = None) -> bool:
        """Edit IPS detection settings"""
        try:
            with open(self.config_path, 'r') as f:
                lines = f.readlines()

            self._create_backup()
            
            ips_section = []
            ips_section.append("ips = {\n")
            
            if enable_builtin_rules is not None:
                ips_section.append(f"    enable_builtin_rules = {str(enable_builtin_rules).lower()},\n")
                
            if rule_paths:
                ips_section.append("    rules = [[")
                for path in rule_paths:
                    ips_section.append(f"        include {path}")
                ips_section.append("    ]],\n")
                
            ips_section.append("}\n")
            
            # Replace existing ips section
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
            self.logger.info("Detection settings updated successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Error updating detection settings: {e}")
            return False

    def _create_backup(self):
        """Create backup of current config file"""
        backup_path = f"{self.config_path}.backup"
        shutil.copy2(self.config_path, backup_path)
        self.logger.info(f"Created backup at {backup_path}")

    def _write_config(self, lines: List[str]):
        """Write configuration lines to file"""
        with open(self.config_path, 'w') as f:
            f.writelines(lines)

async def start_monitor(queue_file: str = "/var/log/snort/alert"):
    """Async function to start the Snort monitor"""
    try:
        # Get HOME_NET input before starting monitor
        home_net = input("Enter HOME_NET: ")
        
        # Configure network settings
        editor = SnortConfigEditor()
        editor.edit_network_config(
            home_net=home_net,
            external_net="!$HOME_NET"
        )
        # Initialize monitor with queue file
        monitor = SnortMonitor(queue_file=queue_file)
        
        # Start monitoring in background
        monitor_task = asyncio.create_task(monitor.monitor_snort_queue())
        
        # Store the task in the monitor object so it doesn't get garbage collected
        monitor._monitor_task = monitor_task
        
        return monitor
  
    except KeyboardInterrupt:
        print("\nStopping Snort monitor...")
        return None
    except Exception as e:
        print(f"Error in start_monitor: {e}")
        return None

