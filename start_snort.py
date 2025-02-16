#!/usr/bin/env python3
import subprocess
import os
import sys
import logging
import time
import signal
import logging.handlers
from datetime import datetime
import argparse
from snort import start_monitor

class TrafficManager:
    def __init__(self, interface="eth0", config_path="/etc/snort/snort.lua", log_dir="/var/log/snort"):
        """Initialize TrafficManager with configuration"""
        self.interface = interface
        self.config_path = config_path
        self.log_dir = log_dir
        self.snort_process = None
        self.monitor = None
        self.logger = self._setup_logger()
        
    def _setup_logger(self):
        """Configure logging"""
        logger = logging.getLogger('TrafficManager')
        logger.setLevel(logging.INFO)

        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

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

    async def start_traffic_management(self):
        """Start traffic management system"""
        try:
            # Validate Snort config before starting
            if not self.validate_config():
                return False
            

            # Initialize monitor with proper queue file path
            self.logger.info("Attempting to start monitor...")
            self.monitor = await start_monitor(queue_file=f"{self.log_dir}/alert")
            if not self.monitor:
                self.logger.error("Failed to start monitor")
                return False
            self.logger.info("Monitor started successfully.")
            # Start Snort
            if not await self.start_snort():
                return False
            return True

        except Exception as e:
            self.logger.error(f"Error starting traffic management: {e}")
            return False

    async def start_snort(self):
        """Start Snort in IDS/IPS mode"""
        try:
            # Ensure DAQ directory exists and is accessible
            daq_dir = '/usr/lib/daq'
            if not os.path.exists(daq_dir):
                self.logger.error(f"DAQ directory '{daq_dir}' not found.")
                return False
            
            # Command to run Snort with IDS/IPS mode options
            cmd = [
                'snort',
                '-c', self.config_path,          # Config file
                '-i', self.interface,            # Interface
                '-D',                            # Daemon mode
                '-Q',                            # Inline mode (IPS)
                '--daq', 'afpacket',             # Use AF_PACKET for inline mode
                '--daq-mode', 'inline',          # Set DAQ to inline mode
                '--daq-var', 'buffer_size_mb=256', # DAQ buffer size
                '-u', 'snort',                   # Run as snort user
                '-g', 'snort',                   # Run as snort group
                '-l', self.log_dir,              # Log directory
                '--daq-dir', daq_dir,            # DAQ directory
                '-A', 'full'                     # Full alerts
            ]

            # Create log directory if it doesn't exist
            if not os.path.exists(self.log_dir):
                os.makedirs(self.log_dir)
                os.chmod(self.log_dir, 0o755)

            self.logger.info(f"Starting Snort in IDS/IPS mode on interface {self.interface}")
            self.snort_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )

            # Wait for Snort to start
            time.sleep(2)

            # Check if process is running
            if self.snort_process.poll() is None:
                self.logger.info("Snort started successfully")
                return True
            else:
                # Get error message if start failed
                _, stderr = self.snort_process.communicate()
                self.logger.error(f"Failed to start Snort: {stderr.decode()}")
                return False

        except Exception as e:
            self.logger.error(f"Error starting Snort: {e}")
            return False

    async def handle_traffic(self, traffic_data):
        """Handle traffic based on Snort alerts"""
        try:
            # Process traffic data
            if self.monitor:
                await self.monitor.handle_traffic(traffic_data)
            else:
                self.logger.warning("SnortMonitor not initialized")

        except Exception as e:
            self.logger.error(f"Error handling traffic: {e}")

    def cleanup(self, signum, frame):
        """Cleanup function for graceful shutdown"""
        self.logger.info("Shutting down traffic management system...")

        # Stop Snort
        if self.snort_process:
            self.snort_process.terminate()
            try:
                self.snort_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.snort_process.kill()

        # Stop monitor
        if self.monitor:
            self.monitor.cleanup()

        self.logger.info("Traffic management system shutdown complete")
        sys.exit(0)

    def validate_config(self):
        """Validate Snort configuration"""
        try:
            # First check if config file exists
            if not os.path.exists(self.config_path):
                self.logger.error(f"Configuration file not found: {self.config_path}")
                return False
                
            # Check if file is readable
            if not os.access(self.config_path, os.R_OK):
                self.logger.error(f"Configuration file is not readable: {self.config_path}")
                return False
                
            # Try to fix config file first
            if not self.fix_config_file():
                return False
                
            # Validate Snort configuration
            result = subprocess.run(
                ['snort', '-T', '-c', self.config_path],
                capture_output=True,
                text=True,
                check=False
            )
            
            if result.returncode != 0:
                self.logger.error(f"Snort configuration validation failed: {result.stderr}")
                # Log the specific line number where the error occurred
                for line in result.stderr.splitlines():
                    if "line" in line.lower():
                        self.logger.error(f"Error details: {line}")
                return False
                
            self.logger.info("Snort configuration validated successfully")
            return True
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error executing Snort: {e}")
            return False
        except Exception as e:
            self.logger.error(f"Error validating configuration: {e}")
            return False

    def fix_config_file(self):
        """Fix common syntax errors in snort.conf"""
        try:
            # Backup original config
            backup_path = f"{self.config_path}.backup"
            if not os.path.exists(backup_path):
                self.logger.info(f"Creating backup at {backup_path}")
                os.system(f"cp {self.config_path} {backup_path}")
            
            # Read and fix config file
            with open(self.config_path, 'r') as f:
                lines = f.readlines()
                
            fixed_lines = []
            for i, line in enumerate(lines):
                # Remove any BOM characters
                line = line.replace('\ufeff', '')
                
                # Fix comment formatting
                if line.strip().startswith('#'):
                    # Ensure proper spacing after #
                    line = '# ' + line.lstrip('#').lstrip()
                
                # Fix include paths if needed
                if 'include' in line and '$' in line:
                    line = line.replace('${RULE_PATH}', '/etc/snort/rules')
                    line = line.replace('${SO_RULE_PATH}', '/etc/snort/so_rules')
                    
                fixed_lines.append(line)
                
            # Write fixed config
            with open(self.config_path, 'w') as f:
                f.writelines(fixed_lines)
                
            self.logger.info("Configuration file has been fixed")
            return True
            
        except Exception as e:
            self.logger.error(f"Error fixing configuration: {e}")
            return False

async def run_all():
    """Run the traffic management system"""
    try:
        # Parse arguments and create manager
        parser = argparse.ArgumentParser(description='Traffic Management System')
        parser.add_argument('-i', '--interface', default='eth0',
                        help='Network interface to monitor')
        parser.add_argument('-c', '--config', default='/etc/snort/snort.lua',
                        help='Path to Snort configuration file')
        parser.add_argument('-l', '--logdir', default='/var/log/snort',
                        help='Path to log directory')

        args = parser.parse_args()

        # Create TrafficManager instance
        manager = TrafficManager(
            interface=args.interface,
            config_path=args.config,
            log_dir=args.logdir
        )

        # Register signal handlers
        signal.signal(signal.SIGINT, manager.cleanup)
        signal.signal(signal.SIGTERM, manager.cleanup)
        # Start traffic management
        await manager.start_traffic_management()

        
            
    except Exception as e:
        logging.error(f"Error in run_all: {e}")
        raise

if __name__ == "__main__":
    import asyncio

    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )
    # Run everything in a single asyncio.run call
    asyncio.run(run_all())
    
