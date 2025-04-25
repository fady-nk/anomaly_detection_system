const mongoose = require('mongoose');

const sysCfg = new mongoose.Schema({
  // Snort basic configuration
  snort_interface:    { type: String, default: 'wlan0' },          // Snort Interface/IP
  snort_config:       { type: String, default: '/etc/snort/snort.lua' },
  snort_output_dir:   { type: String, default: '/var/log/snort' }, // Snort Output Dir (new)
  snort_alert_file:   { type: String, default: '/var/log/snort/alert' }, // Renamed from snort_queue_file
  snort_rules_path:   { type: String, default: '' }, // Main Snort Rules Path (new)
  
  // Network definitions
  home_network:       { type: String, default: '' },            // Home Network (new)
  external_network:   { type: String, default: '' },            // External Network (new)
  
  // MongoDB settings
  mongo_uri:          { type: String, default: 'mongodb://localhost:27017/' },
  db_name:            { type: String, default: 'anomaly-detection' },
  traffic_collection: { type: String, default: 'traffic' },
  alerts_collection:  { type: String, default: 'alerts' },
  
  // Performance settings
  batch_size:         { type: Number, default: 100 },
  max_workers:        { type: Number, default: 4 },
  buffer_size:        { type: Number, default: 1000 },
  
  // Rules configuration
  rule_paths:         { type: [String], default: [] },             // Rule Path(s) 
  custom_rules:       { type: [String], default: [] },             // Custom Rule(s)
  
  // DAQ and PCAP configuration
  daq_mode:           { type: String, default: 'afpacket' },       // Updated with default value
  pcap_capture:       { type: Boolean, default: false },
  pcap_dir:           { type: String, default: '/var/log/snort/pcap' }, // Added default value
  
  // Mode settings
  ads_enabled:        { type: Boolean, default: true },
  ads_mode:           { type: String, default: 'detection' },      // detection or prevention
  mode:               { type: String, default: 'both' },           // snort, ads, or both
  
  // Extra arguments
  snort_args:         { type: String, default: '' },               // Extra Snort Args
}, {
  collection: 'system_config'    // ← force this exact collection name
});

sysCfg.statics.getConfig = async function() {
  let cfg = await this.findOne();
  if (!cfg) cfg = await this.create({});
  return cfg;
};

module.exports = mongoose.model('SystemConfig', sysCfg);