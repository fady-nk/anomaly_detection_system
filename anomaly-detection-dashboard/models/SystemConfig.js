const mongoose = require('mongoose');

const sysCfg = new mongoose.Schema({
  snort_queue_file:   { type: String, default: '/var/log/snort/' },
  mongo_uri:          { type: String, default: 'mongodb://localhost:27017/' },
  db_name:            { type: String, default: 'anomaly-detection' },
  traffic_collection: { type: String, default: 'traffic' },
  alerts_collection:  { type: String, default: 'alerts' },
  batch_size:         { type: Number, default: 100 },
  max_workers:        { type: Number, default: 4 },
  buffer_size:        { type: Number, default: 1000 },
  ads_enabled:        { type: Boolean, default: true },
  snort_interface:    { type: String, default: 'wlan0' },
  ads_mode:           { type: String, default: 'detection' },
  mode:               { type: String, default: 'both' },
  snort_config:       { type: String, default: '/etc/snort/snort.lua' },
  snort_args:         { type: String, default: '' },  // Added explicit field for snort_args
  rule_paths:         { type: [String], default: [] },
  custom_rules:       { type: [String], default: [] },
  daq_mode:           { type: String, default: '' },
  pcap_capture:       { type: Boolean, default: false },
  pcap_dir:           { type: String, default: '' }
}, {
  collection: 'system_config'    // ← force this exact collection name
});

sysCfg.statics.getConfig = async function() {
  let cfg = await this.findOne();
  if (!cfg) cfg = await this.create({});
  return cfg;
};

module.exports = mongoose.model('SystemConfig', sysCfg);