const mongoose = require('mongoose');

const AlertSchema = new mongoose.Schema({
    timestamp: { type: Date, default: Date.now },
    source_ip: String,
    dest_ip: String,
    source_mac: String,
    dest_mac: String,
    protocol: String,
    source_port: Number,
    dest_port: Number,
    alert_type: String,
    detected_by: String,
    label: String,
    attack_cat: String,
    severity: String,
    blocked: Boolean,
    raw_alert: String
    // ...other alert fields...
});

module.exports = mongoose.model('alerts', AlertSchema);
