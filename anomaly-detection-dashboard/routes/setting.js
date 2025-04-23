const express = require('express');
const router = express.Router();
const { exec, spawn } = require('child_process');
const path = require('path');
const { authMiddleware } = require('../middleware/auth');
const isAdmin = require('../middleware/admin');
const SystemConfig = require('../models/SystemConfig');

// System control state
let systemProcess = null;
let systemStatus = {
    running: false,
    lastUpdate: null,
    pid: null
};

// Snort process management
function startSnortProcess(cfg) {
    // Remove stale process if exists.
    if (systemProcess) {
        systemProcess.kill('SIGTERM');
        systemProcess = null;
    }
    // Updated path: two directories up
    const script = path.join(__dirname, '..', '..', 'snort.py');
    const args = [];

    // required arguments with validated mode (default to 'snort')
    const validModes = ['snort', 'ads', 'both'];
    const mode = (cfg.mode && validModes.includes(cfg.mode)) ? cfg.mode : 'snort';
    args.push('--interface', cfg.snort_interface);
    args.push('--config',    cfg.snort_config);
    args.push('--mode',      mode);

    // optional arguments (remove duplicate push for mode)
    if (cfg.log_dir)         args.push('--log-dir', cfg.log_dir);
    if (cfg.ads_mode)        args.push('--ads-mode', cfg.ads_mode);
    if (cfg.mongo_uri)       args.push('--mongo-uri', cfg.mongo_uri);
    if (cfg.db_name)         args.push('--db-name',   cfg.db_name);
    if (cfg.batch_size)      args.push('--batch-size', cfg.batch_size.toString());
    if (cfg.home_net)        args.push('--home-net', cfg.home_net);
    if (cfg.external_net)    args.push('--external-net', cfg.external_net);
    if (cfg.rule_paths && cfg.rule_paths.length)
        cfg.rule_paths.forEach(p => args.push('--rule-path', p));
    if (cfg.custom_rules && cfg.custom_rules.length)
        cfg.custom_rules.forEach(r => args.push('--custom-rule', r));
    if (cfg.daq_mode)        args.push('--daq-mode', cfg.daq_mode);
    if (cfg.pcap_capture)    args.push('--pcap-capture');
    if (cfg.pcap_dir)        args.push('--pcap-dir', cfg.pcap_dir);

    // any raw args after “--”
    if (cfg.snort_args) {
        args.push('--', ...cfg.snort_args.split(/\s+/));
    }

    systemProcess = spawn('python3', [ script, ...args ], { env: process.env, stdio: 'inherit' });
    systemStatus = { running: true, pid: systemProcess.pid, lastUpdate: new Date() };

    systemProcess.on('error', err => console.error("Snort process error:", err));
    systemProcess.on('exit', code => {
        console.log("Snort process exited with code", code);
        systemStatus.running = false;
        systemProcess = null;
    });
}

// Add correct root route handler
router.get('/',authMiddleware, async (req, res) => {
    try {
        const config = await SystemConfig.getConfig();
        res.render('admin/settings', {
            systemStatus: systemStatus,
            config: config || {},
            title: 'Settings',
            isSettings: true
        });
    } catch (error) {
        console.error('Settings page error:', error);
        res.status(500).send('Error loading settings page');
    }
});

// Get system status
router.get('/status',authMiddleware, async (req, res) => {
    try {
        res.json(systemStatus);
    } catch (error) {
        console.error('Status check error:', error);
        res.status(500).json({ 
            error: 'Failed to get system status',
            code: 'STATUS_CHECK_ERROR'
        });
    }
});

// Toggle system - Fixed version using router.all to accept GET/POST requests to fix HTTP 404
router.all('/toggle', authMiddleware, async (req, res) => {
    if (systemStatus.running) {
        if (systemProcess) systemProcess.kill('SIGTERM');
        systemProcess = null;
        systemStatus.running = false;
    } else {
        const cfg = await SystemConfig.getConfig();
        startSnortProcess(cfg);
    }
    systemStatus.lastUpdate = new Date();
    res.json(systemStatus);
});

// Get configuration - Fixed version
router.get('/config',authMiddleware, async (req, res) => {
    try {
        const config = await SystemConfig.findOne({}, { projection: { _id: 0 } });
        
        res.json(config || {});
    } catch (error) {
        console.error('Config fetch error:', error);
        res.status(500).json({ 
            error: 'Configuration unavailable',
            code: 'CONFIG_FETCH_ERROR' 
        });
    }
});

// Update configuration - Fixed version (PUT)
router.put('/config', authMiddleware, async (req, res) => {
    try {
        const cfg = await SystemConfig.getConfig();
        Object.assign(cfg, {
            mongo_uri: req.body.mongo_uri,
            db_name: req.body.db_name,
            mode: req.body.mode,         // persist the mode setting
            // Set default snort_config if missing or "undefined"
            snort_config: (req.body.snort_config && req.body.snort_config !== "undefined")
                          ? req.body.snort_config : "/etc/snort/snort.lua"
            /* … any other persisted fields … */
        });
        await cfg.save();
        if (systemProcess) systemProcess.kill('SIGHUP'); // reload on change
        res.json(cfg);
    } catch(err) {
        handleConfigError(res, err);
    }
});

// Update configuration - Add POST handler for form submissions
router.post('/config', authMiddleware, async (req, res) => {
    try {
        const cfg = await SystemConfig.getConfig();
        Object.assign(cfg, {
            mongo_uri: req.body.mongo_uri,
            db_name: req.body.db_name,
            mode: req.body.mode,
            ads_mode: req.body.ads_mode,
            snort_interface: req.body.snort_interface,
            // Use default if snort_config is missing/undefined
            snort_config: (req.body.snort_config && req.body.snort_config !== "undefined")
                          ? req.body.snort_config : "/etc/snort/snort.lua",
            rule_paths: req.body.rule_paths?.split(',').map(s => s.trim()) || [],
            custom_rules: req.body.custom_rules?.split(',').map(s => s.trim()) || [],
            daq_mode: req.body.daq_mode,
            pcap_capture: !!req.body.pcap_capture,
            pcap_dir: req.body.pcap_dir,
            snort_args: req.body.snort_args
        });
        await cfg.save();
        
        if (systemProcess) systemProcess.kill('SIGHUP'); // reload on change
        
        // For API requests, return JSON
        if (req.xhr || req.headers.accept.includes('application/json')) {
            return res.json(cfg);
        }
        
        // For form submissions, redirect back to settings page with success message
        req.flash('success', 'Settings saved successfully');
        res.redirect('/settings');
    } catch(err) {
        handleConfigError(res, err);
    }
});

// Error handling helper
function handleConfigError(res, error) {
    if (error.name === 'ValidationError') {
        return res.status(400).json({
            error: 'Validation failed',
            fields: Object.keys(error.errors)
        });
    }
    res.status(500).json({ error: 'Server error' });
}

// Initialize configuration and start Snort
async function initializeConfig() {
    try {
        const cfg = await SystemConfig.getConfig();
        console.log('System configuration initialized:', cfg);
        // Ensure a valid configuration file path using default if necessary
        const snortConfig = (cfg.snort_config && cfg.snort_config !== "undefined")
                            ? cfg.snort_config : "/etc/snort/snort.lua";
        const script = path.join(__dirname, '..', '..', 'snort.py');
        const validModes = ['snort', 'ads', 'both'];
        const mode = (cfg.mode && validModes.includes(cfg.mode)) ? cfg.mode : 'snort';
        const args = [
            '--interface', cfg.snort_interface,
            '--config', snortConfig,
            '--mode', mode,
            '--ads-mode', cfg.ads_mode,
            '--mongo-uri', cfg.mongo_uri,
            '--db-name', cfg.db_name,
            // …etc push the rest of cfg.* only if set…
        ];
        spawn('python3', [ script, ...args ], { env: process.env, stdio: 'inherit' });
        console.log('Snort started with args:', args);
    } catch (err) {
        console.error('Config initialization failed:', err);
    }
}
initializeConfig();

module.exports = router;