const express = require('express');
const router = express.Router();
const authenticateToken = require('../middleware/auth');
const isAdmin = require('../middleware/admin');
const { client } = require('../config/database');

// Get system logs
router.get('/', authenticateToken, async (req, res) => {
    try {
        const db = client.db('anomaly-detection');
        const logs = await db.collection('system_logs')
            .find({})
            .sort({ timestamp: -1 })
            .limit(100)
            .toArray();
            
        res.json(logs);
    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch logs' });
    }
});

// Add new log entry
router.post('/', authenticateToken, async (req, res) => {
    try {
        const db = client.db('anomaly-detection');
        const logEntry = {
            ...req.body,
            timestamp: new Date(),
            userId: req.user.userId
        };
        
        await db.collection('system_logs').insertOne(logEntry);
        res.status(201).json({ message: 'Log entry created' });
    } catch (error) {
        res.status(500).json({ error: 'Failed to create log entry' });
    }
});

// Clear logs (admin only)
router.delete('/', authenticateToken, isAdmin, async (req, res) => {
    try {
        const db = client.db('anomaly-detection');
        await db.collection('system_logs').deleteMany({});
        res.json({ message: 'Logs cleared successfully' });
    } catch (error) {
        res.status(500).json({ error: 'Failed to clear logs' });
    }
});

module.exports = router; 