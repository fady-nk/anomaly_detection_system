const { client } = require('../config/database');

const isAdmin = async (req, res, next) => {
    try {
        const db = client.db('anomaly_detection');
        const user = await db.collection('users').findOne({ username: req.user.username });
        
        if (user && user.role === 'admin') {
            next();
        } else {
            res.status(403).json({ error: 'Admin access required' });
        }
    } catch (error) {
        res.status(500).json({ error: 'Failed to verify admin status' });
    }
};

module.exports = isAdmin;