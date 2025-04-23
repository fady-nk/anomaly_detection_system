const { client } = require('../config/database');

class LogService {
    static async addLog(category, message, userId, metadata = {}, deduplicationKey = null) {
        const db = client.db('anomaly-detection');
        
        // Create log entry
        const logEntry = {
            timestamp: new Date(),
            category,
            message,
            userId: userId || 'anonymous',
            metadata: metadata || {}
        };
        
        // Deduplication check if a key is provided
        if (deduplicationKey) {
            // Add a deduplication key based on message and userId
            const dedupQuery = {
                message: message,
                userId: userId || 'anonymous',
                "metadata.fileId": metadata.fileId || null
            };
            
            // Check if a similar log exists in the last minute
            const existingLog = await db.collection('system_logs').findOne({
                ...dedupQuery,
                timestamp: { $gte: new Date(Date.now() - 60000) } // Last minute
            });
            
            if (existingLog) {
                console.log(`Duplicate log prevented: ${message}`);
                return existingLog._id; // Return existing log ID
            }
        }
        
        // Insert new log
        const result = await db.collection('system_logs').insertOne(logEntry);
        return result.insertedId;
    }

    static async getSystemLogs(limit = 100) {
        try {
            const db = client.db('anomaly-detection');
            return await db.collection('system_logs')
                .find({})
                .sort({ timestamp: -1 })
                .limit(limit)
                .toArray();
        } catch (error) {
            console.error('Failed to get logs:', error);
            return [];
        }
    }
}

module.exports = LogService;