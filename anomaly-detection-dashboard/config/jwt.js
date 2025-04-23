const crypto = require('crypto');

// Validate JWT secret in production
if (process.env.NODE_ENV === 'production' && !process.env.JWT_SECRET) {
    throw new Error('JWT_SECRET environment variable is required in production');
}

module.exports = {
    JWT_SECRET: 'local-anomaly-detection-secret',
    JWT_EXPIRES_IN: process.env.JWT_EXPIRES_IN || '24h',
    COOKIE_SETTINGS: {
        httpOnly: true,
        maxAge: 3600000 // 1 hour
    }
}; 