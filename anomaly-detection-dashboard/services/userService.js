const bcrypt = require('bcrypt');
const { client } = require('../config/database');

async function createAdminIfNotExists() {
    try {
        const db = client.db('anomaly-detection');
        const adminUser = await db.collection('users').findOne({ username: 'admin' });

        if (!adminUser) {
            const hashedPassword = await bcrypt.hash('admin123', 10);
            await db.collection('users').insertOne({
                username: 'admin',
                password: hashedPassword,
                role: 'admin',
                createdAt: new Date()
            });
            console.log('Default admin user created');
        }
    } catch (error) {
        console.error('Error creating admin user:', error);
        throw error;
    }
}

module.exports = { createAdminIfNotExists }; 