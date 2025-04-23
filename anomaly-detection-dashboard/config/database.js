const mongoose = require('mongoose');
require('dotenv').config();
const bcrypt = require('bcrypt');
const { MongoClient } = require('mongodb');

// MongoDB Client for direct operations
const uri = process.env.MONGO_URI || 'mongodb://localhost:27017/anomaly-detection';
const client = new MongoClient(uri, { useNewUrlParser: true, useUnifiedTopology: true });

// Initialize the MongoDB connection
(async () => {
    try {
        await client.connect();
        console.log('✅ MongoDB client connected');
    } catch (error) {
        console.error('MongoDB client connection failed:', error);
    }
})();

const connectDB = async () => {
    try {
        await mongoose.connect(process.env.MONGO_URI, {
            useNewUrlParser: true,
            useUnifiedTopology: true
        });
        console.log('✅ MongoDB connected successfully');
        
        // Check if admin exists
        const User = mongoose.model('User');
        
        const adminExists = await User.findOne({ role: 'admin' });
        
        if (!adminExists) {
            const adminUser = new User({
                username: process.env.ADMIN_USERNAME || 'admin',
                email: process.env.ADMIN_EMAIL || 'admin@example.com',
                password: process.env.ADMIN_PASSWORD || 'admin123',
                role: 'admin',
                createdAt: new Date()
            });
            
            await adminUser.save();
            console.log('🔑 Default admin user created');
        }
    } catch (error) {
        console.error('Database error:', error.message);
        process.exit(1);
    }
};

module.exports = { connectDB, client }; 