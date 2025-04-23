const express = require('express');
const router = express.Router();
const { body, validationResult } = require('express-validator');
const { authMiddleware } = require('../middleware/auth');
const User = require('../models/User');
const bcrypt = require('bcrypt');


router.post('/', async (req, res) => {
    const { username, email, password, role } = req.body;

    try {
        // Check if the user already exists
        const existingUser = await User.findOne({ $or: [{ username }, { email }] });
        if (existingUser) {
            return res.status(400).json({ error: 'Username or email already exists' });
        }

        // Hash the password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Create a new user
        const newUser = new User({
            username,
            email,
            password: hashedPassword,
            role,
            createdAt: new Date()
        });

        // Save the user to the database
        await newUser.save();

        res.status(201).json({ message: 'User created successfully' });
    } catch (error) {
        console.error('User creation error:', error);
        res.status(500).json({ error: 'User creation failed' });
    }
});



router.get('/', async (req, res) => {
  
    try {
        const users = await User.find()
        .select('-password') // Exclude password field
        .lean();

        res.render('admin/users', {
            title: 'Manage Users',
            user: req.session.user,
            users: users,
            isUsers:true // Pass users array to template
        });
        
    } catch (err) {
        console.error('User fetch error:', err);
        res.status(500).render('error', {
            title: 'Error',
            error: 'Failed to load user data',
            err
        });
    }
});

module.exports = router; 