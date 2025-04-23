const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const User = require('../models/User');
const {authMiddleware} = require('../middleware/auth');

router.get('/login', (req, res) => {
    if(authMiddleware){
        res.redirect('/dashboard')
    }
    else{
        res.render('index', { title: 'Login' });
    }
});
router.get('/', (req, res) => {
    if(authMiddleware){
        res.redirect('/dashboard')
    }
    else{
        res.render('index', { title: 'Login' });
    }
});
router.post('/login', async (req, res) => {
    const username = req.body.username;
    const password = req.body.password;
    try {

        // Find user
        const user = await User.findOne({ username: username });
        
        if (!user) {
            return res.render('index', {
                title: 'Login',
                error: 'Invalid user'
            });
        }

        // Verify password exists
        if (!user.password) {
            console.error('User has no password set:', user.username);
            return res.render('index', {
                title: 'Login',
                error: 'Account configuration error'
            });
        }

        // Compare passwords
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.render('index', {
                title: 'Login',
                error: 'Invalid credentials'
            });
        }

        // Set session and redirect
        req.session.regenerate(err => {
            if (err) throw err;
            
            req.session.user = {
                id: user._id,
                username: user.username,
                role: user.role
            };

            req.session.save(err => {
                if (err) throw err;
                res.redirect('/dashboard');
            });
        });authMiddleware

    } catch (err) {
        console.error('Login error:', err);
        res.render('index', {
            title: 'Login',
            error: 'Login failed. Please try again.'
        });
    }
});

router.get('/logout', (req, res) => {
    req.session.destroy(err => {
        if (err) console.error('Logout error:', err);
        res.redirect('/login');
    });
});

module.exports = router; 