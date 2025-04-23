// Authentication middleware
const authMiddleware = (req, res, next) => {
    try {
        // Check for valid user session
        if (!req.session?.user?.id) {
            // Store requested URL before redirect
            req.session.returnTo = req.originalUrl;
            return res.render('index');
        }

        // Verify session consistency
        if (!req.session.user.username || !req.session.user.role) {
            console.warn('Invalid session structure for user:', req.session.user.id);
            req.session.destroy();
            return res.render('index');
        }

        next();
    } catch (err) {
        console.error('Auth middleware error:', err);
        res.status(500).redirect('/login?error=server_error');
    }
};

module.exports = { authMiddleware };

