const express = require('express');
const session = require('express-session');
const router = express.Router();
const hbs = require('hbs');
const path = require('path');
const {authMiddleware} = require('./middleware/auth');
const { connectDB } = require('./config/database');
const { engine } = require('express-handlebars');
const MongoStore = require('connect-mongo');
const bodyParser = require('body-parser');
const app = express();
const port = process.env.PORT || 3000;
const SystemConfig = require('./models/SystemConfig');

// Database connection
connectDB();

// Handlebars setup
hbs.registerHelper('formatDate', (date) => {
    return date ? new Date(date).toLocaleString() : 'N/A';
});

hbs.registerHelper('formatDuration', (startDate) => {
    const diff = Date.now() - new Date(startDate).getTime();
    const seconds = Math.floor(diff / 1000);
    return `${seconds}s`;
});
hbs.registerHelper('eq', (a, b) => a === b);
hbs.registerHelper('parseJSON', function(context) {
    if (!context) {
        return [];  // Return empty array for undefined or null input
    }
    
    try {
        return JSON.parse(context);
    } catch (error) {
        console.error("Error parsing JSON in template:", error, "Context:", context);
        return [];  // Return empty array on parse failure
    }
});

app.set('view engine', 'hbs');
app.set('views', path.join(__dirname, 'views'));
app.use(bodyParser.json());
// Register partials directory
//hbs.registerPartials(path.join(__dirname, 'views/partials'));


// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    store: MongoStore.create({
        mongoUrl: process.env.MONGO_URI,
        ttl: 14 * 24 * 60 * 60
    }),
    cookie: {
        secure: process.env.NODE_ENV === 'production',
        maxAge: 1000 * 60 * 60 * 24,
        httpOnly: true,
        sameSite: 'lax'
    },
    store: MongoStore.create({
        mongoUrl: process.env.MONGO_URI,
        ttl: 14 * 24 * 60 * 60 // 14 days
    })
}));

// After session middleware
app.use((req, res, next) => {
    res.locals.user = req.session.user || null; // Makes user available in all templates
    res.locals.isAuthenticated = !!req.session.user; // Boolean helper
    next();
});



// Route imports
const authRoutes = require('./routes/authRoutes');
const dashboardRoutes = require('./routes/dashboard');
const analysisRoutes = require('./routes/analysis');
const usersRoutes = require('./routes/users');
const settingRoutes = require('./routes/setting');
// Route mounting
app.use('/', authRoutes);
app.use('/login',authRoutes);
app.use('/analysis',authMiddleware, analysisRoutes);
app.use('/dashboard',authMiddleware,dashboardRoutes );
app.use('/users',authMiddleware,usersRoutes );
app.use('/settings', authMiddleware, settingRoutes);
// Error handling
app.use(require('./middleware/error'));

// Initialize default config on startup
async function initializeConfig() {
    try {
        await SystemConfig.getConfig();
        console.log('System configuration initialized');
    } catch (err) {
        console.error('Config initialization failed:', err);
    }
}
initializeConfig();

const server = app.listen(port, () => {
    console.log(`Server running on port ${port}`);
});

// Handle port in use errors
server.on('error', (error) => {
    if (error.code === 'EADDRINUSE') {
        console.error(`Port ${port} is already in use`);
        process.exit(1);
    } else {
        console.error('Server error:', error);
    }
});

