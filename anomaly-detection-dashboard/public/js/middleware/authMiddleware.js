export function requireAuth() {
    const token = localStorage.getItem('authToken');
    const publicPaths = ['/', '/index.html'];
    const currentPath = window.location.pathname;

    if (!token && !publicPaths.includes(currentPath)) {
        window.location.replace('/?error=session_expired');
        return false;
    }

    if (token && publicPaths.includes(currentPath)) {
        window.location.replace('/pages/dashboard.html');
        return false;
    }

    return true;
}

export function setupAuthCheck() {
    const token = localStorage.getItem('authToken');
    const publicPages = ['/', '/index.html'];
    
    if (!token && !publicPages.some(page => window.location.pathname.endsWith(page))) {
        window.location.href = '/';
    }
    
    // Intercept all fetch requests
    const originalFetch = window.fetch;
    window.fetch = async (url, options = {}) => {
        options.headers = {
            ...options.headers,
            'Authorization': `Bearer ${token}`
        };
        
        const response = await originalFetch(url, options);
        
        if (response.status === 401) {
            localStorage.removeItem('authToken');
            window.location.href = '/';
        }
        
        return response;
    };
} 