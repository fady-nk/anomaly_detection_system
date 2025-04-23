import { setupAuthCheck } from './middleware/authMiddleware.js';
import authApi from './api/authApi.js';

document.addEventListener('DOMContentLoaded', () => {
    setupAuthCheck();
    initializeLoginForm();
    handleQueryParams();
});

function initializeLoginForm() {
    const loginForm = document.getElementById('loginForm');
    const loginButton = document.getElementById('loginButton');
    const spinner = loginButton.querySelector('.spinner-border');
    const alertArea = document.getElementById('alertArea');
    const loginError = document.getElementById('loginError');

    loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        setLoadingState(true);
        clearErrors();

        try {
            const { username, password } = getFormValues();
            validateCredentials(username, password);

            const { token, user } = await authApi.login(username, password);
            
            localStorage.setItem('authToken', token);
            redirectBasedOnRole(user.role);

        } catch (error) {
            handleLoginError(error, alertArea, loginError);
        } finally {
            setLoadingState(false);
        }
    });

    function setLoadingState(isLoading) {
        loginButton.disabled = isLoading;
        spinner.classList.toggle('d-none', !isLoading);
    }

    function getFormValues() {
        return {
            username: document.getElementById('username').value.trim(),
            password: document.getElementById('password').value
        };
    }

    function validateCredentials(username, password) {
        if (!username || !password) {
            throw new Error('Please fill in all required fields');
        }
    }

    function redirectBasedOnRole(role) {
        const redirectPath = role === 'admin' 
            ? '/admin-dashboard.html' 
            : '/dashboard.html';
        window.location.href = redirectPath;
    }
}

function handleQueryParams() {
    const urlParams = new URLSearchParams(window.location.search);
    const error = urlParams.get('error');
    
    if (error) {
        showAlert(getErrorMessage(error), true);
        window.history.replaceState({}, document.title, window.location.pathname);
    }
}

function handleLoginError(error, alertArea, loginError) {
    console.error('Login Error:', error);
    
    const message = error.message.includes('Network Error') 
        ? 'Connection problem. Check your network.'
        : error.message;

    if (error.cause?.status === 429) {
        showAlert('Too many attempts. Try again later.', true);
    } else {
        loginError.textContent = message;
        loginError.classList.remove('d-none');
    }
}

function showAlert(message, isError = false) {
    const alertType = isError ? 'alert-danger' : 'alert-success';
    const alertHTML = `
        <div class="alert ${alertType} alert-dismissible fade show" role="alert">
            ${sanitizeHTML(message)}
            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
        </div>
    `;
    
    alertArea.innerHTML = alertHTML;
    alertArea.scrollIntoView({ behavior: 'smooth' });
}

function sanitizeHTML(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function getErrorMessage(errorCode) {
    const errorMap = {
        'auth_required': 'Authentication required',
        'invalid_session': 'Session expired - please login again',
        'rate_limit': 'Too many attempts - try again later',
        'server_error': 'Temporary server issue - try again soon',
        'maintenance': 'System maintenance in progress'
    };
    
    return errorMap[errorCode] || 'An unexpected error occurred';
}

function clearErrors() {
    const loginError = document.getElementById('loginError');
    loginError.classList.add('d-none');
}

function getCSRFToken() {
    const name = 'XSRF-TOKEN=';
    const decodedCookie = decodeURIComponent(document.cookie);
    const cookies = decodedCookie.split(';');
    for(let cookie of cookies) {
        cookie = cookie.trim();
        if (cookie.indexOf(name) === 0) {
            return cookie.substring(name.length, cookie.length);
        }
    }
    return null;
} 