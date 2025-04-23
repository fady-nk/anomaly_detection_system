document.addEventListener('DOMContentLoaded', function() {
    console.log('DOM fully loaded and parsed');

    const form = document.getElementById('createUserForm');
    if (!form) {
        console.error('Form not found');
        return;
    }

    form.addEventListener('submit', async function(event) {
        event.preventDefault(); // Prevent the default form submission

        const username = document.getElementById('username').value;
        const email = document.getElementById('email').value;
        const password = document.getElementById('password').value;
        const isAdmin = document.getElementById('isAdmin').checked;
        const role = isAdmin ? 'admin' : 'user';

        try {
            // Fix: Change the URL to the correct endpoint
            const response = await fetch('/users', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ username, email, password, role }),
            });

            const data = await response.json();
            const messageDiv = document.getElementById('responseMessage');

            if (response.ok) {
                messageDiv.innerHTML = `<div class="alert alert-success">${data.message}</div>`;
                // Clear the form after successful submission
                form.reset();
            } else {
                messageDiv.innerHTML = `<div class="alert alert-danger">${data.error || 'User creation failed'}</div>`;
            }
        } catch (error) {
            console.error('Error:', error);
            document.getElementById('responseMessage').innerHTML = `<div class="alert alert-danger">An error occurred while creating the user.</div>`;
        }
    });
});
