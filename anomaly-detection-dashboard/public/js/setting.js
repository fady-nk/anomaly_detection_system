// Function to update the toggle button state
function updateButtonState(isRunning) {
    const btn = document.getElementById('toggleButton');
    if (btn) {
        btn.classList.remove('btn-danger', 'btn-success');
        btn.classList.add(isRunning ? 'btn-danger' : 'btn-success');
        btn.textContent = isRunning ? 'Stop Detection' : 'Start Detection';
    }
}

// Function to update the current status badge
function updateCurrentStatus(isRunning) {
    const statusElement = document.getElementById('currentStatus');
    if (statusElement) {
        statusElement.textContent = isRunning ? 'ACTIVE' : 'INACTIVE';
        statusElement.classList.remove('bg-success', 'bg-danger');
        statusElement.classList.add(isRunning ? 'bg-success' : 'bg-danger');
    }
}
// Function to update the PID status
function updatePidStatus(pid) {
    const pidElement = document.getElementById('pidStatus');
    if (pidElement) {
        pidElement.textContent = pid ? `PID: ${pid}` : 'N/A';
    }
}
// Function to update the uptime display
let updateInterval = null;

function updateUptime() {
    fetch(`${window.location.origin}/settings/status`)  // Updated URL using full origin
        .then(response => response.json())
        .then(data => {
            const uptimeElement = document.getElementById('uptime');
            if (uptimeElement) {
                if (data.running) {
                    // Calculate uptime dynamically
                    const uptimeSeconds = Math.floor((new Date() - new Date(data.lastUpdate)) / 1000);
                    uptimeElement.textContent = formatDuration(uptimeSeconds);
                } else {
                    uptimeElement.textContent = 'INACTIVE';
                }
            }
            // Update the button and current status
            updateButtonState(data.running);
            updateCurrentStatus(data.running);
            updatePidStatus(data.pid);
        })
        .catch(error => console.error('Error fetching status:', error));
}

// Format duration in seconds to HH:MM:SS
function formatDuration(seconds) {
    const hours = Math.floor(seconds / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    const secs = seconds % 60;
    return `${String(hours).padStart(2, '0')}:${String(minutes).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

// Event listener for the toggle button
document.addEventListener('DOMContentLoaded', () => {
    const toggleButton = document.getElementById('toggleButton');
    if (toggleButton) {
        const newToggleButton = toggleButton.cloneNode(true);
        toggleButton.replaceWith(newToggleButton);

        newToggleButton.addEventListener('click', async () => {
            try {
                // First get the latest settings to ensure they're used
                await fetch(`${window.location.origin}/settings/config`, {
                    method: 'GET',
                    credentials: 'include',
                });
                
                // Then toggle the detection process with those settings
                const response = await fetch(`${window.location.origin}/settings/toggle`, {
                    method: 'POST',
                    credentials: 'include',
                });
                
                if (!response.ok) throw new Error(`HTTP ${response.status}`);
                const result = await response.json();
                updateCurrentStatus(result.running);
                updatePidStatus(result.pid);
                if (result.running) {
                    if (!updateInterval) {
                        updateInterval = setInterval(updateUptime, 500);
                    }
                } else {
                    if (updateInterval) {
                        clearInterval(updateInterval);
                        updateInterval = null;
                    }
                }
            } catch (error) {
                console.error('Error:', error.message);
                alert('Error toggling system status:\n' + error.message);
            }
        });
    }

    // Completely rewritten form handling code
    const form = document.getElementById('settingsForm');
    if (form) {
        form.addEventListener('submit', async function(e) {
            e.preventDefault();

            const formData = new FormData(this);
            const btn = this.querySelector('button[type="submit"]');
            btn.disabled = true;

            try {
                // Convert FormData to JSON object for better control
                const formObject = {};
                formData.forEach((value, key) => {
                    // Handle special cases like checkboxes
                    if (key === 'pcap_capture' || key === 'ads_enabled') {
                        formObject[key] = true; // Checkbox is present in form data only when checked
                    } else {
                        formObject[key] = value;
                    }
                });
                
                // Add explicit false values for unchecked checkboxes
                if (!formObject.hasOwnProperty('pcap_capture')) {
                    formObject.pcap_capture = false;
                }
                if (!formObject.hasOwnProperty('ads_enabled')) {
                    formObject.ads_enabled = false;
                }

                // Handle arrays (comma-separated values)
                if (formObject.rule_paths) {
                    formObject.rule_paths = formObject.rule_paths.split(',').map(p => p.trim());
                }
                if (formObject.custom_rules) {
                    formObject.custom_rules = formObject.custom_rules.split(',').map(r => r.trim());
                }

                // Log what we're sending for debugging
                console.log('Sending form data:', formObject);

                // Send as JSON instead of FormData
                const response = await fetch(`${window.location.origin}/settings/config`, {
                    method: 'POST',
                    credentials: 'include',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-Requested-With': 'XMLHttpRequest'
                    },
                    body: JSON.stringify(formObject)
                });
                
                if (!response.ok) throw new Error(`HTTP ${response.status}`);
                
                const result = await response.json();
                console.log('Server response:', result);
                
                alert('Settings saved successfully');
                location.reload();
            } catch (error) {
                console.error('Config save error:', error);
                alert('Failed to save:\n' + error.message);
            } finally {
                btn.disabled = false;
            }
        });
    }

    // Initial call to update uptime
    updateUptime();
});

// Update uptime every second
setInterval(updateUptime, 500);
updateUptime(); // Initial call


