// Get the initial time range from the select element
let currentTimeRange = document.getElementById('timeRange')?.value || '24h';
let charts = {};

// Add these variables at the top of your file
let currentDetailsPage = 1;
let detailsPageSize = 20;

// Initialize charts and real-time updates
document.addEventListener('DOMContentLoaded', function() {
    const timeRangeSelector = document.getElementById('timeRange');
    const timeRangeSelect = document.getElementById('timeRangeSelect');
    const trafficDetailsBody = document.getElementById('trafficDetailsBody');
    const dailyPatternsChart = document.getElementById('dailyPatterns');
    const weeklyDistributionChart = document.getElementById('weeklyDistribution');

    // Upload form elements
    const uploadForm = document.getElementById('uploadForm');
    const uploadStatus = document.getElementById('uploadStatus');
    const uploadProgressBar = document.getElementById('uploadProgressBar');
    const uploadMessage = document.getElementById('uploadMessage');
    const analysisResults = document.getElementById('analysisResults');
    const resultsContent = document.getElementById('resultsContent');

    // Handle file upload form submission
    if (uploadForm) {
        uploadForm.addEventListener('submit', function(e) {
            e.preventDefault();
            
            const formData = new FormData(this);
            const fileInput = document.getElementById('fileInput');
            
            if (!fileInput.files[0]) {
                alert('Please select a file to upload');
                return;
            }
            
            // Show upload status
            uploadStatus.classList.remove('d-none');
            uploadProgressBar.style.width = '0%';
            uploadMessage.textContent = 'Uploading file...';
            uploadMessage.className = 'mt-2 text-center text-primary';
            
            // Hide previous results if any
            analysisResults.classList.add('d-none');
            
            // Make AJAX request to upload file
            const xhr = new XMLHttpRequest();
            
            // Track upload progress
            xhr.upload.addEventListener('progress', function(e) {
                if (e.lengthComputable) {
                    const percentComplete = (e.loaded / e.total) * 100;
                    uploadProgressBar.style.width = percentComplete + '%';
                    
                    if (percentComplete === 100) {
                        uploadMessage.textContent = 'Processing file. This may take several minutes...';
                    }
                }
            });
            
            // Handle upload completion
            xhr.addEventListener('load', function() {
                uploadProgressBar.style.width = '100%';
                
                if (xhr.status === 200) {
                    try {
                        const response = JSON.parse(xhr.responseText);
                        uploadMessage.textContent = 'Analysis completed successfully!';
                        uploadMessage.className = 'mt-2 text-center text-success';
                        
                        // Display results
                        analysisResults.classList.remove('d-none');
                        resultsContent.textContent = JSON.stringify(response, null, 2);
                        
                        // Refresh dashboard data after successful upload
                        fetchTrafficData();
                        
                    } catch (error) {
                        uploadMessage.textContent = 'Error processing results: ' + error.message;
                        uploadMessage.className = 'mt-2 text-center text-danger';
                    }
                } else {
                    try {
                        const errorResponse = JSON.parse(xhr.responseText);
                        uploadMessage.textContent = 'Error: ' + (errorResponse.error || 'Unknown error');
                    } catch {
                        uploadMessage.textContent = 'Error: Status ' + xhr.status;
                    }
                    uploadMessage.className = 'mt-2 text-center text-danger';
                }
            });
            
            // Handle upload errors
            xhr.addEventListener('error', function() {
                uploadProgressBar.style.width = '100%';
                uploadMessage.textContent = 'Network error occurred during upload';
                uploadMessage.className = 'mt-2 text-center text-danger';
            });
            
            // Send the request
            xhr.open('POST', '/analysis/detect', true);
            xhr.send(formData);
        });
    }

    // Variables to store chart instances
    let dailyPatternsChartInstance = null;
    let weeklyDistributionChartInstance = null;

    if (timeRangeSelector) {
        // Set initial value from the selector
        currentTimeRange = timeRangeSelector.value;
        
        // Add change event listener
        timeRangeSelector.addEventListener('change', function(e) {
            currentTimeRange = e.target.value;
            fetchTrafficData();
        });
    }
    
    initializeCharts();
    startRealtimeUpdates();

    // Fetch and display data based on selected time range
    async function fetchAndDisplayData(timeRange) {
        try {
            const response = await fetch(`/analysis/data?timeRange=${timeRange}`);
            if (!response.ok) throw new Error('Network response was not ok');
            const data = await response.json();

            if (!data.success) {
                throw new Error(data.error || 'Failed to fetch data');
            }

            // Populate Detailed Traffic Analysis table
            trafficDetailsBody.innerHTML = data.data.trafficOverview.labels.map((label, index) => `
                <tr>
                    <td>${label}</td>
                    <td>${data.data.trafficOverview.values[index]}</td>
                    <td>${data.data.trafficOverview.values[index] - (data.data.trafficOverview.attackTraffic ? data.data.trafficOverview.attackTraffic[index] : 0)}</td>
                    <td>${data.data.trafficOverview.attackTraffic ? data.data.trafficOverview.attackTraffic[index] : 0}</td>
                    <td>${data.data.trafficOverview.uniqueIPs[index].length}</td>
                    <td>${data.data.trafficOverview.avgBytes[index].toFixed(2)}</td>
                    <td>${data.data.trafficOverview.maxBytes[index]}</td>
                </tr>
            `).join('');

            // Update charts
            updateDailyPatternsChart(data);
            updateWeeklyDistributionChart(data);

        } catch (error) {
            console.error('Error fetching traffic data:', error);
            alert('Error fetching traffic data: ' + error.message);
        }
    }

    // Update Daily Patterns Chart
    function updateDailyPatternsChart(data) {
        const ctx = dailyPatternsChart.getContext('2d');
        // Destroy existing chart instance if it exists
        if (dailyPatternsChartInstance) {
            dailyPatternsChartInstance.destroy();
        }
        dailyPatternsChartInstance = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: data.data.trafficOverview.labels,
                datasets: [
                    {
                        label: 'Normal Traffic',
                        data: data.data.trafficOverview.normalTraffic || [],
                        backgroundColor: 'rgba(75, 192, 192, 0.5)'
                    },
                    {
                        label: 'Attack Traffic',
                        data: data.data.trafficOverview.attackTraffic || [],
                        backgroundColor: 'rgba(255, 99, 132, 0.5)'
                    },
                    {
                        label: 'Unknown Traffic',
                        data: data.data.trafficOverview.unknownTraffic || [],
                        backgroundColor: 'rgba(153, 102, 255, 0.5)'
                    }
                ]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Daily Traffic Patterns'
                    }
                }
            }
        });
    }

    // Update Weekly Distribution Chart
    function updateWeeklyDistributionChart(data) {
        const ctx = weeklyDistributionChart.getContext('2d');
        // Destroy existing chart instance if it exists
        if (weeklyDistributionChartInstance) {
            weeklyDistributionChartInstance.destroy();
        }
        
        // Safely extract and sum the traffic data
        const normalTraffic = data.data.trafficOverview.normalTraffic || [];
        const attackTraffic = data.data.trafficOverview.attackTraffic || [];
        const unknownTraffic = data.data.trafficOverview.unknownTraffic || [];
        
        weeklyDistributionChartInstance = new Chart(ctx, {
            type: 'pie',
            data: {
                labels: ['Normal Traffic', 'Attack Traffic', 'Unknown Traffic'],
                datasets: [
                    {
                        label: 'Traffic',
                        data: [
                            normalTraffic.reduce((a, b) => a + b, 0),
                            attackTraffic.reduce((a, b) => a + b, 0),
                            unknownTraffic.reduce((a, b) => a + b, 0)
                        ],
                        backgroundColor: [
                            'rgba(75, 192, 192, 0.5)',
                            'rgba(255, 99, 132, 0.5)',
                            'rgba(153, 102, 255, 0.5)'
                        ]
                    }
                ]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Weekly Traffic Distribution'
                    }
                }
            }
        });
    }

    // Event listener for time range selection
    timeRangeSelect.addEventListener('change', function() {
        fetchAndDisplayData(this.value);
    });

    // Initial load
    fetchAndDisplayData(timeRangeSelect.value);
});
function initializeCharts() {
    fetchTrafficData();
    loadTrafficDetails(1); // Load first page of traffic details
}

// Add this function to populate the Detailed Traffic Analysis table
function populateTrafficDetailsTable(data) {
    const tableBody = document.getElementById('trafficDetailsBody');
    if (!tableBody) return;
    
    // Clear existing rows
    tableBody.innerHTML = '';
    
    // Check if we have traffic overview data
    if (!data || !data.trafficOverview || !data.trafficOverview.labels) {
        tableBody.innerHTML = '<tr><td colspan="7" class="text-center">No traffic data available</td></tr>';
        return;
    }
    
    // Get data arrays from traffic overview
    const labels = data.trafficOverview.labels || [];
    const totalTraffic = data.trafficOverview.values || [];
    const normalTraffic = data.trafficOverview.normalTraffic || new Array(labels.length).fill(0);
    const attackTraffic = data.trafficOverview.attackTraffic || new Array(labels.length).fill(0);
    const uniqueIPs = data.trafficOverview.uniqueIPs || [];
    const avgBytes = data.trafficOverview.avgBytes || new Array(labels.length).fill(0);
    const maxBytes = data.trafficOverview.maxBytes || new Array(labels.length).fill(0);
    
    // Populate the table with rows
    for (let i = 0; i < labels.length; i++) {
        const row = document.createElement('tr');
        
        // Format time
        const time = labels[i];
        
        // Calculate unique IPs count - safely handle array or number
        let uniqueIPsCount = 0;
        if (uniqueIPs[i]) {
            if (Array.isArray(uniqueIPs[i])) {
                uniqueIPsCount = uniqueIPs[i].length;
            } else {
                uniqueIPsCount = uniqueIPs[i];
            }
        }
        
        // Create table row
        row.innerHTML = `
            <td>${time}</td>
            <td>${totalTraffic[i]?.toLocaleString() || 0}</td>
            <td>${normalTraffic[i]?.toLocaleString() || 0}</td>
            <td>${attackTraffic[i]?.toLocaleString() || 0}</td>
            <td>${uniqueIPsCount}</td>
            <td>${avgBytes[i]?.toFixed(2) || 0}</td>
            <td>${maxBytes[i]?.toLocaleString() || 0}</td>
        `;
        
        tableBody.appendChild(row);
    }
}

async function fetchTrafficData() {
    try {
        showLoading();
        const response = await fetch(`/analysis/data?timeRange=${currentTimeRange}`);
        if (!response.ok) throw new Error('Network response was not ok');
        const data = await response.json();

        if (!data.success) {
            throw new Error(data.error || 'Failed to fetch data');
        }

        // Update dashboard with the data
        updateDashboard(data.data);
        
        // Add this line to populate the traffic details table
        populateTrafficDetailsTable(data.data);
        
        hideLoading();
    } catch (error) {
        console.error('Error fetching traffic data:', error);
        showAlert('Error fetching traffic data: ' + error.message);
        hideLoading();
    }
}

function updateDashboard(data) {
    if (!data) return;

    updateTrafficOverview(data.trafficOverview);
    updateAttackTypes(data.attackTypes);

    updateCVECorrelations(data);
}

function updateTrafficOverview(data) {
    // Calculate totals - handling both normal and attack traffic properly
    const totalTraffic = data.values ? data.values.reduce((a, b) => a + b, 0) : 0;
    const totalNormalTraffic = data.normalTraffic ? data.normalTraffic.reduce((a, b) => a + b, 0) : 0;
    const totalAttacks = data.attackTraffic ? data.attackTraffic.reduce((a, b) => a + b, 0) : 0;
    const totalUnknown = data.unknownTraffic ? data.unknownTraffic.reduce((a, b) => a + b, 0) : 0;
    const uniqueAttackers = data.uniqueIPs ? new Set(data.uniqueIPs.flat()).size : 0;
    const avgNetworkLoad = data.avgBytes ? data.avgBytes.reduce((a, b) => a + b, 0) / data.avgBytes.length : 0;

    // Log the data for debugging
    console.log('Traffic overview data:', {
        total: totalTraffic,
        normal: totalNormalTraffic,
        attacks: totalAttacks,
        unknown: totalUnknown
    });

    // Update metrics display
    document.getElementById('totalTraffic').textContent = totalTraffic.toLocaleString();
    document.getElementById('activeAttacks').textContent = totalAttacks.toLocaleString();
    document.getElementById('uniqueAttackers').textContent = uniqueAttackers.toLocaleString();
    document.getElementById('networkLoad').textContent = formatBytes(avgNetworkLoad) + '/s';

    // Calculate attack percentage for trend indicator
    const attackPercentage = totalTraffic > 0 ? ((totalAttacks / totalTraffic) * 100).toFixed(1) : 0;
    document.getElementById('attackTrend').innerHTML = `<span class="${attackPercentage > 10 ? 'trend-up' : 'trend-down'}">${attackPercentage}% of traffic</span>`;

    // Update chart
    if (charts.trafficOverview) {
        charts.trafficOverview.destroy();
    }

    const ctx = document.getElementById('trafficOverview');
    if (!ctx) return;

    charts.trafficOverview = new Chart(ctx, {
        type: 'line',
        data: {
            labels: data.labels,
            datasets: [
                {
                    label: 'BENIGN (Normal Traffic)',
                    data: data.normalTraffic || [],
                    borderColor: 'rgba(75, 192, 192, 1)',
                    backgroundColor: 'rgba(75, 192, 192, 0.1)',
                    fill: true,
                    tension: 0.4
                },
                {
                    label: 'ATTACK (Malicious Traffic)',
                    data: data.attackTraffic || [],
                    borderColor: 'rgba(255, 99, 132, 1)',
                    backgroundColor: 'rgba(255, 99, 132, 0.1)',
                    fill: true,
                    tension: 0.4
                },
                {
                    label: 'UNKNOWN (Unclassified Traffic)',
                    data: data.unknownTraffic || [],
                    borderColor: 'rgba(255, 205, 86, 1)',
                    backgroundColor: 'rgba(255, 205, 86, 0.1)',
                    fill: true,
                    tension: 0.4
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                title: {
                    display: true,
                    text: 'Network Traffic Distribution Over Time'
                },
                tooltip: {
                    mode: 'index',
                    intersect: false,
                    callbacks: {
                        label: function(context) {
                            let label = context.dataset.label || '';
                            if (label) label += ': ';
                            if (context.parsed.y !== null) {
                                label += context.parsed.y.toLocaleString();
                            }
                            return label;
                        }
                    }
                },
                legend: {
                    position: 'top',
                }
            },
            scales: {
                x: {
                    title: {
                        display: true,
                        text: 'Time'
                    }
                },
                y: {
                    stacked: false,
                    title: {
                        display: true,
                        text: 'Number of Records'
                    },
                    beginAtZero: true
                }
            }
        }
    });
}

function updateAttackTypes(data) {
    const ctx = document.getElementById('attackTypes');
    if (!ctx) return;

    if (charts.attackTypes) {
        charts.attackTypes.destroy();
    }

    // Enhanced handling of attack types with severity
    const labels = data.labels || [];
    // Replace null labels with "UNKNOWN"
    const safeLabels = labels.map(label => label === null ? "UNKNOWN" : label);
    const values = data.values || [];
    const severities = data.severities || new Array(safeLabels.length).fill(0);
    const hasCVE = data.hasCVE || new Array(safeLabels.length).fill(false);
    const threatScores = data.threatScores || new Array(safeLabels.length).fill(0);

    // Log the attack types data
    console.log('Attack types data:', {
        labels,
        values,
        severities,
        hasCVE,
        threatScores
    });

    // Generate appropriate colors and fix labels based on classification
    const backgroundColors = [];
    const formattedLabels = [];
    
    safeLabels.forEach((label, i) => {
        let formattedLabel = label;
        let color;
        
        // Format label based on traffic type
        if (label === 'BENIGN' || (label && label.toLowerCase().includes('benign'))) {
            formattedLabel = 'BENIGN (Normal Traffic)';
            color = 'rgba(75, 192, 192, 0.8)';  // Teal for normal traffic
        } else if (label === 'UNKNOWN' || label === null || (label && label.toLowerCase().includes('unknown'))) {
            formattedLabel = 'UNKNOWN';
            color = 'rgba(255, 205, 86, 0.8)';  // Yellow for unknown
        } else {
            // This is an attack, keep the original attack name
            // Determine color based on attack type
            if (label.toLowerCase().includes('dos') || label.toLowerCase().includes('ddos')) {
                color = 'rgba(255, 99, 132, 0.8)';  // Red for DoS/DDoS
            } else if (label.toLowerCase().includes('reconnaissance') || label.toLowerCase().includes('scan')) {
                color = 'rgba(54, 162, 235, 0.8)';  // Blue for reconnaissance
            } else if (label.toLowerCase().includes('exploit')) {
                color = 'rgba(153, 102, 255, 0.8)';  // Purple for exploits
            } else if (label.toLowerCase().includes('backdoor')) {
                color = 'rgba(255, 159, 64, 0.8)';  // Orange for backdoors
            } else if (label.toLowerCase().includes('injection') || label.toLowerCase().includes('sqli') || label.toLowerCase().includes('xss')) {
                color = 'rgba(255, 99, 255, 0.8)';  // Pink for injections
            } else if (label.toLowerCase().includes('fuzzers')) {
                color = 'rgba(75, 192, 50, 0.8)';   // Green for fuzzers
            } else if (label.toLowerCase().includes('analysis')) {
                color = 'rgba(120, 120, 255, 0.8)'; // Light blue for analysis
            } else if (label.toLowerCase().includes('shellcode')) {
                color = 'rgba(180, 60, 75, 0.8)';   // Maroon for shellcode
            } else if (label.toLowerCase().includes('worms')) {
                color = 'rgba(255, 0, 128, 0.8)';   // Pink for worms
            } else if (label.toLowerCase().includes('generic')) {
                color = 'rgba(128, 128, 128, 0.8)'; // Gray for generic
            } else {
                color = 'rgba(201, 203, 207, 0.8)';  // Gray for others
            }
        }
        
        backgroundColors.push(color);
        formattedLabels.push(formattedLabel);
    });

    // Border colors slightly darker than background
    const borderColors = backgroundColors.map(color => color.replace('0.8', '1'));

    // Calculate CVE-enhanced threat scores
    const enhancedThreatScores = threatScores.map((score, i) => {
        // If has CVE, boost the threat score
        if (hasCVE[i]) {
            return score * 1.5; // 50% boost for having CVE
        }
        return score;
    });

    // Sort by enhanced threat score
    let sortedIndices = Array.from(Array(labels.length).keys());
    sortedIndices = sortedIndices.sort((a, b) => enhancedThreatScores[b] - enhancedThreatScores[a]);

    const sortedLabels = sortedIndices.map(i => formattedLabels[i]);
    const sortedValues = sortedIndices.map(i => values[i]);
    const sortedBgColors = sortedIndices.map(i => backgroundColors[i]);
    const sortedBorderColors = sortedIndices.map(i => borderColors[i]);
    const sortedSeverities = sortedIndices.map(i => severities[i]);
    const sortedHasCVE = sortedIndices.map(i => hasCVE[i]);
    const sortedThreatScores = sortedIndices.map(i => enhancedThreatScores[i]);

    charts.attackTypes = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: sortedLabels,
            datasets: [{
                label: 'Traffic Count',
                data: sortedValues,
                backgroundColor: sortedBgColors,
                borderColor: sortedBorderColors,
                borderWidth: 1,
                barThickness: 'flex',
                maxBarThickness: 35
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: sortedLabels.length > 8 ? 'y' : 'x', // Horizontal bars if too many categories
            plugins: {
                legend: {
                    display: false
                },
                title: {
                    display: true,
                    text: 'Traffic Classification'
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const i = context.dataIndex;
                            let labels = [`Count: ${sortedValues[i].toLocaleString()}`];
                            
                            // Add threat score if available
                            if (sortedThreatScores[i] > 0) {
                                labels.push(`Threat Score: ${sortedThreatScores[i].toFixed(1)}`);
                            }
                            
                            // Add severity if available
                            if (sortedSeverities[i] > 0) {
                                const severityMap = ["None", "Low", "Medium", "High", "Critical"];
                                const severityIndex = Math.min(Math.floor(sortedSeverities[i]), 4);
                                labels.push(`Severity: ${severityMap[severityIndex]}`);
                            }
                            
                            // Indicate if has CVE with CVE score impact
                            if (sortedHasCVE[i]) {
                                labels.push("Has CVE: Yes (50% threat score boost)");
                            }
                            
                            return labels;
                        }
                    }
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    title: {
                        display: true,
                        text: 'Number of Events'
                    }
                },
                x: {
                    title: {
                        display: true,
                        text: 'Traffic Type'
                    },
                    ticks: {
                        autoSkip: false,
                        maxRotation: 45,
                        minRotation: 45
                    }
                }
            }
        }
    });
    
    // Display top attacks in summary card if available
    const topAttacksElement = document.getElementById('topAttacksSummary');
    if (topAttacksElement) {
        const normalTrafficIndex = sortedLabels.findIndex(l => 
            l.toLowerCase().includes('normal') || l.toLowerCase().includes('benign'));
        
        const attackLabels = sortedLabels.filter((_, i) => 
            i !== normalTrafficIndex && sortedValues[i] > 0);
        const attackValues = sortedValues.filter((_, i) => 
            i !== normalTrafficIndex && sortedValues[i] > 0);
            
        if (attackLabels.length > 0) {
            const topAttacks = attackLabels
                .map((label, i) => ({ label, count: attackValues[i] }))
                .sort((a, b) => b.count - a.count)
                .slice(0, 5);
                
            topAttacksElement.innerHTML = topAttacks.map(a => 
                `<div class="top-attack-item">
                    <span class="attack-name">${a.label}</span>
                    <span class="attack-count">${a.count.toLocaleString()}</span>
                </div>`
            ).join('');
        } else {
            topAttacksElement.innerHTML = '<p>No attack traffic detected</p>';
        }
    }
}

// Real-time updates
function startRealtimeUpdates() {
    setInterval(async () => {
        try {
            const response = await fetch('/analysis/updates');
            const result = await response.json();
            
            if (result.success) {
                updateRealtimeMetrics(result.data);
            }
        } catch (error) {
            console.error('Error fetching real-time updates:', error);
        }
    }, 60000); // Update every minute
}

// Utility functions
function formatDate(date) {
    return new Date(date).toLocaleString();
}

function getSeverityColor(severity) {
    const colors = {
        'Low': 'rgba(75, 192, 192, 0.8)',
        'Medium': 'rgba(255, 206, 86, 0.8)',
        'High': 'rgba(255, 99, 132, 0.8)',
        'Critical': 'rgba(153, 102, 255, 0.8)'
    };
    return colors[severity] || 'rgba(201, 203, 207, 0.8)';
}

function getThreatColor(score) {
    if (score >= 8) return 'rgba(255, 99, 132, 0.8)';
    if (score >= 6) return 'rgba(255, 159, 64, 0.8)';
    if (score >= 4) return 'rgba(255, 205, 86, 0.8)';
    return 'rgba(75, 192, 192, 0.8)';
}

function showError(message) {
    const alertDiv = document.createElement('div');
    alertDiv.className = 'alert alert-danger alert-dismissible fade show';
    alertDiv.innerHTML = `
        ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
    `;
    
    const container = document.querySelector('.container-fluid');
    if (container) {
        // Remove any existing error alerts
        const existingAlert = container.querySelector('.alert');
        if (existingAlert) {
            existingAlert.remove();
        }
        container.prepend(alertDiv);
        
        // Auto-dismiss after 5 seconds
        setTimeout(() => {
            alertDiv.remove();
        }, 5000);
    }
}

function formatNumber(num) {
    if (!num) return '0';
    if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
    if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
    return num.toString();
}

// Add CVE detection visualization
function updateCVECorrelations(data) {
    if (!data || !data.cveCorrelations) return;
    
    const cveTableBody = document.getElementById('cveTableBody');
    if (!cveTableBody) return;
    
    // Sort CVEs by count
    const sortedCVEs = [...data.cveCorrelations].sort((a, b) => b.count - a.count);
    
    // Generate CVE table rows
    cveTableBody.innerHTML = sortedCVEs.map(cve => `
        <tr>
            <td>
                ${cve.cve !== "Unknown" ? 
                    `<a href="https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.cve}" target="_blank">${cve.cve}</a>` : 
                    'Unknown'}
            </td>
            <td>${cve.count}</td>
            <td>${cve.uniqueSourceCount}</td>
            <td>${cve.avgCVSS.toFixed(1)}</td>
            <td>${cve.attackTypes.join(', ') || 'Unknown'}</td>
            <td>${cve.severities.join(', ') || 'Unknown'}</td>
            <td>
                <button class="btn btn-sm btn-outline-primary" onclick="viewCVEDetails('${cve.cve}')">
                    Details
                </button>
            </td>
        </tr>
    `).join('');
    
    // Also update CVE visualizations if charts exist
    const cveChartElement = document.getElementById('cveDistribution');
    if (cveChartElement && sortedCVEs.length > 0) {
        if (charts.cveDistribution) {
            charts.cveDistribution.destroy();
        }
        
        const cveSeverities = sortedCVEs.slice(0, 10).map(cve => {
            return cve.avgCVSS || 0;
        });
        
        const cveColors = cveSeverities.map(score => {
            if (score >= 9) return 'rgba(255, 99, 132, 0.8)'; // Critical (9.0-10.0)
            if (score >= 7) return 'rgba(255, 159, 64, 0.8)'; // High (7.0-8.9)
            if (score >= 4) return 'rgba(255, 205, 86, 0.8)'; // Medium (4.0-6.9)
            return 'rgba(75, 192, 192, 0.8)';                 // Low (0.1-3.9)
        });
        
        charts.cveDistribution = new Chart(cveChartElement.getContext('2d'), {
            type: 'bar',
            data: {
                labels: sortedCVEs.slice(0, 10).map(cve => cve.cve),
                datasets: [{
                    label: 'Occurrences',
                    data: sortedCVEs.slice(0, 10).map(cve => cve.count),
                    backgroundColor: cveColors,
                    borderColor: cveColors.map(c => c.replace('0.8', '1')),
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    legend: {
                        display: false
                    },
                    title: {
                        display: true,
                        text: 'Top CVEs by Occurrence'
                    },
                    tooltip: {
                        callbacks: {
                            label: function(context) {
                                const i = context.dataIndex;
                                const cve = sortedCVEs[i];
                                return [
                                    `Count: ${cve.count}`,
                                    `CVSS: ${cve.avgCVSS.toFixed(1)}`,
                                    `Sources: ${cve.uniqueSourceCount}`
                                ];
                            }
                        }
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        title: {
                            display: true,
                            text: 'Number of Occurrences'
                        }
                    },
                    x: {
                        title: {
                            display: true,
                            text: 'CVE ID'
                        },
                        ticks: {
                            maxRotation: 45,
                            minRotation: 45
                        }
                    }
                }
            }
        });
    }
}

// Add CVE details view
window.viewCVEDetails = function(cveId) {
    fetch(`/analysis/cve?id=${encodeURIComponent(cveId)}`)
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                document.getElementById('cveModalTitle').textContent = `CVE Details: ${cveId}`;
                
                const cveData = data.data.find(c => c.cve === cveId) || {};
                
                document.getElementById('cveModalBody').innerHTML = `
                    <div class="cve-details">
                        <div class="row mb-3">
                            <div class="col-md-6">
                                <h5>Basic Information</h5>
                                <p><strong>Total Occurrences:</strong> ${cveData.count || 0}</p>
                                <p><strong>CVSS Score:</strong> ${cveData.avgCVSS?.toFixed(1) || 'N/A'}</p>
                                <p><strong>Unique Source IPs:</strong> ${cveData.uniqueSourceCount || 0}</p>
                                <p><strong>Attack Types:</strong> ${cveData.attackTypes?.join(', ') || 'Unknown'}</p>
                                <p><strong>Severity Levels:</strong> ${cveData.severities?.join(', ') || 'Unknown'}</p>
                            </div>
                            <div class="col-md-6">
                                <h5>MITRE ATT&CK</h5>
                                <p>Loading data from MITRE...</p>
                                <div id="mitreInfo">
                                    <div class="spinner-border spinner-border-sm text-secondary" role="status">
                                        <span class="visually-hidden">Loading...</span>
                                    </div>
                                </div>
                            </div>
                        </div>
                        <div class="row">
                            <div class="col-12">
                                <h5>Attack Signatures</h5>
                                <div class="table-responsive">
                                    <table class="table table-sm table-hover">
                                        <thead>
                                            <tr>
                                                <th>Source IP</th>
                                                <th>Destination</th>
                                                <th>Protocol</th>
                                                <th>Duration</th>
                                                <th>Packets</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            ${cveData.attackSignatures?.slice(0, 5).map(sig => `
                                                <tr>
                                                    <td>${sig.sourceIP}</td>
                                                    <td>${sig.destIP}:${sig.destPort}</td>
                                                    <td>${sig.protocol}</td>
                                                    <td>${formatDuration(sig.flowDuration)}</td>
                                                    <td>F: ${sig.packetsForward}, B: ${sig.packetsBackward}</td>
                                                </tr>
                                            `).join('') || '<tr><td colspan="5">No signature data available</td></tr>'}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </div>
                    </div>
                `;
                
                // Simulate fetching MITRE data
                setTimeout(() => {
                    document.getElementById('mitreInfo').innerHTML = `
                        <p><strong>Tactics:</strong> Initial Access, Execution</p>
                        <p><strong>Techniques:</strong> T1190 (Exploit Public-Facing Application)</p>
                        <p><strong>Mitigation:</strong> Apply security patches, implement WAF</p>
                    `;
                }, 1000);
                
                new bootstrap.Modal(document.getElementById('cveModal')).show();
            } else {
                showError('Failed to load CVE details');
            }
        })
        .catch(error => {
            console.error('Error fetching CVE details:', error);
            showError('Error fetching CVE details');
        });
};

function formatBytes(bytes) {
    if (bytes === 0 || !bytes) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatDuration(ms) {
    if (!ms) return '0s';
    
    const s = Math.floor(ms / 1000);
    const m = Math.floor(s / 60);
    const remainingS = s % 60;
    
    if (m === 0) return s + 's';
    return m + 'm ' + remainingS + 's';
}

function updateTotalStats(stats) {
    let totalStatsDiv = document.getElementById('totalStats');
    if (!totalStatsDiv) {
        // Create the div if it doesn't exist
        const container = document.querySelector('.container-fluid');
        const div = document.createElement('div');
        div.id = 'totalStats';
        div.className = 'row mt-4';
        container.insertBefore(div, container.firstChild);
        totalStatsDiv = div;
    }

    totalStatsDiv.innerHTML = `
        <div class="col-12">
            <div class="card">
                <div class="card-header">
                    <h5 class="card-title mb-0">Total Traffic Statistics</h5>
                </div>
                <div class="card-body">
                    <div class="row">
                        <div class="col-md-3">
                            <div class="small-box">
                                <h6>Total Records</h6>
                                <p>${stats.totalRecords.toLocaleString()}</p>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="small-box">
                                <h6>Total Attacks</h6>
                                <p>${stats.totalAttacks.toLocaleString()} (${stats.attackPercentage}%)</p>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="small-box">
                                <h6>Unique Sources</h6>
                                <p>${stats.uniqueSourceIPs.toLocaleString()}</p>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="small-box">
                                <h6>Unique Destinations</h6>
                                <p>${stats.uniqueDestIPs.toLocaleString()}</p>
                            </div>
                        </div>
                    </div>
                    <div class="row mt-3">
                        <div class="col-md-3">
                            <div class="small-box">
                                <h6>Total Traffic</h6>
                                <p>${formatBytes(stats.totalBytes)}</p>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="small-box">
                                <h6>Avg Flow Duration</h6>
                                <p>${formatDuration(stats.avgFlowDuration)}</p>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="small-box">
                                <h6>Attack Types</h6>
                                <p>${stats.uniqueAttackTypes}</p>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="small-box">
                                <h6>Countries</h6>
                                <p>${stats.uniqueCountries}</p>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    `;
}

// Add this function to load traffic details
function loadTrafficDetails(page = 1) {
    const tableBody = document.getElementById('trafficDetailsBody');
    const pagination = document.getElementById('trafficPagination');
    const paginationInfo = document.querySelector('.pagination-info');
    
    if (!tableBody) {
        console.error('Traffic details table body not found');
        return;
    }
    
    // Store current page for refresh
    currentDetailsPage = page;
    
    // Show loading indicator
    tableBody.innerHTML = `
        <tr>
            <td colspan="7" class="text-center">
                <div class="spinner-border spinner-border-sm" role="status"></div> Loading...
            </td>
        </tr>
    `;
    
    // Make request to fetch traffic details
    fetch(`/analysis/traffic-details?page=${page}&pageSize=${detailsPageSize}&timeRange=${currentTimeRange}`)
        .then(response => {
            if (!response.ok) {
                throw new Error(`HTTP error! Status: ${response.status}`);
            }
            return response.json();
        })
        .then(data => {
            if (!data.success || !data.data || !data.data.records) {
                throw new Error('Invalid data format received');
            }
            
            const records = data.data.records;
            const pagination = data.data.pagination;
            
            console.log(`Received ${records.length} traffic records`);
            
            // Clear table
            tableBody.innerHTML = '';
            
            // Show message if no data
            if (records.length === 0) {
                tableBody.innerHTML = `
                    <tr>
                        <td colspan="7" class="text-center">No traffic data available</td>
                    </tr>
                `;
                return;
            }
            
            // Update the total traffic count in the dashboard to match the filter
            // This ensures consistency between the table and summary metrics
            if (data.data.totalFilteredCount !== undefined) {
                document.getElementById('totalTraffic').textContent = data.data.totalFilteredCount.toLocaleString();
            }
            
            // Populate the table with traffic records
            records.forEach(record => {
                const row = document.createElement('tr');
                
                // Check if record is an attack or normal traffic
                const isAttack = 
                    record.Label === 'ATTACK' || 
                    record.Label === 'attack' ||
                    String(record.anomaly_status || '').toLowerCase().includes('anomal');
                
                // Add class for visual indication
                if (isAttack) {
                    row.classList.add('table-danger');
                }
                
                // Format timestamp
                const timestamp = new Date(record.Timestamp || record.timestamp).toLocaleString();
                
                // Get IP addresses with fallbacks for different field names
                const sourceIP = 
                    record['Source IP Address'] || 
                    record['Source IP'] || 
                    record.src_ip || 
                    record.source_ip || 
                    'N/A';
                
                const destIP = 
                    record['Destination IP Address'] || 
                    record['Destination IP'] || 
                    record.dst_ip || 
                    record.destination_ip || 
                    'N/A';
                
                // Get protocol with fallbacks
                const protocol = 
                    record.Protocol || 
                    record.proto || 
                    'N/A';
                
                // Get record type/label with fallbacks
                const type = 
                    record.Label || 
                    record.attack_cat || 
                    (isAttack ? 'ATTACK' : 'NORMAL');
                
                // Format bytes and packets
                const bytesPerSec = formatBytes(record['Flow Bytes/s'] || 0) + '/s';
                const packetsPerSec = record['Flow Packets/s'] || 0;
                
                // Create table row with the data
                row.innerHTML = `
                    <td>${timestamp}</td>
                    <td>${sourceIP}</td>
                    <td>${destIP}</td>
                    <td>${protocol}</td>
                    <td><span class="badge ${isAttack ? 'bg-danger' : 'bg-success'}">${type}</span></td>
                    <td>${bytesPerSec}</td>
                    <td>${packetsPerSec}</td>
                `;
                
                tableBody.appendChild(row);
            });
            
            // Update pagination info with time range context
            if (paginationInfo) {
                const start = (pagination.page - 1) * pagination.pageSize + 1;
                const end = Math.min(pagination.page * pagination.pageSize, pagination.totalRecords);
                const total = pagination.totalRecords;
                const timeRangeText = currentTimeRange === 'all' ? 'all time' : `the last ${currentTimeRange}`;
                paginationInfo.textContent = `Showing ${start} to ${end} of ${total} records (filtered to ${timeRangeText})`;
            }
            
            // Create pagination controls
            createPaginationControls(pagination);
        })
        .catch(error => {
            console.error('Error loading traffic details:', error);
            tableBody.innerHTML = `
                <tr>
                    <td colspan="7" class="text-center text-danger">
                        Error loading traffic data: ${error.message}
                    </td>
                </tr>
            `;
        });
}

// Function to create pagination controls
function createPaginationControls(pagination) {
    const paginationElement = document.getElementById('trafficPagination');
    if (!paginationElement) return;
    
    paginationElement.innerHTML = '';
    
    const ul = document.createElement('ul');
    ul.className = 'pagination';
    
    // Previous button
    const prevLi = document.createElement('li');
    prevLi.className = `page-item ${pagination.page === 1 ? 'disabled' : ''}`;
    const prevLink = document.createElement('a');
    prevLink.className = 'page-link';
    prevLink.href = '#';
    prevLink.innerHTML = '&laquo;';
    prevLink.addEventListener('click', (e) => {
        e.preventDefault();
        if (pagination.page > 1) {
            loadTrafficDetails(pagination.page - 1);
        }
    });
    prevLi.appendChild(prevLink);
    ul.appendChild(prevLi);
    
    // Page numbers
    for (let i = 1; i <= pagination.totalPages; i++) {
        // Show limited page numbers with ellipsis
        if (
            i === 1 || // Always show first page
            i === pagination.totalPages || // Always show last page
            (i >= pagination.page - 1 && i <= pagination.page + 1) // Show current page and neighbors
        ) {
            const li = document.createElement('li');
            li.className = `page-item ${i === pagination.page ? 'active' : ''}`;
            const link = document.createElement('a');
            link.className = 'page-link';
            link.href = '#';
            link.textContent = i;
            link.addEventListener('click', (e) => {
                e.preventDefault();
                loadTrafficDetails(i);
            });
            li.appendChild(link);
            ul.appendChild(li);
        } 
        // Add ellipsis if needed
        else if (
            i === 2 || // Ellipsis after first page
            i === pagination.totalPages - 1 // Ellipsis before last page
        ) {
            const li = document.createElement('li');
            li.className = 'page-item disabled';
            const link = document.createElement('a');
            link.className = 'page-link';
            link.href = '#';
            link.textContent = '...';
            li.appendChild(link);
            ul.appendChild(li);
        }
    }
    
    // Next button
    const nextLi = document.createElement('li');
    nextLi.className = `page-item ${pagination.page === pagination.totalPages ? 'disabled' : ''}`;
    const nextLink = document.createElement('a');
    nextLink.className = 'page-link';
    nextLink.href = '#';
    nextLink.innerHTML = '&raquo;';
    nextLink.addEventListener('click', (e) => {
        e.preventDefault();
        if (pagination.page < pagination.totalPages) {
            loadTrafficDetails(pagination.page + 1);
        }
    });
    nextLi.appendChild(nextLink);
    
    
    // FIX: Append ul to paginationElement instead of to itself
    paginationElement.appendChild(ul);
}

// Make sure this function is called on page load and when time range changes
document.addEventListener('DOMContentLoaded', function() {
    // Initialize traffic details table
    loadTrafficDetails(1);
    
    // Update the time range select event listener to reload traffic details
    const timeRangeSelect = document.getElementById('timeRangeSelect');
    if (timeRangeSelect) {
        timeRangeSelect.addEventListener('change', function() {
            currentTimeRange = this.value;
            loadTrafficDetails(1);
        });
    }
    
    // Add refresh button event listener
    const refreshBtn = document.getElementById('refreshBtn');
    if (refreshBtn) {
        refreshBtn.addEventListener('click', function() {
            loadTrafficDetails(currentDetailsPage || 1);
        });
    }
});