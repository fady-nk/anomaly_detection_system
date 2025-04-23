// Get the initial time range from the select element
let currentTimeRange = document.getElementById('timeRange')?.value || '24h';
let charts = {};

// Initialize charts and real-time updates
document.addEventListener('DOMContentLoaded', function() {
    const timeRangeSelector = document.getElementById('timeRange');
    const timeRangeSelect = document.getElementById('timeRangeSelect');
    const threatTableBody = document.getElementById('threatTableBody');
    const trafficDetailsBody = document.getElementById('trafficDetailsBody');
    const historicalComparisonChart = document.getElementById('historicalComparison');
    const dailyPatternsChart = document.getElementById('dailyPatterns');
    const weeklyDistributionChart = document.getElementById('weeklyDistribution');

    // Variables to store chart instances
    let historicalComparisonChartInstance = null;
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

            // Populate Active Threats table
            threatTableBody.innerHTML = data.data.topThreats.map(threat => `
                <tr>
                    <td>${threat.ip || 'N/A'}</td>
                    <td>${threat.count}</td>
                    <td>${threat.uniquePorts || 'N/A'}</td>
                    <td>${threat.attackTypes.join(', ') || 'N/A'}</td>
                    <td>${threat.lastSeen ? new Date(threat.lastSeen).toLocaleString() : 'N/A'}</td>
                    <td>${calculateThreatScore(threat)}</td>
                    <td>
                        <button class="btn btn-sm btn-outline-primary" onclick="viewThreatDetails('${threat.ip}')">
                            Details
                        </button>
                    </td>
                </tr>
            `).join('');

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
            updateHistoricalComparisonChart(data);
            updateDailyPatternsChart(data);
            updateWeeklyDistributionChart(data);

        } catch (error) {
            console.error('Error fetching traffic data:', error);
            alert('Error fetching traffic data: ' + error.message);
        }
    }

    // Calculate threat score (example implementation)
    function calculateThreatScore(threat) {
        const score = threat.count * 0.5 + threat.attackTypes.length * 0.3;
        return Math.min(score, 100).toFixed(1);
    }

    // View threat details
    window.viewThreatDetails = function(ip) {
        // Fetch and display threat details in modal
        fetch(`/analysis/threat-details?ip=${ip}`)
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    document.getElementById('threatModalBody').innerHTML = `
                        <p><strong>IP:</strong> ${data.data.ip}</p>
                        <p><strong>Total Attacks:</strong> ${data.data.count}</p>
                        <p><strong>Attack Types:</strong> ${data.data.attackTypes.join(', ')}</p>
                        <p><strong>Last Seen:</strong> ${new Date(data.data.lastSeen).toLocaleString()}</p>
                        <p><strong>Associated Countries:</strong> ${data.data.countries.join(', ')}</p>
                    `;
                    new bootstrap.Modal(document.getElementById('threatModal')).show();
                }
            })
            .catch(error => {
                console.error('Error fetching threat details:', error);
                alert('Error fetching threat details: ' + error.message);
            });
    };

    // Update Historical Comparison Chart
    function updateHistoricalComparisonChart(data) {
        const ctx = historicalComparisonChart.getContext('2d');
        // Destroy existing chart instance if it exists
        if (historicalComparisonChartInstance) {
            historicalComparisonChartInstance.destroy();
        }
        historicalComparisonChartInstance = new Chart(ctx, {
            type: 'line',
            data: {
                labels: data.data.trafficOverview.labels,
                datasets: [
                    {
                        label: 'Normal Traffic',
                        data: data.data.trafficOverview.normalTraffic || [],
                        borderColor: 'rgba(75, 192, 192, 1)',
                        fill: false
                    },
                    {
                        label: 'Attack Traffic',
                        data: data.data.trafficOverview.attackTraffic || [],
                        borderColor: 'rgba(255, 99, 132, 1)',
                        fill: false
                    },
                    {
                        label: 'Unknown Traffic',
                        data: data.data.trafficOverview.unknownTraffic || [],
                        borderColor: 'rgba(153, 102, 255, 1)',
                        fill: false
                    }
                ]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Historical Comparison'
                    }
                }
            }
        });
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

        // Log total records for debugging
        if (currentTimeRange === 'all') {
            console.log('Total records:', data.data.trafficOverview.values.reduce((a, b) => a + b, 0));
        }

        updateDashboard(data.data);
        hideLoading();
    } catch (error) {
        console.error('Error fetching traffic data:', error);
        showAlert('Error fetching traffic data: ' + error.message);
        hideLoading();
    }
}

function updateDashboard(data) {
    if (!data) {
        console.error('No data received');
        return;
    }

    // Update existing charts with the data
    updateTrafficOverview(data.trafficOverview);
    updateAttackTypes(data.attackTypes);
    updateGeoDistribution(data.geoDistribution);
    updateTopThreats(data.topThreats);
}

function updateTrafficOverview(data) {
    // Calculate totals - handling both normal and attack traffic properly
    const totalTraffic = data.values ? data.values.reduce((a, b) => a + b, 0) : 0;
    const totalNormalTraffic = data.normalTraffic ? data.normalTraffic.reduce((a, b) => a + b, 0) : 0;
    const totalAttacks = data.attackTraffic ? data.attackTraffic.reduce((a, b) => a + b, 0) : 0;
    const totalUnknown = data.unknownTraffic ? data.unknownTraffic.reduce((a, b) => a + b, 0) : 0;
    const uniqueAttackers = data.uniqueIPs ? new Set(data.uniqueIPs.flat()).size : 0;
    const avgNetworkLoad = data.avgBytes ? data.avgBytes.reduce((a, b) => a + b, 0) / data.avgBytes.length : 0;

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
                    label: 'Normal Traffic',
                    data: data.normalTraffic || [],
                    borderColor: 'rgba(75, 192, 192, 1)',
                    backgroundColor: 'rgba(75, 192, 192, 0.1)',
                    fill: true,
                    tension: 0.4
                },
                {
                    label: 'Attack Traffic',
                    data: data.attackTraffic || [],
                    borderColor: 'rgba(255, 99, 132, 1)',
                    backgroundColor: 'rgba(255, 99, 132, 0.1)',
                    fill: true,
                    tension: 0.4
                },
                {
                    label: 'Unknown Traffic',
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
    const values = data.values || [];
    const severities = data.severities || new Array(labels.length).fill(0);
    const hasCVE = data.hasCVE || new Array(labels.length).fill(false);
    const threatScores = data.threatScores || new Array(labels.length).fill(0);

    // Generate appropriate colors based on classification
    const backgroundColors = labels.map(label => {
        if (label.toLowerCase().includes('normal') || label.toLowerCase().includes('benign')) {
            return 'rgba(75, 192, 192, 0.8)';  // Teal for normal traffic
        } else if (label.toLowerCase().includes('unknown')) {
            return 'rgba(255, 205, 86, 0.8)';  // Yellow for unknown
        } else if (label.toLowerCase().includes('dos') || label.toLowerCase().includes('ddos')) {
            return 'rgba(255, 99, 132, 0.8)';  // Red for DoS/DDoS
        } else if (label.toLowerCase().includes('reconnaissance') || label.toLowerCase().includes('scan')) {
            return 'rgba(54, 162, 235, 0.8)';  // Blue for reconnaissance
        } else if (label.toLowerCase().includes('exploit')) {
            return 'rgba(153, 102, 255, 0.8)';  // Purple for exploits
        } else if (label.toLowerCase().includes('backdoor')) {
            return 'rgba(255, 159, 64, 0.8)';  // Orange for backdoors
        } else if (label.toLowerCase().includes('injection') || label.toLowerCase().includes('sqli') || label.toLowerCase().includes('xss')) {
            return 'rgba(255, 99, 255, 0.8)';  // Pink for injections
        } else {
            return 'rgba(201, 203, 207, 0.8)';  // Gray for others
        }
    });

    // Border colors slightly darker than background
    const borderColors = backgroundColors.map(color => color.replace('0.8', '1'));

    // Sort by threat score if available
    let sortedIndices = Array.from(Array(labels.length).keys());
    if (threatScores.some(score => score > 0)) {
        sortedIndices = sortedIndices.sort((a, b) => threatScores[b] - threatScores[a]);
    }

    const sortedLabels = sortedIndices.map(i => labels[i]);
    const sortedValues = sortedIndices.map(i => values[i]);
    const sortedBgColors = sortedIndices.map(i => backgroundColors[i]);
    const sortedBorderColors = sortedIndices.map(i => borderColors[i]);
    const sortedSeverities = sortedIndices.map(i => severities[i]);
    const sortedHasCVE = sortedIndices.map(i => hasCVE[i]);
    const sortedThreatScores = sortedIndices.map(i => threatScores[i]);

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
                            
                            // Indicate if has CVE
                            if (sortedHasCVE[i]) {
                                labels.push("Has CVE: Yes");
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

function updateGeoDistribution(data) {
    const ctx = document.getElementById('geoMap');
    if (!ctx) return;

    if (charts.geoMap) {
        charts.geoMap.destroy();
    }

    // Process the data for the chart
    const countries = data.map(item => item.country || 'Unknown');
    const attacks = data.map(item => item.attacks || 0);
    const totals = data.map(item => item.total || 0);

    charts.geoMap = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: countries,
            datasets: [
                {
                    label: 'Total Traffic',
                    data: totals,
                    backgroundColor: 'rgba(75, 192, 192, 0.5)',
                    borderColor: 'rgba(75, 192, 192, 1)',
                    borderWidth: 1
                },
                {
                    label: 'Attacks',
                    data: attacks,
                    backgroundColor: 'rgba(255, 99, 132, 0.5)',
                    borderColor: 'rgba(255, 99, 132, 1)',
                    borderWidth: 1
                }
            ]
        },
        options: {
            responsive: true,
            plugins: {
                title: {
                    display: true,
                    text: 'Geographical Distribution'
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
                        text: 'Countries'
                    }
                }
            }
        }
    });
}

function updateTopThreats(data) {
    const ctx = document.getElementById('topThreats');
    if (!ctx) return;

    if (charts.topThreats) {
        charts.topThreats.destroy();
    }

    const labels = data.map(item => item.ip || 'Unknown');
    const values = data.map(item => item.count || 0);

    charts.topThreats = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Attack Count',
                data: values,
                backgroundColor: 'rgba(255, 99, 132, 0.8)',
                borderColor: 'rgba(255, 99, 132, 1)',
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
                    text: 'Top Threats'
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    title: {
                        display: true,
                        text: 'Number of Attacks'
                    }
                }
            }
        }
    });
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
    if (ms < 1000) return ms.toFixed(2) + 'ms';
    const s = ms / 1000;
    if (s < 60) return s.toFixed(2) + 's';
    const m = Math.floor(s / 60);
    const remainingS = (s % 60).toFixed(2);
    return m + 'm ' + remainingS + 's';
}

// Update function to incorporate all visualizations 
function updateDashboard(data) {
    if (!data) {
        console.error('No data received');
        return;
    }

    // Update existing charts with the data
    updateTrafficOverview(data.trafficOverview);
    updateAttackTypes(data.attackTypes);
    updateGeoDistribution(data.geoDistribution);
    updateTopThreats(data.topThreats);
    updateCVECorrelations(data); // Add CVE visualization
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