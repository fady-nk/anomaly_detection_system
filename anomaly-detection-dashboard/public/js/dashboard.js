// Immediately invoke function to create scope and avoid global namespace pollution
(function() {
    // Initialize dashboard on DOM content loaded
    document.addEventListener('DOMContentLoaded', function() {
        console.log("DOMContentLoaded: initializing charts");
        initializeCharts();
    });

    // Main function to initialize all charts
    function initializeCharts() {
        try {
            // Always parse from hidden inputs:
            const severeEvents = JSON.parse(document.getElementById('severeEventsData').value || '[]');
            const severeEventsByIP = JSON.parse(document.getElementById('severeEventsByIPData').value || '[]');
            // Removed extraction for openCases:
            // const openCases = JSON.parse(document.getElementById('openCasesData').value || '[]');
            const casesOverTime = JSON.parse(document.getElementById('casesOverTimeData').value || '[]');
            const geoData = JSON.parse(document.getElementById('geoData').value || '[]');
            const mostUsedServices = JSON.parse(document.getElementById('mostUsedServices').value || '[]');
            const trafficScore = JSON.parse(document.getElementById('trafficScore').value || '[]');
            const alerts = JSON.parse(document.getElementById('alertsData').value || '[]');
            

            // Initialize all charts with error handling

            try {
                initializeSevereEventsChart(severeEvents);
            } catch (error) {
                console.error('Error initializing Severe Events Chart:', error);
            }

            try {
                initializeSevereEventsByIPChart(severeEventsByIP);
            } catch (error) {
                console.error('Error initializing Severe Events by IP Chart:', error);
            }

            // Removed the call to initializeOpenCasesChart
            // try { initializeOpenCasesChart(openCases); } catch (error) { console.error('Error initializing Open Cases Chart:', error); }

            try {
                initializeCasesOverTimeChart(casesOverTime);
            } catch (error) {
                console.error('Error initializing Cases Over Time Chart:', error);
            }

            try {
                initializeGeoMap();
            } catch (error) {
                console.error('Error initializing Geo Map:', error);
            }

            try {
                initializeMostUsedServicesChart(mostUsedServices);
            } catch (error) {
                console.error('Error initializing Most Used Services Chart:', error);
            }

            try {
                initializeTrafficScoreChart(trafficScore);
            } catch (error) {
                console.error('Error initializing Traffic Score Chart:', error);
            }

            // Removed the call to initializeAlertsChart since alerts are rendered in the template.

            // Initialize Geographical Distribution Chart
            const geoDistributionCtx = document.getElementById('geoDistributionChart');
            if (geoDistributionCtx) {
                // Use a library like Chart.js or a map library to create a geographical distribution chart
            }

        } catch (error) {
            console.error('Error initializing charts:', error);
            displayErrorMessage('Failed to initialize charts. Please refresh the page or contact support.');
        }
    }

    // Function to display error message
    function displayErrorMessage(message) {
        const alertDiv = document.createElement('div');
        alertDiv.className = 'alert alert-danger';
        alertDiv.textContent = message;
        
        const container = document.querySelector('.container');
        if (container) {
            container.prepend(alertDiv);
        }
    }

    // Function to initialize Most Severe Events over Time Chart
    function initializeSevereEventsChart(severeEvents) {
        console.log("Inside initializeSevereEventsChart; checking canvas element...");
        const ctx = document.getElementById('severeEventsChart');
        if (!ctx) {
            console.error("Canvas with id 'severeEventsChart' not found.");
            return;
        }
        console.log("Creating Severe Events Chart with data:", severeEvents);
        new Chart(ctx, {
            type: 'bar',
            data: {
                labels: severeEvents.map(event => event._id),
                datasets: [{
                    label: 'Count',
                    data: severeEvents.map(event => event.count),
                    backgroundColor: 'rgba(75, 192, 192, 0.5)',
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Severe Events Over Time'
                    }
                }
            }
        });
    }

    // Function to initialize Most Severe Events by Source IP Chart
    function initializeSevereEventsByIPChart(severeEventsByIP) {
        const ctx = document.getElementById('severeEventsByIPChart');
        if (!ctx) return;

        new Chart(ctx, {
            type: 'bar',
            data: {
                labels: severeEventsByIP.map(event => event._id || 'Unknown'),
                datasets: [{
                    label: 'Count',
                    data: severeEventsByIP.map(event => event.count),
                    backgroundColor: 'rgba(255, 159, 64, 0.5)'
                }]
            },
            options: {
                indexAxis: 'y', // Make it a horizontal bar chart for better IP display
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Most Severe Events by Source IP'
                    }
                }
            }
        });
    }

    // Function to initialize Cases Over Time by Type Chart
    function initializeCasesOverTimeChart(casesOverTime) {
        const ctx = document.getElementById('casesOverTimeChart');
        if (!ctx) return;

        // Process the data to make it suitable for the chart
        const dates = [...new Set(casesOverTime.map(item => item._id.date))].sort();
        const uniqueTypes = [...new Set(casesOverTime.map(item => item._id.type))];
        
        // Create datasets for each type
        const datasets = uniqueTypes.map((type, index) => {
            // Generate a color based on index
            const hue = (index * 137) % 360; // Use golden ratio to distribute colors
            const color = `hsl(${hue}, 70%, 60%)`;
            
            // Map the data for this type across all dates
            const data = dates.map(date => {
                const entry = casesOverTime.find(item => 
                    item._id.type === type && item._id.date === date
                );
                return entry ? entry.count : 0;
            });
            
            return {
                label: type,
                data: data,
                borderColor: color,
                backgroundColor: color + '20', // Add transparency
                borderWidth: 2,
                fill: false,
                tension: 0.1 // Slight curve
            };
        });

        new Chart(ctx, {
            type: 'line',
            data: {
                labels: dates,
                datasets: datasets
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Cases Over Time by Type'
                    },
                    tooltip: {
                        mode: 'index',
                        intersect: false
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        title: {
                            display: true,
                            text: 'Number of Cases'
                        }
                    },
                    x: {
                        title: {
                            display: true,
                            text: 'Date'
                        }
                    }
                }
            }
        });
    }

    async function loadData() {
        const geoDataElement = document.getElementById('geoData');
        if (!geoDataElement || !geoDataElement.value) {
            console.warn('geoDataElement not found or has no value, using test data');
            return [
                { "Source IP Address": "1.1.1.1", Label: "BENIGN", coordinates: [34.0522, -118.2437], country: "US", count: 1 },
                { "Source IP Address": "3.3.3.3", Label: "UNKNOWN", coordinates: [51.5074, -0.1278], country: "UK", count: 3 },
                { "Source IP Address": "2.2.2.2", Label: "MALICIOUS", coordinates: [40.7128, -74.0060], country: "US", count: 2 }
            ];
        }

        try {
            const data = JSON.parse(geoDataElement.value);
            console.log('Data loaded successfully:');
            return data;
        } catch (error) {
            console.error('Error parsing geoData:', error);
            return [];
        }
    }

    async function initializeGeoMap() {
        var map = L.map('geoMap', {
            maxBounds: L.latLngBounds(L.latLng(-90, -180), L.latLng(90, 180)),
            maxBoundsViscosity: 1.0, // Strictly enforce bounds
            minZoom: 2 // Prevent zooming out too far
        }).setView([20, 0], 2);

        L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
            attribution: '© OpenStreetMap contributors'
        }).addTo(map);

        // Create layers for different traffic types
        // Initialize marker cluster groups for each type
        var normalCluster = L.markerClusterGroup({
            maxClusterRadius: 40,
            spiderfyOnMaxZoom: true,
            showCoverageOnHover: false,
            zoomToBoundsOnClick: true
        });

        var attackCluster = L.markerClusterGroup({
            maxClusterRadius: 40,
            spiderfyOnMaxZoom: true,
            showCoverageOnHover: false,
            zoomToBoundsOnClick: true
        });

        var unknownCluster = L.markerClusterGroup({
            maxClusterRadius: 40,
            spiderfyOnMaxZoom: true,
            showCoverageOnHover: false,
            zoomToBoundsOnClick: true
        });
        
        // Create a marker cluster group for event count markers
        var markers = L.markerClusterGroup({
            maxClusterRadius: 40,
            spiderfyOnMaxZoom: true,
            showCoverageOnHover: false,
            zoomToBoundsOnClick: true
        });

        // Load data asynchronously
        try {
            const data = await loadData();
            data.forEach((item, index) => {
    
                let ip = item["Source IP Address"];
                let coordinates = item.coordinates;
    
                if (!coordinates || !Array.isArray(coordinates) || coordinates.length !== 2) {
                    console.warn(`Invalid coordinates for IP ${ip}:`, coordinates);
                    return;
                }
    
                const lat = parseFloat(coordinates[0]);
                const lng = parseFloat(coordinates[1]);
    
                if (isNaN(lat) || isNaN(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
                    console.warn(`Invalid coordinate ranges for IP ${ip}:`, coordinates);
                    return;
                }
    
                let rawLabel = (item.Label || "").toLowerCase().trim();
                let determinedType;
    
                if (rawLabel === "benign" || rawLabel === "begain") {
                    determinedType = "normal";
                } else if (!rawLabel) {
                    determinedType = "unknown";
                } else {
                    determinedType = "attack";
                }
    
    
                // Set a small radius for all markers
                let radius = 5; // Small circle for all traffic types
                let color = determinedType === "normal" ? "#28a745" :
                    determinedType === "attack" ? "#dc3545" : "#6c757d";
    
                // Create marker with popup
                var marker = L.circleMarker([lat, lng], {
                    radius: radius,
                    color: color,
                    fillColor: color,
                    fillOpacity: 0.6,
                    weight: 2
                }).bindPopup(
                    `<strong>IP:</strong> ${ip}<br>` +
                    `<strong>Country:</strong> ${item.country || "Unknown"}<br>` +
                    `<strong>Type:</strong> ${determinedType}<br>` +
                    `<strong>Events:</strong> ${item.count || 1}`
                );
    
                // Add marker to the appropriate layer
                switch (determinedType) {
                    case "normal":
                        normalCluster.addLayer(marker);
                        break;
                    case "attack":
                        attackCluster.addLayer(marker);
                        break;
                    default:
                        unknownCluster.addLayer(marker);
                }
               
                // Add marker to the cluster group for event counts
                markers.addLayer(marker);
            });

            // Add the marker cluster group to the map
            map.addLayer(markers);
        } catch (error) {
            console.error('Error loading data:', error);
        }

        // Store references to all layers
        window.allLayers = [normalCluster, attackCluster, unknownCluster,markers];

        // Function to clear the map
        function clearMap() {
            window.allLayers.forEach(layer => map.removeLayer(layer));
        }
        
        // Add layer control
        L.control.layers(null, {
            "Normal Traffic": normalCluster,
            "Attack Traffic": attackCluster,
            "Unknown Traffic": unknownCluster,
            "All": markers
        }, { collapsed: false }).addTo(map);
    
        // Add legend
        var legend = L.control({ position: 'bottomright' });
        legend.onAdd = function () {
            var div = L.DomUtil.create('div', 'info legend');
            div.innerHTML =
                `<strong>Traffic Types</strong><br>` +
                `<span style="color: #28a745;">&#9679;</span> Normal Traffic<br>` +
                `<span style="color: #dc3545;">&#9679;</span> Attack Traffic<br>` +
                `<span style="color: #6c757d;">&#9679;</span> Unknown Traffic`;
            return div;
        };
        legend.addTo(map);
    
        // Add event listeners for filter buttons
        const btnNormal = document.getElementById('show‑normal');
        if (btnNormal) {
            btnNormal.addEventListener('click', () => {
                clearMap();
                map.addLayer(normalCluster);
            });
        }

        const btnAttack = document.getElementById('show‑attack');
        if (btnAttack) {
            btnAttack.addEventListener('click', () => {
                clearMap();
                map.addLayer(attackCluster);
            });
        }

        const btnUnknown = document.getElementById('show‑unknown');
        if (btnUnknown) {
            btnUnknown.addEventListener('click', () => {
                clearMap();
                map.addLayer(unknownCluster);
            });
        }
    
        window.myMap = map;
    }

    // Global search function
    window.searchIP = function(ip) {
        if (!ip) return;
        
        var found = window.attackMarkers.find(function(item) {
            return item.ip === ip;
        });
        
        if (found && found.marker) {
            window.myMap.setView(found.marker.getLatLng(), 8);
            found.marker.openPopup();
        } else {
            alert("Attack IP not found");
        }
    };

    function initializeMostUsedServicesChart(data) {
        const ctx = document.getElementById('mostUsedServicesChart');
        if (!ctx) return;

        // Add default message if no data
        if (!data || data.length === 0) {
            ctx.parentElement.innerHTML = '<div class="alert alert-info">No service data available</div>';
            return;
        }

        new Chart(ctx, {
            type: 'bar',
            data: {
                labels: data.map(item => item._id),
                datasets: [{
                    label: 'Requests',
                    data: data.map(item => item.count),
                    backgroundColor: 'rgba(54, 162, 235, 0.5)'
                }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Most Used Services'
                    }
                }
            }
        });
    }

    function initializeTrafficScoreChart(data) {
        const ctx = document.getElementById('trafficScoreChart');
        if (!ctx) return;

        if (!data || data.length === 0) {
            ctx.parentElement.innerHTML = '<div class="alert alert-info">No traffic score data available</div>';
            return;
        }
        
        // Reorder data so that "normal" always comes before "attack"
        data.sort((a, b) => {
            if (a._id === 'normal' && b._id === 'attack') return -1;
            if (a._id === 'attack' && b._id === 'normal') return 1;
            return 0;
        });
        
        new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: data.map(item => item._id),
                datasets: [{
                    label: 'Traffic Score',
                    data: data.map(item => item.count),
                    // Set Normal as Blue and Attack as Red
                    backgroundColor: [
                        'rgba(54, 162, 235, 0.5)', // Normal (blue)
                        'rgba(255, 99, 132, 0.5)'  // Attack (red)
                    ]
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Normal vs Attack Traffic'
                    }
                }
            }
        });
    }

    // Expose functions that need to be called from HTML
    window.initializeCharts = initializeCharts;
})();

// Modify the DOMContentLoaded event listener to parse the JSON data:
document.addEventListener('DOMContentLoaded', async function () {
    const geoDataElement = document.getElementById('geoData');
    if (geoDataElement && geoDataElement.value) {
        try {
            const geoData = JSON.parse(geoDataElement.value);
            await initializeGeoMap();  // Pass geoData directly to initializeGeoMap
        } catch (error) {
            console.error('Error initializing map:', error);
        }
    } else {
        console.error('geoDataElement not found or has no content');
    }

    const searchBtn = document.getElementById('search-ip-btn');
    const searchInput = document.getElementById('ip-search');
    
    if (searchBtn && searchInput) {
        searchBtn.addEventListener('click', async () => {
            const ip = searchInput.value.trim();
            if (ip) {
                await window.searchIP && window.searchIP(ip);
            }
        });
    
        searchInput.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                searchBtn.click();
            }
        });
    }
});

