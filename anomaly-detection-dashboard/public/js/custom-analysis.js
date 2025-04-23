document.addEventListener('DOMContentLoaded', function() {
    // Load analyses when page loads
    loadAnalyses();
    
    // Add refresh button event listener
    if (document.getElementById('refreshAnalysisBtn')) {
        document.getElementById('refreshAnalysisBtn').addEventListener('click', loadAnalyses);
    }
    
    // Handle file upload form
    const uploadForm = document.getElementById('uploadForm');
    if (uploadForm) {
        const uploadStatus = document.getElementById('uploadStatus');
        const uploadProgressBar = document.getElementById('uploadProgressBar');
        const uploadMessage = document.getElementById('uploadMessage');
        
        uploadForm.addEventListener('submit', function(e) {
            e.preventDefault();
            
            const formData = new FormData(this);
            const xhr = new XMLHttpRequest();
            
            // Show upload status
            uploadStatus.classList.remove('d-none');
            uploadProgressBar.style.width = '0%';
            uploadMessage.innerHTML = 'Uploading file...';
            uploadMessage.className = 'mt-2 text-center text-primary';
            
            xhr.open('POST', uploadForm.action);
            
            xhr.upload.addEventListener('progress', function(e) {
                if (e.lengthComputable) {
                    const percentComplete = Math.round((e.loaded / e.total) * 100);
                    uploadProgressBar.style.width = percentComplete + '%';
                    uploadProgressBar.setAttribute('aria-valuenow', percentComplete);
                    
                    if (percentComplete === 100) {
                        uploadMessage.innerHTML = 'Processing data...';
                    }
                }
            });
            
            xhr.addEventListener('load', function() {
                if (xhr.status === 200) {
                    try {
                        const response = JSON.parse(xhr.responseText);
                        
                        if (response.status === 'success') {
                            uploadMessage.innerHTML = 'Analysis completed successfully!';
                            uploadMessage.className = 'mt-2 text-center text-success';
                            
                            // Reload analyses
                            loadAnalyses();
                        } else {
                            uploadMessage.innerHTML = 'Error: ' + (response.error || 'Unknown error');
                            uploadMessage.className = 'mt-2 text-center text-danger';
                        }
                    } catch (error) {
                        uploadMessage.innerHTML = 'Error parsing response';
                        uploadMessage.className = 'mt-2 text-center text-danger';
                    }
                } else {
                    uploadMessage.innerHTML = 'Server error: ' + xhr.status;
                    uploadMessage.className = 'mt-2 text-center text-danger';
                }
                
                // Hide progress after 3 seconds
                setTimeout(function() {
                    uploadStatus.classList.add('d-none');
                    // Reset form
                    uploadForm.reset();
                }, 3000);
            });
            
            xhr.addEventListener('error', function() {
                uploadMessage.innerHTML = 'Upload failed!';
                uploadMessage.className = 'mt-2 text-center text-danger';
            });
            
            xhr.send(formData);
        });
    }
    
    // Add event listeners to view buttons that might already be in the DOM
    setupViewButtons();

    // Add event listener for modal close events
    const modalElement = document.getElementById('analysisModal');
    if (modalElement) {
        modalElement.addEventListener('hidden.bs.modal', function () {
            // Reset any global state or variables when modal is closed
            if (window.attackChart) {
                window.attackChart.destroy();
                window.attackChart = null;
            }
            
            // Only clear these elements if they exist (to prevent errors)
            const anomaliesTableBody = document.getElementById('anomaliesTableBody');
            const anomaliesPagination = document.getElementById('anomaliesPagination');
            
            if (anomaliesTableBody) {
                anomaliesTableBody.innerHTML = '';
            }
            
            if (anomaliesPagination) {
                anomaliesPagination.innerHTML = '';
            }
            
            // Ensure the modal is fully hidden
            setTimeout(() => {
                // Fix for the main page by reloading the analyses
                loadAnalyses();
            }, 100);
        });
    }
});

function setupViewButtons() {
    document.querySelectorAll('.view-btn').forEach(button => {
        button.addEventListener('click', function() {
            const analysisId = this.getAttribute('data-id');
            viewAnalysisDetails(analysisId);
        });
    });
}

function loadAnalyses() {
    console.log('Loading analyses...');
    const tableBody = document.getElementById('analysesTableBody');
    const loading = document.getElementById('analysesLoading');
    
    if (!tableBody || !loading) {
        console.error('Table elements not found');
        return;
    }
    
    // Show loading, hide empty message
    loading.classList.remove('d-none');
    tableBody.innerHTML = '';
    
    fetch('/analysis/list')
        .then(response => {
            if (!response.ok) {
                throw new Error('Network response was not ok');
            }
            return response.json();
        })
        .then(data => {
            console.log('Analyses loaded:', data);
            loading.classList.add('d-none');
            
            if (!data || !data.analyses || data.analyses.length === 0) {
                tableBody.innerHTML = `
                    <tr>
                        <td colspan="6" class="text-center">No analyses found</td>
                    </tr>
                `;
                return;
            }
            
            // Sort by timestamp descending (newest first)
            data.analyses.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
            
            // Populate table
            tableBody.innerHTML = data.analyses.map(item => `
                <tr>
                    <td>${new Date(item.timestamp).toLocaleString()}</td>
                    <td>${item.filename || 'N/A'}</td>
                    <td>
                        <span class="badge ${item.status === 'completed' ? 'bg-success' : 'bg-secondary'}">
                            ${item.status || 'Unknown'}
                        </span>
                    </td>
                    <td>${item.summary?.totalRecords || 'N/A'}</td>
                    <td>
                        ${item.summary?.totalAnomalies || 'N/A'}
                        ${item.summary?.truncated ? ' <span class="badge bg-warning">Truncated</span>' : ''}
                    </td>
                    <td>
                        <button class="btn btn-sm btn-primary" onclick="viewAnalysisDetails('${item._id}')">
                            <i class="fas fa-eye"></i> View
                        </button>
                    </td>
                </tr>
            `).join('');
        })
        .catch(error => {
            console.error('Error loading analyses:', error);
            loading.classList.add('d-none');
            tableBody.innerHTML = `
                <tr>
                    <td colspan="6" class="text-center text-danger">
                        Error loading analyses: ${error.message}
                    </td>
                </tr>
            `;
        });
}

function viewAnalysisDetails(analysisId) {
    console.log('Viewing analysis details for:', analysisId);
    
    // Get the correct modal elements from the HTML
    const modal = new bootstrap.Modal(document.getElementById('analysisModal'));
    const modalLoading = document.getElementById('modalLoading');
    const modalContent = document.getElementById('modalContent');
    
    // Update download button href
    document.getElementById('downloadResultsBtn').href = `/analysis/results/${analysisId}/download`;
    
    // Reset and show modal
    modalLoading.classList.remove('d-none');
    modalContent.classList.add('d-none');
    modal.show();
    
    // Fetch analysis details
    fetch(`/analysis/results/${analysisId}`)
        .then(response => response.json())
        .then(data => {
            if (data.status === 'success' && data.analysis) {
                const analysis = data.analysis;
                
                // Log the entire analysis object to debug
                console.log('Analysis object:', analysis);
                console.log('Summary object:', analysis.summary);
                
                // Update analysis information
                document.getElementById('analysisFilename').textContent = analysis.filename || 'Unknown';
                document.getElementById('analysisDate').textContent = new Date(analysis.timestamp).toLocaleString();
                document.getElementById('analysisStatus').textContent = analysis.status || 'Unknown';
                
                // FIXED: More flexible field access for summary data
                // Check multiple possible field names that might exist in the summary
                const recordCount = 
                    analysis.summary?.totalRecords || 
                    analysis.summary?.total_records || 
                    (analysis.results ? analysis.results.length : 0);
                    
                const anomalyCount = 
                    analysis.summary?.totalAnomalies || 
                    analysis.summary?.anomalies_detected ||
                    analysis.summary?.total_anomalies ||
                    (analysis.results ? analysis.results.filter(r => 
                        r.Label === "ATTACK" || 
                        r.anomaly_status === "Anomalous" || 
                        r.prediction === 1
                    ).length : 0);
                
                const percentage = recordCount > 0 ? ((anomalyCount / recordCount) * 100).toFixed(2) + '%' : '0%';
                
                document.getElementById('totalRecords').textContent = recordCount;
                document.getElementById('totalAnomalies').textContent = anomalyCount;
                document.getElementById('anomalyPercentage').textContent = percentage;
                
                // Create attack type distribution chart
                const attackTypes = countAttackTypes(analysis.results || []);
                createAttackTypeChart(attackTypes);
                
                // Populate anomalies table with divided results
                populateAnomaliesTable(analysis.results || []);
                
                // Hide loading, show content
                modalLoading.classList.add('d-none');
                modalContent.classList.remove('d-none');
            } else {
                console.error('Error loading analysis details');
                modalLoading.innerHTML = `
                    <div class="alert alert-danger">
                        Error loading analysis details: ${data.error || 'Unknown error'}
                    </div>
                `;
            }
        })
        .catch(error => {
            console.error('Error loading analysis details:', error);
            modalLoading.innerHTML = `
                <div class="alert alert-danger">
                    Error loading analysis details: ${error.message}
                </div>
            `;
        });
}

// Helper function to count attack types - simplified to just Normal vs Attack
function countAttackTypes(results) {
    // Initialize with two main categories
    const attackTypes = {
        "Normal Traffic": 0,
        "Attack Traffic": 0
    };
    
    if (!results || results.length === 0) {
        return attackTypes;
    }
    
    results.forEach(record => {
        // Check various fields to determine if this is an attack or normal traffic
        const labelStr = String(record.Label || "").toLowerCase();
        const attackCat = String(record.attack_cat || "").toLowerCase();
        const anomalyStatus = String(record.anomaly_status || "").toLowerCase();
        const prediction = record.prediction;
        
        // Determine if it's an attack based on multiple fields
        if (labelStr.includes("attack") || 
            labelStr === "1" || 
            anomalyStatus.includes("anomal") || 
            anomalyStatus.includes("malicious") ||
            prediction === 1 || prediction === "1" ||
            attackCat.length > 0) {
            
            // It's an attack
            attackTypes["Attack Traffic"]++;
        }
        // Check if it's explicitly normal traffic
        else if (labelStr.includes("normal") || 
                 labelStr.includes("benign")) {
            
            // It's normal traffic
            attackTypes["Normal Traffic"]++;
        }
        // Default to normal if not explicitly an attack
        else {
            attackTypes["Normal Traffic"]++;
        }
    });
    
    console.log("Simplified attack types:", attackTypes);
    return attackTypes;
}

// Updated chart creation function
function createAttackTypeChart(attackTypes) {
    const ctx = document.getElementById('attackTypeChart');
    if (!ctx) return;
    
    // Convert attack types object to arrays for chart
    const labels = Object.keys(attackTypes);
    const data = Object.values(attackTypes);
    
    // Always use blue for normal and red for attacks
    const backgroundColor = labels.map(label => {
        if (label === "Normal Traffic") {
            return 'rgba(54, 162, 235, 0.7)'; // Blue for normal
        } else if (label === "Attack Traffic") {
            return 'rgba(255, 99, 132, 0.7)'; // Red for attacks
        } else {
            return 'rgba(201, 203, 207, 0.7)'; // Gray for unknown
        }
    });
    
    // Destroy existing chart if any
    if (window.attackChart) {
        window.attackChart.destroy();
    }
    
    // Create new chart
    window.attackChart = new Chart(ctx, {
        type: 'pie',
        data: {
            labels: labels,
            datasets: [{
                data: data,
                backgroundColor: backgroundColor,
                borderColor: backgroundColor.map(color => color.replace('0.7', '1')),
                borderWidth: 1
            }]
        },
        options: {
            responsive: true,
            plugins: {
                legend: {
                    position: 'right'
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const label = context.label || '';
                            const value = context.raw;
                            const total = context.dataset.data.reduce((a, b) => a + b, 0);
                            const percentage = Math.round((value / total) * 100);
                            return `${label}: ${value} (${percentage}%)`;
                        }
                    }
                }
            }
        }
    });
}

function loadAnalysisPage(id, page, pageSize = 1000) {
    const modalLoading = document.getElementById('modalLoading');
    const modalContent = document.getElementById('modalContent');
    
    if (!modalLoading || !modalContent) {
        console.error('Modal content elements not found');
        return;
    }
    
    // Show loading
    modalLoading.classList.remove('d-none');
    
    // Fetch analysis details with pagination
    fetch(`/analysis/results/${id}?page=${page}&pageSize=${pageSize}`)
        .then(response => {
            if (!response.ok) {
                throw new Error(`HTTP error! Status: ${response.status}`);
            }
            return response.json();
        })
        .then(data => {
            console.log('Analysis details:', data);
            
            // Hide loading, show content
            modalLoading.classList.add('d-none');
            modalContent.classList.remove('d-none');
            
            if (data.status === 'success' && data.analysis) {
                const analysis = data.analysis;
                
                // Update analysis information
                document.getElementById('analysisFilename').textContent = analysis.filename || 'Unknown';
                document.getElementById('analysisDate').textContent = new Date(analysis.timestamp).toLocaleString();
                document.getElementById('analysisStatus').textContent = analysis.status || 'Unknown';
                
                // Update summary information
                const recordCount = analysis.summary?.totalRecords || 0;
                const anomalyCount = analysis.summary?.totalAnomalies || 0;
                const percentage = recordCount > 0 ? ((anomalyCount / recordCount) * 100).toFixed(2) + '%' : '0%';
                
                document.getElementById('totalRecords').textContent = recordCount;
                document.getElementById('totalAnomalies').textContent = anomalyCount;
                document.getElementById('anomalyPercentage').textContent = percentage;
                
                // Add processing info for chunked analysis
                if (analysis.chunked) {
                    const progressElement = document.getElementById('processingProgress');
                    if (progressElement) {
                        const progress = Math.round((analysis.processedChunks / analysis.totalChunks) * 100) || 0;
                        progressElement.innerHTML = `
                            <div class="mb-3">
                                <div class="d-flex justify-content-between">
                                    <span>Processing progress: ${progress}%</span>
                                    <span>${analysis.processedChunks || 0} of ${analysis.totalChunks || 0} chunks</span>
                                </div>
                                <div class="progress">
                                    <div class="progress-bar ${analysis.status === 'completed' ? 'bg-success' : 'bg-primary'}" 
                                         role="progressbar" 
                                         style="width: ${progress}%" 
                                         aria-valuenow="${progress}" 
                                         aria-valuemin="0" 
                                         aria-valuemax="100">
                                    </div>
                                </div>
                            </div>
                        `;
                        progressElement.classList.remove('d-none');
                        
                        // If processing is not complete, set up a refresh interval
                        if (analysis.status !== 'completed' && analysis.status !== 'error') {
                            // Refresh every 5 seconds until complete
                            const refreshInterval = setInterval(() => {
                                fetch(`/analysis/results/${id}?page=${page}&pageSize=${pageSize}`)
                                    .then(response => response.json())
                                    .then(refreshData => {
                                        if (refreshData.status === 'success' && refreshData.analysis) {
                                            const refreshedAnalysis = refreshData.analysis;
                                            const newProgress = Math.round((refreshedAnalysis.processedChunks / refreshedAnalysis.totalChunks) * 100) || 0;
                                            
                                            document.getElementById('analysisStatus').textContent = refreshedAnalysis.status || 'Unknown';
                                            
                                            progressElement.innerHTML = `
                                                <div class="mb-3">
                                                    <div class="d-flex justify-content-between">
                                                        <span>Processing progress: ${newProgress}%</span>
                                                        <span>${refreshedAnalysis.processedChunks || 0} of ${refreshedAnalysis.totalChunks || 0} chunks</span>
                                                    </div>
                                                    <div class="progress">
                                                        <div class="progress-bar ${refreshedAnalysis.status === 'completed' ? 'bg-success' : 'bg-primary'}" 
                                                             role="progressbar" 
                                                             style="width: ${newProgress}%" 
                                                             aria-valuenow="${newProgress}" 
                                                             aria-valuemin="0" 
                                                             aria-valuemax="100">
                                                        </div>
                                                    </div>
                                                </div>
                                            `;
                                            
                                            // Update record counts
                                            const updatedRecordCount = refreshedAnalysis.summary?.totalRecords || 0;
                                            const updatedAnomalyCount = refreshedAnalysis.summary?.totalAnomalies || 0;
                                            const updatedPercentage = updatedRecordCount > 0 ? 
                                                ((updatedAnomalyCount / updatedRecordCount) * 100).toFixed(2) + '%' : '0%';
                                            
                                            document.getElementById('totalRecords').textContent = updatedRecordCount;
                                            document.getElementById('totalAnomalies').textContent = updatedAnomalyCount;
                                            document.getElementById('anomalyPercentage').textContent = updatedPercentage;
                                            
                                            // Clear interval if processing is complete
                                            if (refreshedAnalysis.status === 'completed' || refreshedAnalysis.status === 'error') {
                                                clearInterval(refreshInterval);
                                                
                                                // Reload the current page to get the latest results
                                                loadAnalysisPage(id, page, pageSize);
                                                
                                                // Update status badge
                                                if (refreshedAnalysis.status === 'error') {
                                                    document.getElementById('analysisStatus').innerHTML = `
                                                        <span class="badge bg-danger">Error</span>
                                                        <p class="text-danger mt-2">${refreshedAnalysis.error || 'Unknown error'}</p>
                                                    `;
                                                } else {
                                                    document.getElementById('analysisStatus').innerHTML = `
                                                        <span class="badge bg-success">Completed</span>
                                                    `;
                                                }
                                            }
                                        }
                                    })
                                    .catch(error => {
                                        console.error('Error refreshing analysis status:', error);
                                        clearInterval(refreshInterval);
                                    });
                            }, 5000); // Check every 5 seconds
                            
                            // Store the interval ID in the modal element to clear it when modal is closed
                            modalElement.dataset.refreshInterval = refreshInterval;
                            
                            // Add event listener to clear interval when modal is closed
                            modalElement.addEventListener('hidden.bs.modal', function() {
                                if (modalElement.dataset.refreshInterval) {
                                    clearInterval(modalElement.dataset.refreshInterval);
                                    delete modalElement.dataset.refreshInterval;
                                }
                            });
                        }
                    }
                } else {
                    const progressElement = document.getElementById('processingProgress');
                    if (progressElement) {
                        progressElement.classList.add('d-none');
                    }
                }
                
                // Display note about pagination
                const infoNoteElement = document.getElementById('analysisInfoNote');
                if (infoNoteElement) {
                    if (analysis.note) {
                        infoNoteElement.textContent = analysis.note;
                        infoNoteElement.classList.remove('d-none');
                    } else {
                        infoNoteElement.classList.add('d-none');
                    }
                }
                
                // Setup pagination controls if needed
                setupPaginationControls(data);
                
                // Populate anomalies table with the results
                if (analysis.sampleResults && analysis.sampleResults.length > 0) {
                    populateAnomaliesTable(analysis.sampleResults);
                } else {
                    // If no results available yet
                    const anomaliesTable = document.getElementById('anomaliesTableBody');
                    if (anomaliesTable) {
                        anomaliesTable.innerHTML = '<tr><td colspan="6" class="text-center">No results available yet.</td></tr>';
                    }
                }
            } else {
                console.error('Invalid response format or no analysis data');
                document.getElementById('analysisInfoNote').textContent = 'Error loading analysis details';
                document.getElementById('analysisInfoNote').classList.remove('d-none');
            }
        })
        .catch(error => {
            console.error('Error fetching analysis details:', error);
            modalLoading.classList.add('d-none');
            modalContent.classList.remove('d-none');
            document.getElementById('analysisInfoNote').textContent = `Error: ${error.message}`;
            document.getElementById('analysisInfoNote').classList.remove('d-none');
        });
}

function setupPaginationControls(data) {
    const paginationContainer = document.getElementById('analysisPagination');
    if (!paginationContainer) return;
    
    // Clear any existing pagination
    paginationContainer.innerHTML = '';
    
    // If no pagination data or only one page, return
    if (!data.pagination || data.pagination.totalPages <= 1) {
        return;
    }
    
    const { page, totalPages } = data.pagination;
    const analysisId = document.getElementById('analysisModal').dataset.analysisId;
    
    const paginationNav = document.createElement('nav');
    const paginationUl = document.createElement('ul');
    paginationUl.className = 'pagination justify-content-center';
    
    // Previous button
    const prevLi = document.createElement('li');
    prevLi.className = `page-item ${page <= 1 ? 'disabled' : ''}`;
    const prevLink = document.createElement('a');
    prevLink.className = 'page-link';
    prevLink.href = '#';
    prevLink.innerHTML = '&laquo;';
    prevLink.addEventListener('click', (e) => {
        e.preventDefault();
        if (page > 1) {
            loadAnalysisPage(analysisId, page - 1);
        }
    });
    prevLi.appendChild(prevLink);
    paginationUl.appendChild(prevLi);
    
    // Calculate visible page numbers
    const maxVisiblePages = 5;
    let startPage = Math.max(1, page - Math.floor(maxVisiblePages / 2));
    let endPage = Math.min(totalPages, startPage + maxVisiblePages - 1);
    
    if (endPage - startPage + 1 < maxVisiblePages) {
        startPage = Math.max(1, endPage - maxVisiblePages + 1);
    }
    
    // First page button if not visible
    if (startPage > 1) {
        const firstLi = document.createElement('li');
        firstLi.className = 'page-item';
        const firstLink = document.createElement('a');
        firstLink.className = 'page-link';
        firstLink.href = '#';
        firstLink.textContent = '1';
        firstLink.addEventListener('click', (e) => {
            e.preventDefault();
            loadAnalysisPage(analysisId, 1);
        });
        firstLi.appendChild(firstLink);
        paginationUl.appendChild(firstLi);
        
        // Ellipsis if necessary
        if (startPage > 2) {
            const ellipsisLi = document.createElement('li');
            ellipsisLi.className = 'page-item disabled';
            const ellipsisLink = document.createElement('a');
            ellipsisLink.className = 'page-link';
            ellipsisLink.href = '#';
            ellipsisLink.textContent = '...';
            ellipsisLi.appendChild(ellipsisLink);
            paginationUl.appendChild(ellipsisLi);
        }
    }
    
    // Page numbers
    for (let i = startPage; i <= endPage; i++) {
        const li = document.createElement('li');
        li.className = `page-item ${i === page ? 'active' : ''}`;
        const link = document.createElement('a');
        link.className = 'page-link';
        link.href = '#';
        link.textContent = i;
        link.addEventListener('click', (e) => {
            e.preventDefault();
            loadAnalysisPage(analysisId, i);
        });
        li.appendChild(link);
        paginationUl.appendChild(li);
    }
    
    // Last page button if not visible
    if (endPage < totalPages) {
        // Ellipsis if necessary
        if (endPage < totalPages - 1) {
            const ellipsisLi = document.createElement('li');
            ellipsisLi.className = 'page-item disabled';
            const ellipsisLink = document.createElement('a');
            ellipsisLink.className = 'page-link';
            ellipsisLink.href = '#';
            ellipsisLink.textContent = '...';
            ellipsisLi.appendChild(ellipsisLink);
            paginationUl.appendChild(ellipsisLi);
        }
        
        const lastLi = document.createElement('li');
        lastLi.className = 'page-item';
        const lastLink = document.createElement('a');
        lastLink.className = 'page-link';
        lastLink.href = '#';
        lastLink.textContent = totalPages;
        lastLink.addEventListener('click', (e) => {
            e.preventDefault();
            loadAnalysisPage(analysisId, totalPages);
        });
        lastLi.appendChild(lastLink);
        paginationUl.appendChild(lastLi);
    }
    
    // Next button
    const nextLi = document.createElement('li');
    nextLi.className = `page-item ${page >= totalPages ? 'disabled' : ''}`;
    const nextLink = document.createElement('a');
    nextLink.className = 'page-link';
    nextLink.href = '#';
    nextLink.innerHTML = '&raquo;';
    nextLink.addEventListener('click', (e) => {
        e.preventDefault();
        if (page < totalPages) {
            loadAnalysisPage(analysisId, page + 1);
        }
    });
    nextLi.appendChild(nextLink);
    paginationUl.appendChild(nextLi);
    
    paginationNav.appendChild(paginationUl);
    paginationContainer.appendChild(paginationNav);
    
    // Add pagination info text
    const paginationInfo = document.createElement('div');
    paginationInfo.className = 'text-center text-muted mt-2';
    paginationInfo.textContent = `Page ${page} of ${totalPages}`;
    paginationContainer.appendChild(paginationInfo);
}

function populateAnomaliesTable(results) {
    console.log('Populating anomalies table with:', results);
    
    // Get table body reference
    const tableBody = document.getElementById('anomaliesTableBody');
    const paginationElement = document.getElementById('anomaliesPagination');
    
    if (!tableBody || !paginationElement) {
        console.error('Anomalies table elements not found');
        return;
    }
    
    // Clear existing content
    tableBody.innerHTML = '';
    paginationElement.innerHTML = '';
    
    // Filter to only show attacks/anomalies (not normal traffic)
    const attacksOnly = results.filter(record => {
        const label = extractFieldWithFallbacks(record, [
            'Label', 'attack_cat', 'attack_type', 'anomaly_status', 'prediction'
        ])?.toString().toLowerCase() || '';
        
        // Exclude records with "normal" label
        return !(
            label.includes('normal') || 
            label.includes('benign') ||
            label === '0'
        );
    });
    
    console.log(`Filtered ${results.length} records to ${attacksOnly.length} anomalies`);
    
    // Handle empty results
    if (!attacksOnly || attacksOnly.length === 0) {
        tableBody.innerHTML = `
            <tr>
                <td colspan="5" class="text-center">No anomalies detected</td>
            </tr>`;
        return;
    }
    
    // Pagination setup
    const pageSize = 10; // Number of items per page
    const totalPages = Math.ceil(attacksOnly.length / pageSize);
    let currentPage = 1;
    
    // Function to display items for a specific page
    function displayPage(page) {
        tableBody.innerHTML = '';
        const start = (page - 1) * pageSize;
        const end = Math.min(start + pageSize, attacksOnly.length);
        
        for (let i = start; i < end; i++) {
            const record = attacksOnly[i];
            const row = document.createElement('tr');
            
            // Extract fields with flexible field name detection
            const sourceIP = extractFieldWithFallbacks(record, [
                'Source IP Address', 'Source IP', 'source_ip', 'srcip', 'src_ip', 's_ip', 'source'
            ]) || 'N/A';
            
            const destIP = extractFieldWithFallbacks(record, [
                'Destination IP Address', 'Destination IP', 'destination_ip', 'dstip', 'dst_ip', 'd_ip', 'destination'
            ]) || 'N/A';
            
            const protocol = extractFieldWithFallbacks(record, [
                'Protocol', 'protocol', 'proto', 'app_proto', 'service'
            ]) || 'N/A';
            
            const attackType = extractFieldWithFallbacks(record, [
                'Label', 'attack_cat', 'attack_type', 'anomaly_status', 'prediction'
            ]) || 'Unknown';
            
            // Format timestamp from any available timestamp field
            const timestamp = formatTimestamp(record);
            
            // Create table row with all data
            row.innerHTML = `
                <td>${sourceIP}</td>
                <td>${destIP}</td>
                <td>${protocol}</td>
                <td><span class="badge bg-danger">${attackType}</span></td>
                <td>${timestamp}</td>
            `;
            
            tableBody.appendChild(row);
        }
    }
    
    // Create pagination controls
    function createPaginationControls() {
        const paginationHTML = document.createElement('nav');
        paginationHTML.setAttribute('aria-label', 'Anomalies pagination');
        
        const paginationList = document.createElement('ul');
        paginationList.className = 'pagination justify-content-center';
        
        // Previous button
        const prevLi = document.createElement('li');
        prevLi.className = `page-item ${currentPage === 1 ? 'disabled' : ''}`;
        const prevLink = document.createElement('a');
        prevLink.className = 'page-link';
        prevLink.href = '#';
        prevLink.textContent = 'Previous';
        prevLink.setAttribute('aria-label', 'Previous page');
        prevLink.addEventListener('click', (e) => {
            e.preventDefault();
            if (currentPage > 1) {
                currentPage--;
                displayPage(currentPage);
                updatePaginationControls();
            }
        });
        prevLi.appendChild(prevLink);
        paginationList.appendChild(prevLi);
        
        // Page numbers - with ellipses for large number of pages
        const maxPagesToShow = 5;
        const startPage = Math.max(1, currentPage - Math.floor(maxPagesToShow / 2));
        const endPage = Math.min(totalPages, startPage + maxPagesToShow - 1);
        
        // First page button if not in visible range
        if (startPage > 1) {
            const firstLi = document.createElement('li');
            firstLi.className = 'page-item';
            const firstLink = document.createElement('a');
            firstLink.className = 'page-link';
            firstLink.href = '#';
            firstLink.textContent = '1';
            firstLink.addEventListener('click', (e) => {
                e.preventDefault();
                currentPage = 1;
                displayPage(currentPage);
                updatePaginationControls();
            });
            firstLi.appendChild(firstLink);
            paginationList.appendChild(firstLi);
            
            // Ellipsis if needed
            if (startPage > 2) {
                const ellipsisLi = document.createElement('li');
                ellipsisLi.className = 'page-item disabled';
                const ellipsisLink = document.createElement('a');
                ellipsisLink.className = 'page-link';
                ellipsisLink.href = '#';
                ellipsisLink.textContent = '...';
                ellipsisLi.appendChild(ellipsisLink);
                paginationList.appendChild(ellipsisLi);
            }
        }
        
        // Visible page numbers
        for (let i = startPage; i <= endPage; i++) {
            const pageLi = document.createElement('li');
            pageLi.className = `page-item ${i === currentPage ? 'active' : ''}`;
            const pageLink = document.createElement('a');
            pageLink.className = 'page-link';
            pageLink.href = '#';
            pageLink.textContent = i;
            pageLink.addEventListener('click', (e) => {
                e.preventDefault();
                currentPage = i;
                displayPage(currentPage);
                updatePaginationControls();
            });
            pageLi.appendChild(pageLink);
            paginationList.appendChild(pageLi);
        }
        
        // Last page button if not in visible range
        if (endPage < totalPages) {
            // Ellipsis if needed
            if (endPage < totalPages - 1) {
                const ellipsisLi = document.createElement('li');
                ellipsisLi.className = 'page-item disabled';
                const ellipsisLink = document.createElement('a');
                ellipsisLink.className = 'page-link';
                ellipsisLink.href = '#';
                ellipsisLink.textContent = '...';
                ellipsisLi.appendChild(ellipsisLink);
                paginationList.appendChild(ellipsisLi);
            }
            
            const lastLi = document.createElement('li');
            lastLi.className = 'page-item';
            const lastLink = document.createElement('a');
            lastLink.className = 'page-link';
            lastLink.href = '#';
            lastLink.textContent = totalPages;
            lastLink.addEventListener('click', (e) => {
                e.preventDefault();
                currentPage = totalPages;
                displayPage(currentPage);
                updatePaginationControls();
            });
            lastLi.appendChild(lastLink);
            paginationList.appendChild(lastLi);
        }
        
        // Next button
        const nextLi = document.createElement('li');
        nextLi.className = `page-item ${currentPage === totalPages ? 'disabled' : ''}`;
        const nextLink = document.createElement('a');
        nextLink.className = 'page-link';
        nextLink.href = '#';
        nextLink.textContent = 'Next';
        nextLink.setAttribute('aria-label', 'Next page');
        nextLink.addEventListener('click', (e) => {
            e.preventDefault();
            if (currentPage < totalPages) {
                currentPage++;
                displayPage(currentPage);
                updatePaginationControls();
            }
        });
        nextLi.appendChild(nextLink);
        paginationList.appendChild(nextLi);
        
        paginationHTML.appendChild(paginationList);
        paginationElement.innerHTML = '';
        paginationElement.appendChild(paginationHTML);
    }
    
    function updatePaginationControls() {
        createPaginationControls();
    }
    
    // Initial display
    displayPage(currentPage);
    createPaginationControls();
}

// Helper function for extracting field values
function extractFieldWithFallbacks(record, fieldNames) {
    if (!record) return null;
    
    for (const field of fieldNames) {
        if (record[field] !== undefined && record[field] !== null && record[field] !== '') {
            return record[field];
        }
    }
    
    return null;
}

// Helper function to format timestamps
function formatTimestamp(record) {
    const possibleFields = ['timestamp', 'time', 'Timestamp', 'start_time', 'event_time', 'flow_start'];
    
    for (const field of possibleFields) {
        if (record[field]) {
            try {
                const date = new Date(record[field]);
                if (!isNaN(date)) {
                    return date.toLocaleString();
                }
                return record[field];
            } catch (e) {
                return record[field];
            }
        }
    }
    return 'N/A';
}