const express = require('express');
const router = express.Router();
const { exec } = require('child_process');
const upload = require('../config/multer');
const { client } = require('../config/database');
const LogService = require('../services/logService');
const { authMiddleware } = require('../middleware/auth');
const Traffic = require('../models/analysis');

router.post('/detect', upload.single('file'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ error: "No file uploaded" });
        }

        const fileId = req.file.id;
        const originalFileName = req.file.originalname;
        const userId = req.user?.userId || 'anonymous';
        
        // Check if analysis for this file already exists (more strict check)
        const db = client.db('anomaly-detection');
        const existingAnalysis = await db.collection('custom-analysis').findOne({
            filename: originalFileName,
            userId: userId
            // Removed time restriction to prevent any duplicate
        });
        
        if (existingAnalysis) {
            console.log(`Duplicate analysis prevented for file: ${originalFileName}`);
            
            // Don't log this as a new upload
            return res.json({
                status: "success",
                message: "Analysis already exists",
                analysisId: existingAnalysis._id,
                summary: existingAnalysis.summary,
                isDuplicate: true
            });
        }

        // Log the upload ONCE with a unique deduplication key
        const dedupeKey = `upload_${userId}_${originalFileName}_${Date.now()}`;
        await LogService.addLog(
            'ANALYSIS',
            `File uploaded: ${originalFileName}`,
            userId,
            { fileId },
            dedupeKey // Unique deduplication key for this specific upload
        );

        const uploadedFilePath = req.file.path;
        console.log("File path:", uploadedFilePath);

        // Execute Python script
        exec(
            `python /media/fady/MiNa/fnct/graduation/network/main/run.py --data "${uploadedFilePath}"`,
            { 
                maxBuffer: 1024 * 1024 * 500,
                timeout: 600000
            },
            async (error, stdout, stderr) => {
                // Handle errors and process results
                if (error) {
                    console.error("Python script execution error:", error);
                    await LogService.addLog(
                        'ERROR',
                        'Analysis failed',
                        userId,
                        { error: error.message, fileId, stderr },
                        `error_${dedupeKey}` // Use related deduplication key
                    );
                    return res.status(500).json({ 
                        error: "Script execution failed",
                        details: error.message,
                        stderr: stderr
                    });
                }

                try {
                    // Parse JSON output
                    if (!stdout || stdout.trim() === '') {
                        throw new Error('Empty response from analysis script');
                    }
                    
                    let result;
                    try {
                        const jsonStart = stdout.indexOf('{');
                        const jsonEnd = stdout.lastIndexOf('}');
                        
                        if (jsonStart !== -1 && jsonEnd !== -1) {
                            const jsonString = stdout.substring(jsonStart, jsonEnd + 1);
                            result = JSON.parse(jsonString);
                        } else {
                            result = {
                                analysis: stdout.substring(0, 1000),
                                summary: {
                                    filename: originalFileName,
                                    processed: true,
                                    timestamp: new Date()
                                }
                            };
                        }
                    } catch (parseError) {
                        console.error("JSON parse error:", parseError);
                        throw parseError; // Let the outer catch handle it
                    }
                    
                    // Check if a document was already created during processing
                    const existingAnalysis = await db.collection('custom-analysis').findOne({
                        filename: originalFileName,
                        userId: userId,
                        timestamp: { $gte: new Date(Date.now() - 60 * 1000) } // Last minute
                    });
                    
                    if (existingAnalysis) {
                        console.log(`Analysis document already exists, skipping creation`);
                        return res.json({
                            status: "success",
                            message: "Analysis completed",
                            analysisId: existingAnalysis._id,
                            summary: existingAnalysis.summary
                        });
                    }
                    
                    // Create analysis document
                    const analysisDocument = {
                        userId: userId,
                        filename: originalFileName,
                        timestamp: new Date(),
                        fileId: fileId,
                        status: "completed"
                    };
                    
                    // Add summary and results
                    if (result.summary) {
                        analysisDocument.summary = result.summary;
                    } else {
                        analysisDocument.summary = {
                            filename: originalFileName,
                            processed: true,
                            timestamp: new Date()
                        };
                    }
                    
                    // Add results if available
                    if (result.results && Array.isArray(result.results)) {
                        // Calculate summary information
                        const totalRecords = result.results.length;
                        const anomalyCount = result.results.filter(record => {
                            const labelStr = String(record.Label || "").toLowerCase();
                            const anomalyStatus = String(record.anomaly_status || "").toLowerCase();
                            const prediction = record.prediction;
                            
                            return (labelStr.includes("attack") || 
                                    labelStr === "1" || 
                                    anomalyStatus.includes("anomal") || 
                                    prediction === 1 || 
                                    prediction === "1");
                        }).length;
                        
                        // Add the counts to summary
                        analysisDocument.summary.totalRecords = totalRecords;
                        analysisDocument.summary.totalAnomalies = anomalyCount;
                        
                        // Store results
                        analysisDocument.results = result.results;
                    }
                    
                    // Insert document into database
                    const insertResult = await db.collection('custom-analysis').insertOne(analysisDocument);
                    
                    // Free memory
                    analysisDocument.results = null;
                    
                    // Log completion only once
                    await LogService.addLog(
                        'ANALYSIS',
                        'Analysis completed successfully',
                        userId,
                        { 
                            fileId, 
                            analysisId: insertResult.insertedId,
                            summary: analysisDocument.summary 
                        },
                        `complete_${dedupeKey}` // Use related deduplication key
                    );

                    res.json({
                        status: "success",
                        message: "Analysis completed successfully",
                        analysisId: insertResult.insertedId,
                        summary: analysisDocument.summary
                    });
                    
                    // Attempt garbage collection if available
                    if (global.gc) {
                        global.gc();
                    }
                } catch (processError) {
                    console.error("Error processing analysis result:", processError);
                    
                    await LogService.addLog(
                        'ERROR',
                        'Invalid analysis output',
                        userId,
                        { error: processError.message, fileId },
                        `process_error_${dedupeKey}` // Use related deduplication key
                    );
                    
                    res.status(500).json({
                        error: processError.message || "Invalid response format",
                        stdout_sample: stdout ? stdout.substring(0, 200) + '...' : 'Empty output'
                    });
                }
            }
        );
    } catch (error) {
        const userId = req.user?.userId || 'anonymous';
        
        await LogService.addLog(
            'ERROR',
            'Upload failed',
            userId,
            { error: error.message }
        );
        res.status(500).json({ 
            error: "Upload failed", 
            details: error.message 
        });
    }
});

router.get('/', (req, res) => {
    res.render('admin/analysis', {
        title: 'Traffic Analysis',
        isAnalysis: true
    });
});

function getTimeFilter(timeRange) {
    const now = new Date();
    let since = new Date();
    let interval = '%Y-%m-%d %H:00';

    switch(timeRange) {
        case '1h':
            since.setHours(now.getHours() - 1);
            interval = '%Y-%m-%d %H:%M';
            break;
        case '6h':
            since.setHours(now.getHours() - 6);
            interval = '%Y-%m-%d %H:%M';
            break;
        case '12h':
            since.setHours(now.getHours() - 12);
            interval = '%Y-%m-%d %H:%M';
            break;
        case '24h':
            since.setHours(now.getHours() - 24);
            break;
        case '7d':
            since.setDate(now.getDate() - 7);
            interval = '%Y-%m-%d';
            break;
        case '30d':
            since.setDate(now.getDate() - 30);
            interval = '%Y-%m-%d';
            break;
        default:
            since.setHours(now.getHours() - 24);
    }

    return { 
        timeFilter: { timestamp: { $gte: since, $lte: now } }, 
        interval 
    };
}

// Fix the "all" time range query issues in the /data route
router.get('/data', async (req, res) => {
    try {
        const timeRange = req.query.timeRange || '24h';
        
        if (timeRange === 'all') {
            // Properly count documents using correct field names
            const totalCount = await Traffic.countDocuments();
            console.log('Total documents in collection:', totalCount);

            // Fix field names in the aggregation pipeline
            const allTraffic = await Traffic.aggregate([
                {
                    $group: {
                        _id: null,
                        count: { $sum: 1 },
                        normalTraffic: {
                            $sum: { 
                                $cond: [
                                    { $or: [
                                        { $eq: ["$Label", "BENIGN"] },
                                        { $eq: ["$Label", "NORMAL"] }
                                    ]}, 
                                    1, 
                                    0
                                ] 
                            }
                        },
                        attackTraffic: { // Renamed from 'attacks' to 'attackTraffic' for consistency
                            $sum: { 
                                $cond: [
                                    { $or: [
                                        { $eq: ["$Label", "ATTACK"] },
                                        { $eq: ["$Label", "MALICIOUS"] }
                                    ]}, 
                                    1, 
                                    0
                                ] 
                            }
                        },
                        unknownTraffic: {
                            $sum: { 
                                $cond: [
                                    { $and: [
                                        { $ne: ["$Label", "BENIGN"] },
                                        { $ne: ["$Label", "NORMAL"] },
                                        { $ne: ["$Label", "ATTACK"] },
                                        { $ne: ["$Label", "MALICIOUS"] }
                                    ]},
                                    1,
                                    0
                                ] 
                            }
                        },
                        uniqueIPs: { 
                            $addToSet: {
                                $cond: [
                                    { $ifNull: ["$Source IP Address", false] },
                                    "$Source IP Address",
                                    "$Source IP"
                                ]
                            }
                        },
                        avgBytes: { $avg: "$Flow Bytes/s" },
                        maxBytes: { $max: "$Flow Bytes/s" }
                    }
                }
            ]);

            // Handle case where no data was found
            if (!allTraffic || allTraffic.length === 0) {
                return res.json({
                    success: true,
                    data: {
                        trafficOverview: {
                            labels: ['All Traffic'],
                            values: [0],
                            normalTraffic: [0],
                            attackTraffic: [0],
                            unknownTraffic: [0],
                            uniqueIPs: [[]],
                            avgBytes: [0],
                            maxBytes: [0]
                        },
                        attackTypes: {
                            labels: ["No Data"],
                            values: [0]
                        },
                        geoDistribution: [],
                        topThreats: []
                    },
                    timeRange,
                    timestamp: new Date()
                });
            }

            // Get attack types with proper field names
            const attackTypes = await Traffic.aggregate([
                {
                    $match: {
                        Label: { 
                            $nin: ["BENIGN", "NORMAL", null, ""] 
                        }
                    }
                },
                {
                    $group: {
                        _id: "$Label",
                        count: { $sum: 1 }
                    }
                },
                { $sort: { count: -1 } }
            ]);

            // Get geo distribution
            const geoAnalysis = await Traffic.aggregate([
                {
                    $group: {
                        _id: "$Country",
                        total: { $sum: 1 },
                        attacks: {
                            $sum: { 
                                $cond: [
                                    { $or: [
                                        { $eq: ["$Label", "ATTACK"] },
                                        { $eq: ["$Label", "MALICIOUS"] }
                                    ]},
                                    1,
                                    0
                                ] 
                            }
                        }
                    }
                },
                { $sort: { total: -1 } }
            ]);

            // Get top threats
            const topThreats = await Traffic.aggregate([
                {
                    $match: { 
                        Label: { 
                            $in: ["ATTACK", "MALICIOUS"] 
                        }
                    }
                },
                {
                    $group: {
                        _id: "$Source IP Address",
                        count: { $sum: 1 },
                        attackTypes: { $addToSet: "$Label" },
                        lastSeen: { $max: "$Timestamp" }
                    }
                },
                { $sort: { count: -1 } },
                { $limit: 10 }
            ]);

            // Return with renamed field 'attackTraffic' instead of 'attacks'
            return res.json({
                success: true,
                data: {
                    trafficOverview: {
                        labels: ['All Traffic'],
                        values: [allTraffic[0].count],
                        normalTraffic: [allTraffic[0].normalTraffic],
                        attackTraffic: [allTraffic[0].attackTraffic], // Renamed field
                        unknownTraffic: [allTraffic[0].unknownTraffic],
                        uniqueIPs: [allTraffic[0].uniqueIPs],
                        avgBytes: [allTraffic[0].avgBytes || 0],
                        maxBytes: [allTraffic[0].maxBytes || 0]
                    },
                    attackTypes: {
                        labels: attackTypes.map(item => item._id || 'Unknown'),
                        values: attackTypes.map(item => item.count)
                    },
                    geoDistribution: geoAnalysis.map(item => ({
                        country: item._id || 'Unknown',
                        total: item.total,
                        attacks: item.attacks
                    })),
                    topThreats: topThreats.map(item => ({
                        ip: item._id,
                        count: item.count,
                        attackTypes: item.attackTypes,
                        lastSeen: item.lastSeen
                    }))
                },
                timeRange,
                timestamp: new Date()
            });
        }

        // For time-based filters, fix the time filter and use consistent field names
        const { timeFilter, interval } = getTimeFilter(timeRange);
        
        console.log('Time range:', timeRange);
        console.log('Time filter:', timeFilter);

        const trafficOverview = await Traffic.aggregate([
            { $match: timeFilter },
            {
                $group: {
                    _id: {
                        $dateToString: { 
                            format: interval, 
                            date: "$timestamp"
                        }
                    },
                    count: { $sum: 1 },
                    normalTraffic: {
                        $sum: { $cond: [{ $eq: ["$Label", "BENIGN"] }, 1, 0] }
                    },
                    attackTraffic: {
                        $sum: { $cond: [{ $eq: ["$Label", "ATTACK"] }, 1, 0] }
                    },
                    unknownTraffic: {
                        $sum: { $cond: [{ $or: [{ $eq: ["$Label", "UNKNOWN"] }, { $eq: ["$Label", null] }] }, 1, 0] }
                    },
                    uniqueIPs: { $addToSet: "$Source IP" },
                    avgBytes: { $avg: "$Flow Bytes/s" },
                    maxBytes: { $max: "$Flow Bytes/s" }
                }
            },
            { $sort: { "_id": 1 } }
        ]);

        const attackTypes = await Traffic.aggregate([
            { $match: timeFilter },
            {
                $group: {
                    _id: "$Label",
                    count: { $sum: 1 }
                }
            }
        ]);

        const geoAnalysis = await Traffic.aggregate([
            { $match: timeFilter },
            {
                $group: {
                    _id: "$Country",
                    total: { $sum: 1 },
                    attacks: {
                        $sum: { $cond: [{ $ne: ["$Label", "BENIGN"] }, 1, 0] }
                    }
                }
            }
        ]);

        const topThreats = await Traffic.aggregate([
            { $match: timeFilter },
            {
                $match: { Label: { $ne: "BENIGN" } }
            },
            {
                $group: {
                    _id: "$Source IP",
                    count: { $sum: 1 },
                    attackTypes: { $addToSet: "$Label" },
                    lastSeen: { $max: "$timestamp" }
                }
            },
            { $sort: { count: -1 } },
            { $limit: 10 }
        ]);

        res.json({
            success: true,
            data: {
                trafficOverview: {
                    labels: trafficOverview.map(item => item._id),
                    values: trafficOverview.map(item => item.count),
                    normalTraffic: trafficOverview.map(item => item.normalTraffic || 0),
                    attackTraffic: trafficOverview.map(item => item.attackTraffic || 0),
                    unknownTraffic: trafficOverview.map(item => item.unknownTraffic || 0),
                    uniqueIPs: trafficOverview.map(item => item.uniqueIPs),
                    avgBytes: trafficOverview.map(item => item.avgBytes || 0),
                    maxBytes: trafficOverview.map(item => item.maxBytes || 0)
                },
                attackTypes: {
                    labels: attackTypes.map(item => item._id || 'Unknown'),
                    values: attackTypes.map(item => item.count)
                },
                geoDistribution: geoAnalysis.map(item => ({
                    country: item._id || 'Unknown',
                    total: item.total,
                    attacks: item.attacks
                })),
                topThreats: topThreats.map(item => ({
                    ip: item._id,
                    count: item.count,
                    attackTypes: item.attackTypes,
                    lastSeen: item.lastSeen
                }))
            },
            timeRange,
            timestamp: new Date()
        });

    } catch (error) {
        console.error('Error in /data route:', error);
        res.status(500).json({ 
            success: false, 
            error: 'Internal server error',
            details: error.message
        });
    }
});


// Fix the traffic-details endpoint
router.get('/traffic-details', async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const pageSize = parseInt(req.query.pageSize) || 20;
        const skip = (page - 1) * pageSize;
        const timeRange = req.query.timeRange || '24h';
        
        // Fix the time filter handling for all time range
        let timeFilter;
        if (timeRange === 'all') {
            timeFilter = {};
        } else {
            // Use the consistent field name "Timestamp" for queries
            const result = getTimeFilter(timeRange);
            timeFilter = {
                Timestamp: {
                    $gte: result.timeFilter.timestamp.$gte,
                    $lte: result.timeFilter.timestamp.$lte
                }
            };
        }
        
        // Get total count for pagination
        const totalCount = await Traffic.countDocuments(timeFilter);
        
        // Fetch actual traffic records with proper sorting
        const records = await Traffic.find(timeFilter)
            .sort({ Timestamp: -1 })
            .skip(skip)
            .limit(pageSize)
            .lean();
        
        // Return formatted response
        res.json({
            success: true,
            data: {
                records: records,
                totalFilteredCount: totalCount,
                pagination: {
                    page,
                    pageSize,
                    totalRecords: totalCount,
                    totalPages: Math.ceil(totalCount / pageSize)
                }
            }
        });
    } catch (error) {
        console.error('Error fetching traffic details:', error);
        res.status(500).json({
            success: false,
            error: 'Failed to fetch traffic details',
            details: error.message
        });
    }
});

const sampleData = [
    {
        "Timestamp": new Date(),
        "Source IP Address": "192.168.1.100",
        "Destination IP Address": "192.168.1.1",
        "Source Port": "12345",
        "Destination Port": "80",
        "Protocol": "TCP",
        "Label": "BENIGN",
        "Flow Duration": 1000,
        "Total Fwd Packets": 10,
        "Total Backward Packets": 5,
        "Total Length of Fwd Packets": 1000,
        "Total Length of Bwd Packets": 500,
        "Flow Bytes/s": 1500,
        "Flow Packets/s": 15,
        "raw_alert": ""
    },
    {
        "Timestamp": new Date(),
        "Source IP Address": "10.0.0.5",
        "Destination IP Address": "10.0.0.1",
        "Source Port": "23456",
        "Destination Port": "443",
        "Protocol": "TCP",
        "Label": "ATTACK",
        "Flow Duration": 2000,
        "Total Fwd Packets": 20,
        "Total Backward Packets": 10,
        "Total Length of Fwd Packets": 2000,
        "Total Length of Bwd Packets": 1000,
        "Flow Bytes/s": 3000,
        "Flow Packets/s": 30,
        "raw_alert": ""
    }
];

router.get('/results/:id', async (req, res) => {
    try {
        const analysisId = req.params.id;
        const db = client.db('anomaly-detection');
        const ObjectId = require('mongodb').ObjectId;
        const analysis = await db.collection('custom-analysis').findOne({
            _id: new ObjectId(analysisId)
        });
        
        if (!analysis) {
            return res.status(404).json({
                error: "Analysis not found"
            });
        }
        
        console.log("Analysis results count:", analysis.results ? analysis.results.length : 0);
        
        // Create a copy of the analysis object with correct summary information
        const responseObj = {
            status: "success",
            analysis: {
                _id: analysis._id,
                userId: analysis.userId,
                filename: analysis.filename,
                timestamp: analysis.timestamp,
                status: analysis.status,
                summary: analysis.summary || {},
                // Return ALL results (both normal and attack) for chart generation
                results: analysis.results
            }
        };
        
        // If the summary doesn't contain totalRecords and totalAnomalies, calculate them
        if (!responseObj.analysis.summary.totalRecords || !responseObj.analysis.summary.totalAnomalies) {
            const allRecords = analysis.results || [];
            const totalRecords = allRecords.length;
            
            // Count anomalies
            const anomalyCount = allRecords.filter(record => {
                // Check all possible fields that might indicate an attack
                const labelStr = String(record.Label || "").toLowerCase();
                const anomalyStatus = String(record.anomaly_status || "").toLowerCase();
                const prediction = record.prediction;
                
                return (labelStr.includes("attack") || 
                        labelStr === "1" || 
                        anomalyStatus.includes("anomal") || 
                        prediction === 1 || prediction === "1");
            }).length;
            
            // Update the summary information
            responseObj.analysis.summary.totalRecords = totalRecords;
            responseObj.analysis.summary.totalAnomalies = anomalyCount;
        }
        
        return res.json(responseObj);
    } catch (error) {
        console.error("Error retrieving analysis:", error);
        res.status(500).json({
            error: "Failed to retrieve analysis",
            details: error.message
        });
    }
});

// Add a route to list all custom analyses
router.get('/list', async (req, res) => {
    try {
        const db = client.db('anomaly-detection');
        
        // Use a more robust aggregation to ensure truly unique entries
        const analyses = await db.collection('custom-analysis')
            .aggregate([
                {
                    $sort: { timestamp: -1 }  // Sort by timestamp descending
                },
                {
                    $group: {
                        _id: {
                            filename: "$filename",
                            userId: "$userId"
                        },
                        doc: { $first: "$$ROOT" }  // Take only the first document for each filename+userId
                    }
                },
                {
                    $replaceRoot: { newRoot: "$doc" }  // Replace the root with the original document
                },
                {
                    $project: {
                        userId: 1,
                        filename: 1,
                        timestamp: 1,
                        status: 1,
                        summary: 1,
                        truncated: 1,
                        originalCount: 1
                    }
                },
                {
                    $limit: 50
                }
            ]).toArray();
        
        res.json({
            status: "success",
            analyses
        });
    } catch (error) {
        console.error("Error listing analyses:", error);
        res.status(500).json({
            error: "Failed to list analyses",
            details: error.message
        });
    }
});

router.get('/results/:id/download', async (req, res) => {
    try {
        const analysisId = req.params.id;
        
        const db = client.db('anomaly-detection');
        const ObjectId = require('mongodb').ObjectId;
        const analysis = await db.collection('custom-analysis').findOne({
            _id: new ObjectId(analysisId)
        });
        
        if (!analysis) {
            return res.status(404).json({
                error: "Analysis not found"
            });
        }
        
        if (analysis.chunked === true && analysis.status !== "completed") {
            return res.status(400).json({
                error: "Analysis is still processing",
                details: `Processing progress: ${Math.round((analysis.processedChunks / analysis.totalChunks) * 100)}%`
            });
        }
        
        if (!analysis.results || !Array.isArray(analysis.results) || analysis.results.length === 0) {
            return res.status(404).json({
                error: "No results found in this analysis"
            });
        }
        
        try {
            const { Parser } = require('json2csv');
            
            const fields = Object.keys(analysis.results[0]);
            
            const json2csvParser = new Parser({ fields });
            
            const csv = json2csvParser.parse(analysis.results);
            
            const timestamp = new Date().toISOString().replace(/:/g, '-');
            const filename = `analysis_${analysis.filename.split('.')[0]}_${timestamp}.csv`;
            
            res.setHeader('Content-Type', 'text/csv');
            res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
            
            res.send(csv);
        } catch (csvError) {
            console.error("Error converting to CSV:", csvError);
            res.status(500).json({
                error: "Failed to generate CSV",
                details: csvError.message
            });
        }
    } catch (error) {
        console.error("Error downloading analysis:", error);
        res.status(500).json({
            error: "Failed to download analysis",
            details: error.message
        });
    }
});

async function initializeSampleData() {
    try {
        const count = await Traffic.countDocuments();
        
        // Only insert sample data if collection is empty
        if (count === 0) {
            console.log("Initializing database with sample data");
            await Traffic.insertMany(sampleData);
            console.log("Sample data inserted successfully");
        }
    } catch (error) {
        console.error("Error initializing sample data:", error);
    }
}

// Call initialization when the app starts
initializeSampleData();

module.exports = router;