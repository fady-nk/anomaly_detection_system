const express = require('express');
const router = express.Router();
const { exec } = require('child_process');
const upload = require('../config/multer');
const { client } = require('../config/database');
const LogService = require('../services/logService');
const { authMiddleware } = require('../middleware/auth');
const Traffic = require('../models/analysis');



router.post('/detect', authMiddleware, upload.single('file'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ error: "No file uploaded" });
        }

        const fileId = req.file.id;
        const originalFileName = req.file.originalname;

        // Log file upload
        await LogService.addLog(
            'ANALYSIS',
            `File uploaded: ${originalFileName}`,
            req.user.userId,
            { fileId }
        );

        exec(
            `/media/fady/MiNa/fnct/graduation/network/ads_env/bin/python main2.py --mongo_id ${fileId}`,
            { maxBuffer: 1024 * 1024 * 800 },
            async (error, stdout, stderr) => {
                if (error) {
                    await LogService.addLog(
                        'ERROR',
                        'Analysis failed',
                        req.user.userId,
                        { error: error.message, fileId }
                    );
                    return res.status(500).json({ 
                        error: "Script execution failed",
                        details: error.message 
                    });
                }

                try {
                    const result = JSON.parse(stdout);
                    const db = client.db('anomaly_detection');
                    await db.Traffic('analysis_results').insertOne({
                        userId: req.user.userId,
                        filename: originalFileName,
                        result: result,
                        timestamp: new Date(),
                        fileId: fileId
                    });

                    await LogService.addLog(
                        'ANALYSIS',
                        'Analysis completed successfully',
                        req.user.userId,
                        { fileId, result }
                    );

                    res.json(result);
                } catch (parseError) {
                    await LogService.addLog(
                        'ERROR',
                        'Invalid analysis output',
                        req.user.userId,
                        { error: parseError.message, fileId, stdout }
                    );
                    res.status(500).json({
                        error: "Invalid response format",
                        raw_output: stdout
                    });
                }
            }
        );
    } catch (error) {
        await LogService.addLog(
            'ERROR',
            'Upload failed',
            req.user.userId,
            { error: error.message }
        );
        res.status(500).json({ 
            error: "Upload failed", 
            details: error.message 
        });
    }
});

// Route for rendering the analysis page
router.get('/', (req, res) => {
    res.render('admin/analysis', {
        title: 'Traffic Analysis',
        isAnalysis: true
    });
});

// Helper function for time filtering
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

router.get('/data', async (req, res) => {
    try {
        const timeRange = req.query.timeRange || '24h';
        
        // For 'all' option, directly query the entire collection
        if (timeRange === 'all') {
            // Get total count first
            const totalCount = await Traffic.countDocuments();
            console.log('Total documents in collection:', totalCount);

            // Enhanced aggregation for all data without timestamp grouping
            const allTraffic = await Traffic.aggregate([
                {
                    $group: {
                        _id: null,  // Single group for all records
                        count: { $sum: 1 },
                        normalTraffic: {
                            $sum: { $cond: [{ $eq: ["$Label", "BENIGN"] }, 1, 0] }
                        },
                        attacks: {
                            $sum: { $cond: [{ $eq: ["$Label", "ATTACK"] }, 1, 0] }
                        },
                        unknownTraffic: {
                            $sum: { $cond: [{ $eq: ["$Label", "UNKNOWN"] }, 1, 0] }
                        },
                        uniqueIPs: { $addToSet: "$Source IP" },
                        avgBytes: { $avg: "$Flow Bytes/s" },
                        maxBytes: { $max: "$Flow Bytes/s" },
                        avgDuration: { $avg: "$Flow Duration" },
                        totalPackets: { 
                            $sum: { 
                                $add: ["$Total Fwd Packets", "$Total Backward Packets"] 
                            } 
                        }
                    }
                }
            ]);

            // Transform the single group data for frontend compatibility
            const transformedTraffic = {
                labels: ['All Traffic'],
                values: [allTraffic[0].count],
                normalTraffic: [allTraffic[0].normalTraffic],
                attacks: [allTraffic[0].attacks],
                unknownTraffic: [allTraffic[0].unknownTraffic],
                uniqueIPs: [allTraffic[0].uniqueIPs],
                avgBytes: [allTraffic[0].avgBytes || 0],
                maxBytes: [allTraffic[0].maxBytes || 0],
                avgDuration: [allTraffic[0].avgDuration || 0],
                totalPackets: [allTraffic[0].totalPackets || 0]
            };

            // Enhanced attack type analysis
            const allAttackTypes = await Traffic.aggregate([
                {
                    $group: {
                        _id: {
                            label: "$Label",
                            attackType: "$Attack Type"
                        },
                        count: { $sum: 1 },
                        avgSeverity: { 
                            $avg: { 
                                $switch: {
                                    branches: [
                                        { case: { $eq: ["$Severity", "Critical"] }, then: 4 },
                                        { case: { $eq: ["$Severity", "High"] }, then: 3 },
                                        { case: { $eq: ["$Severity", "Medium"] }, then: 2 },
                                        { case: { $eq: ["$Severity", "Low"] }, then: 1 }
                                    ],
                                    default: 0
                                }
                            } 
                        },
                        hasCVE: { 
                            $sum: { 
                                $cond: [
                                    { $and: [
                                        { $ne: ["$CVE", null] },
                                        { $ne: ["$CVE", ""] }
                                    ]}, 
                                    1, 
                                    0
                                ] 
                            } 
                        }
                    }
                },
                {
                    $project: {
                        label: "$_id.label",
                        attackType: "$_id.attackType",
                        count: 1,
                        avgSeverity: 1,
                        hasCVE: 1,
                        threatScore: {
                            $multiply: [
                                "$count",
                                { $add: ["$avgSeverity", { $cond: [{ $gt: ["$hasCVE", 0] }, 2, 0] }] }
                            ]
                        }
                    }
                },
                { $sort: { threatScore: -1 } }
            ]);

            // Enhanced geo analysis
            const allGeoAnalysis = await Traffic.aggregate([
                {
                    $group: {
                        _id: {
                            country: "$Country",
                            city: "$City"
                        },
                        total: { $sum: 1 },
                        normalTraffic: {
                            $sum: { $cond: [{ $eq: ["$Label", "BENIGN"] }, 1, 0] }
                        },
                        attacks: {
                            $sum: { $cond: [{ $eq: ["$Label", "ATTACK"] }, 1, 0] }
                        },
                        unknownTraffic: {
                            $sum: { $cond: [{ $eq: ["$Label", "UNKNOWN"] }, 1, 0] }
                        },
                        uniqueSourceIPs: { $addToSet: "$Source IP" },
                        uniqueDestIPs: { $addToSet: "$Destination IP" },
                        attackTypes: { 
                            $addToSet: { 
                                $cond: [
                                    { $eq: ["$Label", "ATTACK"] }, 
                                    "$Attack Type", 
                                    null
                                ]
                            } 
                        }
                    }
                },
                {
                    $project: {
                        country: { $ifNull: ["$_id.country", "Unknown"] },
                        city: { $ifNull: ["$_id.city", "Unknown"] },
                        total: 1,
                        normalTraffic: 1,
                        attacks: 1,
                        unknownTraffic: 1,
                        uniqueSourceIPs: { $size: "$uniqueSourceIPs" },
                        uniqueDestIPs: { $size: "$uniqueDestIPs" },
                        threatLevel: { 
                            $divide: [
                                "$attacks", 
                                { $max: ["$total", 1] }
                            ]
                        }
                    }
                },
                { $sort: { threatLevel: -1 } }
            ]);

            // Enhanced threat analysis with CVE information
            const allTopThreats = await Traffic.aggregate([
                {
                    $match: { Label: { $ne: "BENIGN" } }
                },
                {
                    $group: {
                        _id: "$Source IP",
                        count: { $sum: 1 },
                        attackTypes: { $addToSet: "$Attack Type" },
                        attackCategories: { $addToSet: "$Attack Category" },
                        cves: { $addToSet: "$CVE" },
                        maxCVSS: { $max: "$CVSS" },
                        severities: { $addToSet: "$Severity" },
                        lastSeen: { $max: "$timestamp" },
                        uniqueDestPorts: { $addToSet: "$Destination Port" },
                        uniqueDestIPs: { $addToSet: "$Destination IP" },
                        countries: { $addToSet: "$Country" }
                    }
                },
                {
                    $project: {
                        ip: "$_id",
                        count: 1,
                        attackTypes: 1,
                        attackCategories: 1,
                        cves: 1,
                        maxCVSS: 1,
                        severities: 1,
                        lastSeen: 1,
                        uniqueDestPorts: { $size: "$uniqueDestPorts" },
                        uniqueDestIPs: { $size: "$uniqueDestIPs" },
                        countries: 1,
                        threatScore: {
                            $multiply: [
                                "$count",
                                { 
                                    $add: [
                                        { $size: "$attackTypes" },
                                        { $size: "$severities" },
                                        { $cond: [{ $gt: [{ $size: "$cves" }, 0] }, 3, 0] },
                                        { $ifNull: ["$maxCVSS", 0] }
                                    ]
                                }
                            ]
                        }
                    }
                },
                { $sort: { threatScore: -1 } },
                { $limit: 10 }
            ]);

            // Get CVE correlations
            const cveCorrelations = await Traffic.detectCVECorrelations(timeRange);

            return res.json({
                success: true,
                data: {
                    trafficOverview: {
                        labels: ['All Traffic'],
                        values: [allTraffic[0].count],
                        normalTraffic: [allTraffic[0].normalTraffic],
                        attackTraffic: [allTraffic[0].attacks],
                        unknownTraffic: [allTraffic[0].unknownTraffic],
                        uniqueIPs: [allTraffic[0].uniqueIPs],
                        avgBytes: [allTraffic[0].avgBytes || 0],
                        maxBytes: [allTraffic[0].maxBytes || 0]
                    },
                    attackTypes: {
                        labels: allAttackTypes.map(item => 
                            item.label === "BENIGN" ? "Normal Traffic" : 
                            item.label === "UNKNOWN" ? "Unknown Traffic" : 
                            item.attackType || "Unknown Attack"
                        ),
                        values: allAttackTypes.map(item => item.count),
                        severities: allAttackTypes.map(item => item.avgSeverity || 0),
                        hasCVE: allAttackTypes.map(item => item.hasCVE > 0),
                        threatScores: allAttackTypes.map(item => item.threatScore || 0)
                    },
                    geoDistribution: allGeoAnalysis.map(item => ({
                        country: item.country,
                        city: item.city,
                        total: item.total,
                        normalTraffic: item.normalTraffic,
                        attacks: item.attacks,
                        unknownTraffic: item.unknownTraffic,
                        uniqueSourceIPs: item.uniqueSourceIPs,
                        uniqueDestIPs: item.uniqueDestIPs,
                        threatLevel: Math.round(item.threatLevel * 100)
                    })),
                    topThreats: allTopThreats.map(item => ({
                        ip: item.ip,
                        count: item.count,
                        attackTypes: item.attackTypes.filter(t => t !== null),
                        attackCategories: item.attackCategories.filter(c => c !== null),
                        cves: item.cves.filter(cve => cve !== null && cve !== ""),
                        maxCVSS: item.maxCVSS || 0,
                        severities: item.severities,
                        lastSeen: item.lastSeen,
                        uniqueDestPorts: item.uniqueDestPorts,
                        uniqueDestIPs: item.uniqueDestIPs,
                        countries: item.countries.filter(c => c !== null),
                        threatScore: Math.round(item.threatScore)
                    })),
                    cveCorrelations: cveCorrelations.map(item => ({
                        cve: item._id || "Unknown",
                        count: item.count,
                        attackTypes: item.attackTypes.filter(t => t !== null),
                        severities: item.severities.filter(s => s !== null),
                        uniqueSourceCount: item.uniqueSourceIPs.length,
                        avgCVSS: item.avgCVSS || 0
                    }))
                },
                timeRange,
                timestamp: new Date()
            });
        }

        // Handle time-based queries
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
                        $sum: { $cond: [{ $eq: ["$Label", "UNKNOWN"] }, 1, 0] }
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
            details: error.message,
            stack: process.env.NODE_ENV === 'development' ? error.stack : undefined
        });
    }
});

// Enhanced threat details route with CVE information
router.get('/threat/:ip', async (req, res) => {
    try {
        const sourceIP = req.params.ip;
        console.log('Fetching details for IP:', sourceIP);

        const threatDetails = await Traffic.aggregate([
            {
                $match: {
                    'Source IP': sourceIP,
                    Label: { $ne: "BENIGN" }
                }
            },
            {
                $group: {
                    _id: {
                        attackType: "$Attack Type",
                        attackCategory: "$Attack Category"
                    },
                    count: { $sum: 1 },
                    ports: { $addToSet: "$Destination Port" },
                    protocols: { $addToSet: "$Protocol" },
                    firstSeen: { $min: "$timestamp" },
                    lastSeen: { $max: "$timestamp" },
                    totalBytes: { $sum: { $ifNull: ["$Flow Bytes/s", 0] } },
                    avgBytes: { $avg: { $ifNull: ["$Flow Bytes/s", 0] } },
                    avgDuration: { $avg: "$Flow Duration" },
                    cves: { $addToSet: "$CVE" },
                    maxCVSS: { $max: "$CVSS" },
                    uniqueDestinationIPs: { $addToSet: "$Destination IP" },
                    flags: {
                        fin: { $sum: "$FIN Flag Count" },
                        syn: { $sum: "$SYN Flag Count" },
                        rst: { $sum: "$RST Flag Count" },
                        psh: { $sum: "$PSH Flag Count" },
                        ack: { $sum: "$ACK Flag Count" },
                        urg: { $sum: "$URG Flag Count" }
                    },
                    packetStats: {
                        totalFwd: { $sum: "$Total Fwd Packets" },
                        totalBwd: { $sum: "$Total Backward Packets" },
                        bytesPerPkt: { 
                            $avg: { 
                                $cond: [
                                    { $gt: [{ $add: ["$Total Fwd Packets", "$Total Backward Packets"] }, 0] },
                                    { $divide: [
                                        { $add: ["$Total Length of Fwd Packets", "$Total Length of Bwd Packets"] },
                                        { $add: ["$Total Fwd Packets", "$Total Backward Packets"] }
                                    ]},
                                    0
                                ]
                            }
                        }
                    }
                }
            },
            {
                $project: {
                    attackType: "$_id.attackType",
                    attackCategory: "$_id.attackCategory",
                    count: 1,
                    ports: 1,
                    protocols: 1,
                    firstSeen: 1,
                    lastSeen: 1,
                    totalBytes: { $round: ["$totalBytes", 2] },
                    avgBytes: { $round: ["$avgBytes", 2] },
                    avgDuration: { $round: ["$avgDuration", 2] },
                    cves: { 
                        $filter: { 
                            input: "$cves", 
                            as: "cve", 
                            cond: { $and: [
                                { $ne: ["$$cve", null] },
                                { $ne: ["$$cve", ""] }
                            ]}
                        }
                    },
                    maxCVSS: 1,
                    uniqueDestCount: { $size: "$uniqueDestinationIPs" },
                    flags: 1,
                    packetStats: 1,
                    attackSignature: {
                        $concat: [
                            { $toString: { $size: "$ports" } }, 
                            ":",
                            { $toString: { $size: "$protocols" } },
                            ":",
                            { $toString: { $round: ["$avgDuration", 0] } },
                            ":",
                            { $toString: { $round: ["$packetStats.bytesPerPkt", 0] } }
                        ]
                    }
                }
            }
        ]);

        // Get related historical data
        const threatHistory = await Traffic.aggregate([
            {
                $match: {
                    'Source IP': sourceIP
                }
            },
            {
                $group: {
                    _id: {
                        $dateToString: { 
                            format: "%Y-%m-%d", 
                            date: "$timestamp"
                        }
                    },
                    count: { $sum: 1 },
                    attackCount: {
                        $sum: { $cond: [{ $ne: ["$Label", "BENIGN"] }, 1, 0] }
                    }
                }
            },
            { $sort: { "_id": 1 } }
        ]);

        console.log('Threat details found:', threatDetails);

        res.json({
            success: true,
            data: {
                ip: sourceIP,
                details: threatDetails,
                history: threatHistory.map(item => ({
                    date: item._id,
                    count: item.count,
                    attackCount: item.attackCount,
                    attackPercentage: Math.round((item.attackCount / item.count) * 100)
                }))
            }
        });

    } catch (error) {
        console.error('Error fetching threat details:', error);
        res.status(500).json({
            success: false,
            error: 'Internal server error',
            details: error.message
        });
    }
});

// Add a new endpoint for CVE detection
router.get('/cve', async (req, res) => {
    try {
        const timeRange = req.query.timeRange || '24h';
        const cveCorrelations = await Traffic.detectCVECorrelations(timeRange);
        
        res.json({
            success: true,
            data: cveCorrelations.map(item => ({
                cve: item._id || "Unknown",
                count: item.count,
                attackTypes: item.attackTypes.filter(t => t !== null),
                severities: item.severities.filter(s => s !== null),
                uniqueSourceCount: item.uniqueSourceIPs.length,
                avgCVSS: item.avgCVSS || 0,
                attackSignatures: item.attackSignatures.slice(0, 5) // Limit to first 5 for brevity
            }))
        });
    } catch (error) {
        console.error('Error fetching CVE correlations:', error);
        res.status(500).json({
            success: false,
            error: 'Internal server error',
            details: error.message
        });
    }
});

// Add an endpoint for zero-day detection
router.get('/zero-day', async (req, res) => {
    try {
        const timeRange = req.query.timeRange || '24h';
        const anomalousPatterns = await Traffic.analyzeAnomalousPatterns(timeRange);
        
        res.json({
            success: true,
            data: anomalousPatterns.map(item => ({
                destPort: item.destPort,
                protocol: item.protocol || "Unknown",
                totalCount: item.totalCount,
                attackCount: item.attackCount,
                attackRatio: Math.round(item.attackRatio * 100),
                uniqueIPCount: item.uniqueIPCount,
                avgPackets: Math.round(item.avgPackets),
                avgDuration: Math.round(item.avgDuration),
                attackTypes: item.attackTypes.filter(t => t !== null),
                anomalyScore: Math.round(item.anomalyScore * 100) / 100
            }))
        });
    } catch (error) {
        console.error('Error analyzing anomalous patterns:', error);
        res.status(500).json({
            success: false,
            error: 'Internal server error',
            details: error.message
        });
    }
});

// Sample data to insert into MongoDB
const sampleData = [
    {
        timestamp: new Date(),
        'Destination Port': 80,
        'Flow Duration': 1000,
        'Total Fwd Packets': 10,
        'Total Backward Packets': 5,
        'Total Length of Fwd Packets': 1000,
        'Total Length of Bwd Packets': 500,
        'Flow Bytes/s': 1500,
        'Flow Packets/s': 15,
        'Label': 'BENIGN'
    },
    {
        timestamp: new Date(),
        'Destination Port': 443,
        'Flow Duration': 2000,
        'Total Fwd Packets': 20,
        'Total Backward Packets': 10,
        'Total Length of Fwd Packets': 2000,
        'Total Length of Bwd Packets': 1000,
        'Flow Bytes/s': 3000,
        'Flow Packets/s': 30,
        'Label': 'ATTACK'
    }
    // Add more sample data as needed
];

// You can insert this data using MongoDB shell or Mongoose:
Traffic.insertMany(sampleData);

module.exports = router; 