const mongoose = require('mongoose');

const trafficSchema = new mongoose.Schema({
    // Updated Basic Flow Information to match traffic collection
    "Timestamp": {          // previously "timestamp"
        type: Date,
        required: true,
        default: Date.now
    },
    "Source IP Address": {  // previously "Source IP"
        type: String,
        required: true
    },
    "Destination IP Address": {  // previously "Destination IP"
        type: String,
        required: true
    },
    "Source Port": {  // sample shows an empty string; using String
        type: String,
        default: ""
    },
    "Destination Port": { // sample shows an empty string; using String
        type: String,
        default: ""
    },
    "Protocol": {
        type: String,
        required: true
    },
    "Label": {
        type: String,
        required: true,
        enum: ["BENIGN", "ATTACK", "UNKNOWN", null]
    },
    "attack_cat": {
        type: String,
        default: ""
    },
    "Source MAC": {
        type: String,
        default: ""
    },
    "Destination MAC": {
        type: String,
        default: ""
    },
    "Fwd Packet Length Max": Number,
    "Fwd Packet Length Min": Number,
    "Fwd Packet Length Mean": Number,
    "Fwd Packet Length Std": Number,
    "Bwd Packet Length Max": Number,
    "Bwd Packet Length Min": Number,
    "Bwd Packet Length Mean": Number,
    "Bwd Packet Length Std": Number,
    "Flow Bytes/s": Number,
    "Flow Packets/s": Number,
    "raw_alert": String
}, {
    timestamps: true,
    collection: 'traffic',
    strict: false 
});

// Add the getTimeFilter as a static method
trafficSchema.statics.getTimeFilter = function(timeRange) {
    const now = new Date();
    let since = new Date();

    switch(timeRange) {
        case '1h':
            since.setHours(now.getHours() - 1);
            break;
        case '6h':
            since.setHours(now.getHours() - 6);
            break;
        case '12h':
            since.setHours(now.getHours() - 12);
            break;
        case '24h':
            since.setHours(now.getHours() - 24);
            break;
        case '7d':
            since.setDate(now.getDate() - 7);
            break;
        case '30d':
            since.setDate(now.getDate() - 30);
            break;
        case 'all':
            since = new Date(0); // Beginning of time
            break;
        default:
            since.setHours(now.getHours() - 24);
    }

    return {
        "Timestamp": {
            $gte: since,
            $lte: now
        }
    };
};

// Enhanced analytics methods
trafficSchema.statics.getTrafficOverview = async function(timeRange = '24h') {
    const timeFilter = this.getTimeFilter(timeRange);
    return await this.aggregate([
        { $match: timeFilter },
        {
            $group: {
                _id: {
                    $dateToString: { 
                        format: "%Y-%m-%d %H:00", 
                        date: "$Timestamp"
                    }
                },
                totalTraffic: { $sum: 1 },
                normalTraffic: {
                    $sum: { $cond: [{ $eq: ["$Label", "BENIGN"] }, 1, 0] }
                },
                attackTraffic: {
                    $sum: { $cond: [{ $eq: ["$Label", "ATTACK"] }, 1, 0] }
                },
                unknownTraffic: {
                    $sum: { $cond: [{ $eq: ["$Label", "UNKNOWN"] }, 1, 0] }
                },
                uniqueIPs: { $addToSet: "$Source IP Address" },
                avgBytes: { $avg: "$Flow Bytes/s" },
                maxBytes: { $max: "$Flow Bytes/s" },
                avgDuration: { $avg: "$Flow Duration" },
                attackCategories: {
                    $addToSet: {
                        $cond: [{ $ne: ["$Label", "BENIGN"] }, "$attack_cat", null]
                    }
                }
            }
        },
        { $sort: { _id: 1 } }
    ]);
};

trafficSchema.statics.getAttackAnalysis = async function(timeRange = '24h') {
    const timeFilter = this.getTimeFilter(timeRange);
    return await this.aggregate([
        { $match: timeFilter },
        {
            $group: {
                _id: {
                    attackType: "$attack_cat",
                    severity: "$Severity",
                    attackCategory: "$Attack Category"
                },
                count: { $sum: 1 },
                uniqueSourceIPs: { $addToSet: "$Source IP Address" },
                uniqueDestPorts: { $addToSet: "$Destination Port" },
                avgDuration: { $avg: "$Flow Duration" },
                totalBytes: { $sum: "$Flow Bytes/s" },
                cveIds: { $addToSet: "$CVE" },
                maxCVSS: { $max: "$CVSS" },
                mitreTechniques: { $addToSet: "$Mitre Technique" },
                mitreTactics: { $addToSet: "$Mitre Tactic" }
            }
        },
        {
            $group: {
                _id: "$_id.attackType",
                attackCategory: { $first: "$_id.attackCategory" },
                severityDistribution: {
                    $push: {
                        severity: "$_id.severity",
                        count: "$count",
                        uniqueIPs: { $size: "$uniqueSourceIPs" },
                        uniquePorts: { $size: "$uniqueDestPorts" }
                    }
                },
                cveCount: { 
                    $sum: { 
                        $cond: [
                            { $and: [
                                { $ne: ["$cveIds", []] },
                                { $ne: ["$cveIds", [null]] }
                            ]}, 
                            1, 
                            0
                        ] 
                    }
                },
                uniqueCVEs: { 
                    $push: {
                        $cond: [
                            { $and: [
                                { $ne: ["$cveIds", []] },
                                { $ne: ["$cveIds", [null]] }
                            ]},
                            "$cveIds",
                            []
                        ]
                    }
                },
                maxCVSS: { $max: "$maxCVSS" },
                uniqueMitreTechniques: { 
                    $addToSet: {
                        $cond: [
                            { $ne: ["$mitreTechniques", [null]] },
                            "$mitreTechniques",
                            []
                        ]
                    }
                },
                totalAttacks: { $sum: "$count" }
            }
        }
    ]);
};

trafficSchema.statics.getGeoAnalysis = async function(timeRange = '24h') {
    const timeFilter = this.getTimeFilter(timeRange);
    return await this.aggregate([
        { $match: timeFilter },
        {
            $group: {
                _id: {
                    country: "$Country",
                    city: "$City",
                    isp: "$ISP"
                },
                totalTraffic: { $sum: 1 },
                attackTraffic: {
                    $sum: { $cond: [{ $ne: ["$Label", "BENIGN"] }, 1, 0] }
                },
                uniqueIPs: { $addToSet: "$Source IP Address" },
                attackTypes: { $addToSet: "$attack_cat" }
            }
        },
        {
            $project: {
                location: "$_id",
                metrics: {
                    total: "$totalTraffic",
                    attacks: "$attackTraffic",
                    uniqueIPs: { $size: "$uniqueIPs" },
                    attackTypes: { $size: "$attackTypes" },
                    threatScore: {
                        $multiply: [
                            { $divide: ["$attackTraffic", "$totalTraffic"] },
                            100
                        ]
                    }
                }
            }
        },
        { $sort: { "metrics.threatScore": -1 } }
    ]);
};

trafficSchema.statics.getTopThreats = async function(timeRange = '24h') {
    const timeFilter = this.getTimeFilter(timeRange);
    return await this.aggregate([
        { $match: { 
            ...timeFilter,
            Label: { $ne: "BENIGN" }
        }},
        {
            $group: {
                _id: "$Source IP Address",
                attackCount: { $sum: 1 },
                uniquePorts: { $addToSet: "$Destination Port" },
                attackTypes: { $addToSet: "$attack_cat" },
                countries: { $addToSet: "$Country" },
                lastSeen: { $max: "$Timestamp" },
                avgBytes: { $avg: "$Flow Bytes/s" },
                totalBytes: { $sum: "$Flow Bytes/s" }
            }
        },
        {
            $project: {
                ip: "$_id",
                metrics: {
                    attacks: "$attackCount",
                    uniquePorts: { $size: "$uniquePorts" },
                    attackTypes: { $size: "$attackTypes" },
                    countries: "$countries",
                    lastSeen: "$lastSeen",
                    avgBytes: "$avgBytes",
                    totalBytes: "$totalBytes",
                    threatScore: {
                        $multiply: [
                            { $add: [
                                { $multiply: ["$attackCount", 0.4] },
                                { $multiply: [{ $size: "$uniquePorts" }, 0.3] },
                                { $multiply: [{ $size: "$attackTypes" }, 0.3] }
                            ]},
                            10
                        ]
                    }
                }
            }
        },
        { $sort: { "metrics.threatScore": -1 } },
        { $limit: 10 }
    ]);
};

// Add method to detect CVEs based on traffic patterns
trafficSchema.statics.detectCVECorrelations = async function(timeRange = '24h') {
    const timeFilter = this.getTimeFilter(timeRange);
    return await this.aggregate([
        { $match: { ...timeFilter, Label: "ATTACK" } },
        {
            $group: {
                _id: "$CVE",
                count: { $sum: 1 },
                attackTypes: { $addToSet: "$attack_cat" },
                severities: { $addToSet: "$Severity" },
                uniqueSourceIPs: { $addToSet: "$Source IP Address" },
                uniqueDestIPs: { $addToSet: "$Destination IP Address" },
                avgCVSS: { $avg: "$CVSS" },
                maxCVSS: { $max: "$CVSS" },
                // Calculate weighted threat score based on CVSS
                threatImpact: {
                    $sum: {
                        $cond: [
                            { $gt: ["$CVSS", 0] },
                            {
                                $switch: {
                                    branches: [
                                        { case: { $gte: ["$CVSS", 9.0] }, then: { $multiply: ["$CVSS", 2.0] } }, // Critical CVEs
                                        { case: { $gte: ["$CVSS", 7.0] }, then: { $multiply: ["$CVSS", 1.5] } }, // High CVEs
                                        { case: { $gte: ["$CVSS", 4.0] }, then: "$CVSS" } // Medium CVEs
                                    ],
                                    default: { $multiply: ["$CVSS", 0.5] } // Low CVEs
                                }
                            },
                            1.0 // Default score for no CVSS
                        ]
                    }
                },
                attackSignatures: {
                    $push: {
                        sourceIP: "$Source IP Address",
                        destIP: "$Destination IP Address",
                        destPort: "$Destination Port",
                        protocol: "$Protocol",
                        attackType: "$attack_cat",
                        flowDuration: "$Flow Duration",
                        packetsForward: "$Total Fwd Packets",
                        packetsBackward: "$Total Backward Packets",
                        cvss: "$CVSS"
                    }
                }
            }
        },
        { 
            $match: { 
                _id: { $ne: null } 
            } 
        },
        {
            $addFields: {
                normalizedThreatScore: {
                    $multiply: [
                        { $divide: ["$threatImpact", { $max: [1, "$count"] }] },
                        { $sqrt: { $size: "$uniqueSourceIPs" } } // Scale with sqrt of unique sources
                    ]
                }
            }
        },
        { $sort: { normalizedThreatScore: -1, count: -1 } }
    ]);
};

// Method to analyze potential zero-day threats
trafficSchema.statics.analyzeAnomalousPatterns = async function(timeRange = '24h') {
    const timeFilter = this.getTimeFilter(timeRange);
    return await this.aggregate([
        { $match: timeFilter },
        {
            $group: {
                _id: {
                    destPort: "$Destination Port",
                    protocol: "$Protocol"
                },
                totalCount: { $sum: 1 },
                attackCount: { $sum: { $cond: [{ $eq: ["$Label", "ATTACK"] }, 1, 0] } },
                uniqueSourceIPs: { $addToSet: "$Source IP Address" },
                avgPackets: { $avg: "$Total Fwd Packets" },
                avgDuration: { $avg: "$Flow Duration" },
                attackTypes: { $addToSet: "$attack_cat" }
            }
        },
        {
            $project: {
                destPort: "$_id.destPort",
                protocol: "$_id.protocol",
                totalCount: 1,
                attackCount: 1,
                attackRatio: { $divide: ["$attackCount", "$totalCount"] },
                uniqueIPCount: { $size: "$uniqueSourceIPs" },
                avgPackets: 1,
                avgDuration: 1,
                attackTypes: 1,
                anomalyScore: {
                    $multiply: [
                        { $divide: ["$attackCount", { $max: ["$totalCount", 1] }] },
                        { $ln: { $max: [{ $size: "$uniqueSourceIPs" }, 1] } }
                    ]
                }
            }
        },
        { $sort: { anomalyScore: -1 } },
        { $limit: 20 }
    ]);
};

const Traffic = mongoose.model('Traffic', trafficSchema);
module.exports = Traffic;