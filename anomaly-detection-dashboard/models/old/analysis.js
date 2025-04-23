const mongoose = require('mongoose');

const trafficSchema = new mongoose.Schema({
    // Basic Flow Information
    timestamp: {
        type: Date,
        required: true,
        default: Date.now
    },
    'Destination Port': {
        type: Number,
        required: true
    },
    'Source Port': Number,
    'Source IP': String,
    'Destination IP': String,
    'Protocol': String,
    'Flow Duration': {
        type: Number,
        required: true
    },
    
    // Packet Counts
    'Total Fwd Packets': {
        type: Number,
        required: true
    },
    'Total Backward Packets': {
        type: Number,
        required: true
    },
    
    // Packet Lengths
    'Total Length of Fwd Packets': Number,
    'Total Length of Bwd Packets': Number,
    'Packet Length Mean': Number,
    'Max Packet Length': Number,
    'Min Packet Length': Number,
    
    // Flow Rates
    'Flow Bytes/s': Number,
    'Flow Packets/s': Number,
    
    // Flow Inter-Arrival Times
    'Flow IAT Mean': Number,
    'Flow IAT Std': Number,
    'Flow IAT Max': Number,
    'Flow IAT Min': Number,
    
    // Flow IATs
    'Fwd IAT Mean': Number,
    'Bwd IAT Mean': Number,
    
    // Active and Idle Times
    'Active Mean': Number,
    'Idle Mean': Number,
    
    // Flags
    'FIN Flag Count': Number,
    'SYN Flag Count': Number,
    'RST Flag Count': Number,
    'PSH Flag Count': Number,
    'ACK Flag Count': Number,
    'URG Flag Count': Number,
    
    // Classification
    'Label': {
        type: String,
        required: true,
        enum: ['BENIGN', 'ATTACK', 'UNKNOWN']
    },
    'Attack Type': {
        type: String,
        enum: ['DoS', 'DDoS', 'Reconnaissance', 'Backdoor', 'Exploit', 'Fuzzers', 
               'Analysis', 'Generic', 'Shellcode', 'Worms', 'BruteForce', 'SQLi', 
               'XSS', 'MITM', 'Privilege Escalation', 'Botnet', 'Ransomware', 'Unknown']
    },
    'Attack Category': {
        type: String,
        enum: ['Network', 'Web', 'Application', 'System', 'Unknown']
    },
    'Severity': {
        type: String,
        enum: ['Low', 'Medium', 'High', 'Critical']
    },
    'CVE': {
        type: String,
        default: null
    },
    'CVSS': {
        type: Number,
        min: 0,
        max: 10,
        default: null
    },
    'Country': String,
    'City': String,
    'ISP': String,
    'Mitre Technique': String,
    'Mitre Tactic': String
}, {
    timestamps: true,
    collection: 'traffic', // Explicitly use the 'traffic' collection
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
        timestamp: {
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
                        date: "$timestamp"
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
                uniqueIPs: { $addToSet: "$Source IP" },
                avgBytes: { $avg: "$Flow Bytes/s" },
                maxBytes: { $max: "$Flow Bytes/s" },
                avgDuration: { $avg: "$Flow Duration" },
                attackCategories: {
                    $addToSet: {
                        $cond: [{ $ne: ["$Label", "BENIGN"] }, "$Attack Type", null]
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
                    attackType: "$Attack Type",
                    severity: "$Severity",
                    attackCategory: "$Attack Category"
                },
                count: { $sum: 1 },
                uniqueSourceIPs: { $addToSet: "$Source IP" },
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
                uniqueIPs: { $addToSet: "$Source IP" },
                attackTypes: { $addToSet: "$Attack Type" }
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
                _id: "$Source IP",
                attackCount: { $sum: 1 },
                uniquePorts: { $addToSet: "$Destination Port" },
                attackTypes: { $addToSet: "$Attack Type" },
                countries: { $addToSet: "$Country" },
                lastSeen: { $max: "$timestamp" },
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
                attackTypes: { $addToSet: "$Attack Type" },
                severities: { $addToSet: "$Severity" },
                uniqueSourceIPs: { $addToSet: "$Source IP" },
                avgCVSS: { $avg: "$CVSS" },
                attackSignatures: {
                    $push: {
                        sourceIP: "$Source IP",
                        destIP: "$Destination IP",
                        destPort: "$Destination Port",
                        protocol: "$Protocol",
                        attackType: "$Attack Type",
                        flowDuration: "$Flow Duration",
                        packetsForward: "$Total Fwd Packets",
                        packetsBackward: "$Total Backward Packets"
                    }
                }
            }
        },
        { 
            $match: { 
                _id: { $ne: null } 
            } 
        },
        { $sort: { count: -1 } }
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
                uniqueSourceIPs: { $addToSet: "$Source IP" },
                avgPackets: { $avg: "$Total Fwd Packets" },
                avgDuration: { $avg: "$Flow Duration" },
                attackTypes: { $addToSet: "$Attack Type" }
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