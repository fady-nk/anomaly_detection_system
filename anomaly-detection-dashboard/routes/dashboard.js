const express = require('express');
const router = express.Router();
const { authMiddleware } = require('../middleware/auth');
const Traffic = require('../models/analysis');
const geoip = require('geoip-lite');
const Alert = require('../models/alerts');


// Fetch data for the dashboard
router.get('/', authMiddleware, async (req, res) => {
    try {
        // Fetch the latest data saved based on the timestamp
        const latestData = await Traffic.findOne().sort({ timestamp: -1 });

        // If no data exists, handle accordingly
        if (!latestData) {
            console.log("No data found in the database.");
            return res.render('admin/dashboard', {
                title: 'Admin Dashboard',
                user: req.session.user,
                isDashboard: true,
                totalEvents: 0,
                totalGigabytes: 0,
                severeEvents: '[]',
                severeEventsByIP: '[]',
                openCases: '[]',
                casesOverTime: '[]',
                geoData: '[]',
                mostUsedServices: '[]',
                trafficScore: '[]',
                alerts: '[]'
            });
        }


        // Fetch total events
        const totalEvents = await Traffic.aggregate([
            { $group: { _id: null, total: { $sum: 1 } } }
        ]);

        // Fetch total gigabytes
        const totalGigabytesData = await Traffic.aggregate([
            { $group: { _id: null, totalBytes: { $sum: "$Flow Bytes/s" } } }
        ]);
        const totalGigabytes = totalGigabytesData.length > 0 ? (totalGigabytesData[0].totalBytes / (1024 * 1024 * 1024)).toFixed(2) : 0;

        // Fix severe events query
        const severeEvents = await Traffic.aggregate([
            { $match: { Label: { $ne: "BENIGN" } } },
            { $group: { _id: "$Label", count: { $sum: 1 } } },
            { $sort: { count: -1 } }
        ]);

        // Fix severe events by IP query
        const severeEventsByIP = await Traffic.aggregate([
            { $match: { Label: { $ne: "BENIGN" }, "Source IP Address": { $exists: true, $ne: null } } },
            { $group: { _id: "$Source IP Address", count: { $sum: 1 } } },
            { $sort: { count: -1 } },
            { $limit: 10 }
        ]);

        // Fix cases over time query: update $toDate field from "$Timestamp" to "$timestamp"
        const casesOverTime = await Traffic.aggregate([
            { 
                $match: { 
                    Label: { $ne: "BENIGN" } 
                } 
            },
            { 
                $group: { 
                    _id: { 
                        type: "$Label",
                        date: { 
                            $dateToString: { 
                                format: "%Y-%m-%d", 
                                date: { $toDate: "$Timestamp" }
                            } 
                        } 
                    },
                    count: { $sum: 1 }
                } 
            },
            { 
                $sort: { 
                    "_id.date": 1 
                } 
            }
        ]);

        // Aggregate traffic by "Source IP Address"
        // Use $trim and $toLower on "$ Label" (with a leading space)
        // to normalize the value before comparison.
        const trafficData = await Traffic.aggregate([
            {
                $group: {
                    _id: {
                        ip: "$Source IP Address",
                        type: {
                            $cond: [
                                { 
                                  $in: [
                                    { $toLower: { $trim: { input: "$ Label" } } },
                                    ["benign", "begain"]
                                  ] 
                                },
                                "normal",
                                {
                                  $cond: [
                                    { $or: [
                                        { $eq: [ { $trim: { input: "$ Label" } }, "" ] },
                                        { $eq: [ "$ Label", null ] }
                                      ] 
                                    },
                                    "unknown",
                                    "attack"
                                  ]
                                }
                            ]
                        }
                    },
                    count: { $sum: 1 }
                }
            }
        ]);

        //console.log("Aggregated trafficData:", trafficData);

        // Enrich each record with a geoip lookup.
        // If geoip.lookup returns null, assign default coordinates.
        const geoData = trafficData.map(item => {
            const ip = item._id.ip;
            let geo = geoip.lookup(ip);
            
            // Default coordinates
            let coordinates = [20, 0];
            let country = "Unknown";
            
            if (geo && Array.isArray(geo.ll) && geo.ll.length === 2) {
                const lat = Number(geo.ll[0]) || 0;
                const lng = Number(geo.ll[1]) || 0;
                
                // Validate coordinate ranges
                coordinates = [
                    Math.min(Math.max(lat, -90), 90),  // Clamp between -90 and 90
                    Math.min(Math.max(lng, -180), 180) // Clamp between -180 and 180
                ];
                country = geo.country || "Unknown";
            }

            return {
                "Source IP Address": ip,
                "Label": item._id.type === "normal" ? "BENIGN" : "MALICIOUS",
                count: item.count,
                coordinates: coordinates,
                country: country,
                type: item._id.type
            };
        });
        // No filtering here since we always assign a coordinate.

        //console.log("Final geoData:", geoData);

        // Fix most used services query using Protocol instead of Service
        const mostUsedServices = await Traffic.aggregate([
            { $match: { Protocol: { $exists: true, $ne: null } } },
            { $group: { _id: "$Protocol", count: { $sum: 1 } } },
            { $sort: { count: -1 } },
        ]);

        // Replace the traffic score aggregation with countDocuments for reliable counts:
        const normalCount = await Traffic.countDocuments({ Label: "NORMAL" });
        const attackCount = await Traffic.countDocuments({ Label: "ATTACK" });
        const trafficScore = [
           { _id: "normal", count: normalCount },
           { _id: "attack", count: attackCount }
        ];

        // Replace the alerts aggregation with a simple find query:
        const alerts = await Alert.find()
            .sort({ timestamp: -1 })  // adjust field name if needed (e.g. createdAt)
            .limit(10)
            .exec();


        console.log("mostUsedServices:", mostUsedServices);


        // Render dashboard with all data
        res.render('admin/dashboard', {
            title: 'Admin Dashboard',
            user: req.session.user,
            isDashboard: true,
            totalEvents: totalEvents[0]?.total || 0,
            totalGigabytes: totalGigabytes,
            severeEvents: JSON.stringify(severeEvents),
            severeEventsByIP: JSON.stringify(severeEventsByIP),
            openCases: JSON.stringify(severeEvents), // using severeEvents for openCases
            casesOverTime: JSON.stringify(casesOverTime),
            geoData: JSON.stringify(geoData),
            mostUsedServices: JSON.stringify(mostUsedServices),
            trafficScore: JSON.stringify(trafficScore),
            alerts: alerts,                     // Pass raw alerts array for table iteration
            alertsData: JSON.stringify(alerts)   // Pass stringified alerts for client script hidden input
        });

    } catch (error) {
        console.error('Error:', error);
        res.status(500).send('Server Error');
    }
});



module.exports = router;