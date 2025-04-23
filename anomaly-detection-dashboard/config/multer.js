const multer = require('multer');
const path = require('path');
require('dotenv').config();

// Local file storage configuration (temporary)
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, path.join(__dirname, '../temp_uploads')); // Temporary uploads directory
  },
  filename: (req, file, cb) => {
    cb(null, `${Date.now()}-${file.originalname}`);
  }
});

// File filter configuration
const fileFilter = (req, file, cb) => {
  // Allow CSV and PCAP files
  if (
    file.mimetype === 'text/csv' || 
    file.mimetype === 'application/vnd.tcpdump.pcap' || 
    file.mimetype === 'application/octet-stream' ||
    file.originalname.endsWith('.pcap') ||
    file.originalname.endsWith('.csv')
  ) {
    cb(null, true);
  } else {
    cb(new Error('Only CSV and PCAP files are allowed'), false);
  }
};

const upload = multer({
  storage: storage,
  fileFilter: fileFilter,
  limits: {
    fileSize: 500 * 1024 * 1024 // 500MB limit
  }
});

module.exports = upload; 