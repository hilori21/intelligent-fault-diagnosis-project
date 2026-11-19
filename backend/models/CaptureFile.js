const mongoose = require('mongoose');

const captureFileSchema = new mongoose.Schema(
  {
    file_id: { type: Number, required: true, unique: true, index: true },
    user_id: { type: Number, required: true, index: true },
    file_name: { type: String, required: true },
    file_type: { type: String, required: true, default: 'pcap' },
    file_size: { type: Number, default: 0 },
    upload_time: { type: Date, default: Date.now, index: true },
    processing_status: { type: String, default: 'PROCESSED', index: true }
  },
  { collection: 'capture_files', versionKey: false }
);

module.exports = mongoose.model('CaptureFile', captureFileSchema);
