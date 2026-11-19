const mongoose = require('mongoose');

const dnsDetailSchema = new mongoose.Schema(
  {
    log_id: { type: Number, required: true, unique: true, index: true }, // PK and FK to LOG_RECORD.log_id
    transaction_id: { type: String },
    query_name: { type: String },
    query_type: { type: String },
    response_code: { type: String },
    answer_count: { type: Number, default: 0 },
    is_response: { type: Boolean, default: false },
    recursion_requested: { type: Boolean, default: false },
    frame_length: { type: Number },
    udp_length: { type: Number }
  },
  { collection: 'dns_details', versionKey: false }
);

// Virtual alias for detail_id
dnsDetailSchema.virtual('detail_id')
  .get(function() { return this.log_id; })
  .set(function(v) { this.log_id = v; });

module.exports = mongoose.model('DnsDetail', dnsDetailSchema);
