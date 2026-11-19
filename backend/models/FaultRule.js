const mongoose = require('mongoose');

const faultRuleSchema = new mongoose.Schema(
  {
    rule_id: { type: Number, required: true, unique: true, index: true },
    protocol_id: { type: Number, required: true, index: true },
    rule_name: { type: String, required: true },
    condition: { type: String, required: true },
    description: { type: String, default: '' },
    priority: { type: String, default: 'MEDIUM', index: true }
  },
  { collection: 'fault_rules', versionKey: false }
);

// Virtual aliases for compatibility with alert_name, trigger_condition, indication
faultRuleSchema.virtual('alert_name')
  .get(function() { return this.rule_name; })
  .set(function(v) { this.rule_name = v; });

faultRuleSchema.virtual('trigger_condition')
  .get(function() { return this.condition; })
  .set(function(v) { this.condition = v; });

faultRuleSchema.virtual('indication')
  .get(function() { return this.description; })
  .set(function(v) { this.description = v; });

module.exports = mongoose.model('FaultRule', faultRuleSchema);
