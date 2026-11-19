/**
 * Engine E4 Routes (Protocol Fault Analysis Engine Interface)
 * - POST /api/e4/diagnose: Run diagnosis pipeline for a file
 * - GET  /api/e4/diagnoses/:fileId: Retrieve diagnoses for a file
 * - GET  /api/e4/rules: Retrieve active fault rules
 */

const express = require('express');
const router = express.Router();
const E4FaultController = require('../controllers/E4FaultController');

// Run fault diagnosis
router.post('/diagnose', E4FaultController.runDiagnosis);

// Retrieve diagnoses for a specific file
router.get('/diagnoses/:fileId', E4FaultController.getDiagnosesByFile);

// Retrieve active rules
router.get('/rules', E4FaultController.getRules);

module.exports = router;
