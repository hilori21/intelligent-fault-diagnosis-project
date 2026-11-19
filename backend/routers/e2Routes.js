/**
 * Engine E2 Routes: Protocol Monitoring Engine Interface
 * Endpoint 4: E3 -> E2 Forward scheduled task
 * Endpoint 9: E5 -> E2 Protocols and status
 */

const express = require('express');
const router = express.Router();
const E2Controller = require('../controllers/E2Controller');

// Forward scheduled task from E3 worker (Endpoint 4)
router.post('/process', E2Controller.processFile);

// Direct packets analysis
router.post('/analyze', E2Controller.analyzePackets);

// Supported protocols query (Endpoint 9)
router.get('/protocols', E2Controller.getProtocols);

// Monitoring status
router.get('/status/:fileId', E2Controller.getStatus);

module.exports = router;
