const express = require('express');
const router = express.Router();
const DashboardController = require('../controllers/DashboardController');

router.get('/summary', DashboardController.getSummary);
router.get('/stats', DashboardController.getSummary);

module.exports = router;
