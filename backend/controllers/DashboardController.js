const { DashboardService } = require('../services');

class DashboardController {
  async getSummary(req, res, next) {
    try {
      const summary = await DashboardService.getDashboardData();
      res.json({ success: true, data: summary });
    } catch (err) {
      next(err);
    }
  }
}

module.exports = new DashboardController();
