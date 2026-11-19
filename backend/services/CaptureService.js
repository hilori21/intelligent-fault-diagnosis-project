const { CaptureFileRepository } = require('../repositories');
const { ValidationException, NotFoundException } = require('../exceptions');

class CaptureService {
  /**
   * Invoked by E3 (Concurrent Log Processing Engine):
   * Registers a new capture file when queued for processing.
   */
  async registerCaptureFile(fileData) {
    if (!fileData.user_id || !fileData.file_name) {
      throw new ValidationException('user_id and file_name are required to register a capture file');
    }
    return CaptureFileRepository.insertCaptureFile({
      user_id: fileData.user_id,
      file_name: fileData.file_name,
      file_type: fileData.file_type || fileData.file_format || 'pcap',
      file_size: fileData.file_size || 0,
      processing_status: fileData.processing_status || 'PROCESSED'
    });
  }

  async getFile(file_id) {
    const file = await CaptureFileRepository.getCaptureFileById(file_id);
    if (!file) {
      throw new NotFoundException(`Capture file #${file_id} not found`);
    }
    return file;
  }

  async listFiles(userId = null, limit = 50, offset = 0) {
    return CaptureFileRepository.listCaptureFiles(userId, limit, offset);
  }

  async updateStatus(file_id, new_status) {
    const updated = await CaptureFileRepository.updateFileStatus(file_id, new_status);
    if (!updated) {
      throw new NotFoundException(`Capture file #${file_id} not found`);
    }
    return updated;
  }
}

module.exports = new CaptureService();
