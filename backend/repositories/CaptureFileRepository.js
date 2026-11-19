const BaseRepository = require('./BaseRepository');
const { CaptureFile, getNextSequence } = require('../models');

class CaptureFileRepository extends BaseRepository {
  constructor() {
    super(CaptureFile);
  }

  /**
   * Operation 1: Insert uploaded file information.
   */
  async insertCaptureFile(fileData) {
    const file_id = await getNextSequence('file_id');
    const doc = new CaptureFile({
      file_id,
      user_id: fileData.user_id,
      file_name: fileData.file_name,
      file_type: fileData.file_type || fileData.file_format || 'pcap',
      file_size: fileData.file_size || 0,
      upload_time: fileData.upload_time || new Date(),
      processing_status: fileData.processing_status || 'PROCESSED'
    });
    await doc.save();
    return doc.toObject();
  }

  /**
   * Operation 2: Retrieve uploaded file information.
   */
  async getCaptureFileById(file_id) {
    return this.findOne({ file_id });
  }

  async listCaptureFiles(userId = null, limit = 50, offset = 0) {
    const query = userId !== null ? { user_id: userId } : {};
    return this.find(query, { upload_time: -1 }, offset, limit);
  }

  async updateFileStatus(file_id, new_status) {
    return this.update({ file_id }, { $set: { processing_status: new_status } });
  }
}

module.exports = new CaptureFileRepository();
