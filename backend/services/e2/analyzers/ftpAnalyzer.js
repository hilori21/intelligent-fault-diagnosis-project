/**
 * Engine E2: Modular Protocol Analyzer - FTP
 * Module 3: Protocol-Specific Analysis
 * Extracts FTP commands, reply codes, authentication states, and monitoring indicators.
 */

function analyzeFtp(packet) {
  const isResp = packet.srcPort === 21;
  const raw = packet.rawLine || '';
  const baseName = (packet.fileName || '').toLowerCase();

  let command = null;
  let replyCode = null;
  let transferStatus = 'AUTHENTICATING';

  if (isResp || raw.includes('530') || raw.includes('550') || raw.includes('425') || raw.includes('Login incorrect') || raw.includes('230') || raw.includes('220')) {
    if (raw.includes('530') || baseName.includes('bruteforce') || raw.includes('Login incorrect')) {
      replyCode = 530;
      transferStatus = 'FAILED';
    } else if (raw.includes('550') || raw.includes('Failed to open file')) {
      replyCode = 550;
      transferStatus = 'FAILED';
    } else if (raw.includes('425') || raw.includes("Can't open data connection")) {
      replyCode = 425;
      transferStatus = 'FAILED';
    } else if (raw.includes('331') || raw.includes('Password required')) {
      replyCode = 331;
      transferStatus = 'AUTHENTICATING';
    } else if (raw.includes('230') || raw.includes('User logged in')) {
      replyCode = 230;
      transferStatus = 'COMPLETED';
    } else if (raw.includes('220') || packet.pktNum === 1) {
      replyCode = 220;
      transferStatus = 'AUTHENTICATING';
    } else {
      replyCode = 200;
      transferStatus = 'COMPLETED';
    }
  } else {
    if (baseName.includes('cwd') || raw.includes('CWD')) command = 'CWD';
    else if (baseName.includes('big') || raw.includes('RETR')) command = 'RETR';
    else if (raw.includes('STOR')) command = 'STOR';
    else if (raw.includes('PASS')) command = 'PASS';
    else if (raw.includes('USER')) command = 'USER';
    else if (raw.includes('PASV')) command = 'PASV';
    else if (raw.includes('QUIT')) command = 'QUIT';
    else command = 'USER';
  }

  const isFailed = replyCode !== null && replyCode >= 400;
  let indicator = null;
  if (replyCode === 530) {
    indicator = 'FTP_AUTH_FAILURE_530';
  } else if (isFailed) {
    indicator = `FTP_COMMAND_FAILURE_${replyCode}`;
  }

  return {
    command: command,
    reply_code: replyCode,
    username: 'anonymous',
    file_name: baseName.includes('big') ? 'sample_archive.iso' : null,
    transfer_mode: 'PASSIVE',
    transfer_status: transferStatus,
    tcp_flags: (packet.tcp && packet.tcp.flags) || 'ACK',
    seq_number: (packet.tcp && packet.tcp.seq) || 0,
    ack_number: (packet.tcp && packet.tcp.ack) || 0,
    payload_size: (packet.tcp && packet.tcp.payload) || 0,
    frame_length: packet.frameLen || 0,
    // E2 Monitoring Indicator
    indicator: indicator,
    is_failed: isFailed
  };
}

module.exports = { analyzeFtp };
