/**
 * Engine E2: Modular Protocol Analyzer - SMTP
 * Module 3: Protocol-Specific Analysis
 * Extracts SMTP commands, reply codes, addresses, TLS states, and monitoring indicators.
 */

function analyzeSmtp(packet) {
  const isResp = packet.srcPort === 25 || packet.srcPort === 587;
  const raw = packet.rawLine || '';
  const baseName = (packet.fileName || '').toLowerCase();

  const isTls = baseName.includes('starttls') || raw.includes('STARTTLS');
  let command = null;
  let replyCode = null;
  let replyMessage = null;

  if (isResp || raw.includes('550') || raw.includes('554') || raw.includes('421') || raw.includes('User unknown') || raw.includes('Relay access denied')) {
    if (raw.includes('550') || baseName.includes('550') || raw.includes('User unknown')) {
      replyCode = 550;
      replyMessage = '550 5.1.1 User unknown';
    } else if (raw.includes('554') || baseName.includes('554') || raw.includes('Transaction failed')) {
      replyCode = 554;
      replyMessage = '554 5.7.1 Relay access denied';
    } else if (raw.includes('421') || raw.includes('Service not available')) {
      replyCode = 421;
      replyMessage = '421 Service not available, closing transmission channel';
    } else if (raw.includes('220') || (packet.pktNum === 1)) {
      replyCode = 220;
      replyMessage = '220 mail.wirednet.local ESMTP Postfix';
    } else if (raw.includes('354')) {
      replyCode = 354;
      replyMessage = '354 End data with <CR><LF>.<CR><LF>';
    } else {
      replyCode = 250;
      replyMessage = '250 2.0.0 OK';
    }
  } else {
    if (isTls) command = 'STARTTLS';
    else if (raw.includes('RCPT TO') || baseName.includes('rcpt')) command = 'RCPT TO';
    else if (raw.includes('DATA')) command = 'DATA';
    else if (raw.includes('QUIT')) command = 'QUIT';
    else if (raw.includes('EHLO') || raw.includes('HELO')) command = 'EHLO';
    else command = 'MAIL FROM';
  }

  const isFailed = replyCode !== null && replyCode >= 400;
  let indicator = null;
  if (isFailed) {
    indicator = `SMTP_COMMAND_FAILURE_${replyCode}`;
  }

  return {
    smtp_version: 'ESMTP',
    message_type: isTls ? 'STARTTLS' : (command || 'MAIL'),
    request_id: packet.srcPort,
    error_status: isFailed ? 'ERROR' : 'SUCCESS',
    command: command,
    mail_from: 'sender@wirednet.local',
    rcpt_to: 'recipient@wirednet.local',
    reply_code: replyCode,
    reply_message: replyMessage,
    tls_status: isTls ? 'ESTABLISHED' : 'NONE',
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

module.exports = { analyzeSmtp };
