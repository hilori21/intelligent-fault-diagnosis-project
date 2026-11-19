/**
 * Engine E4: Algorithm F - If-Else / Decision Tree Classification
 * Deterministic multi-tier classification logic that maps matched fault rules,
 * protocol indicators, and burst patterns to canonical fault classifications,
 * assigning severity ratings, confidence scores, root causes, and recommended actions.
 */

function classifyFault(protocol, matchedRule, context, isBurst = false) {
  const p = (protocol || '').toUpperCase();
  const ruleName = matchedRule?.rule_name || '';
  const ruleId = matchedRule?.rule_id || 1;
  const details = context?.details || {};

  // 1. DNS Classifications
  if (p === 'DNS') {
    const respCode = (details.response_code || details.responseCode || '').toUpperCase();
    if (respCode === 'SERVFAIL' || isBurst) {
      return {
        rule_id: ruleId,
        fault_name: 'DNS_SERVER_DOWN',
        severity: 'CRITICAL',
        confidence_score: 0.96,
        description: 'Authoritative or upstream DNS nameserver returned SERVFAIL or failed to respond.',
        root_cause: 'Nameserver process crash, upstream recursive query timeout, or network reachability loss.',
        recommended_action: 'Check DNS daemon health (named/bind/unbound), verify port 53 firewall rules, and test recursive forwarders.'
      };
    }
    if (respCode === 'NXDOMAIN') {
      return {
        rule_id: ruleId,
        fault_name: 'DNS_NAME_RESOLUTION_FAILURE',
        severity: 'HIGH',
        confidence_score: 0.92,
        description: `Queried domain '${details.query_name || 'unknown'}' does not exist (NXDOMAIN).`,
        root_cause: 'Misconfigured DNS zone records, typo in target FQDN, or stale search domain suffix.',
        recommended_action: 'Verify zone file records on authoritative DNS server and review client hostname configuration.'
      };
    }
    return {
      rule_id: ruleId,
      fault_name: 'DNS_QUERY_FAILURE',
      severity: 'HIGH',
      confidence_score: 0.88,
      description: 'DNS query failed or returned no resource records.',
      root_cause: 'Query rejected or unhandled record type.',
      recommended_action: 'Inspect DNS server query logs and client resolver configuration.'
    };
  }

  // 2. DNSSEC Classifications
  if (p === 'DNSSEC') {
    const valStatus = (details.validation_status || '').toUpperCase();
    if (valStatus === 'BOGUS' || details.key_tag === null) {
      return {
        rule_id: ruleId,
        fault_name: 'DNSSEC_VALIDATION_FAILURE',
        severity: 'HIGH',
        confidence_score: 0.95,
        description: 'DNSSEC cryptographic signature validation failed (BOGUS or missing trust anchor).',
        root_cause: 'Expired RRSIG record, mismatched DS digest at parent zone, or DNS cache poisoning attempt.',
        recommended_action: 'Check RRSIG expiration dates, re-sign zone with valid KSK/ZSK keys, and update parent DS delegation.'
      };
    }
    return {
      rule_id: ruleId,
      fault_name: 'DNSSEC_SECURITY_ALERT',
      severity: 'MEDIUM',
      confidence_score: 0.85,
      description: 'DNSSEC security query alert observed.',
      root_cause: 'Missing or unverified DNSSEC record.',
      recommended_action: 'Verify trust anchors in resolver configuration.'
    };
  }

  // 3. HTTP Classifications
  if (p === 'HTTP') {
    const code = Number(details.status_code || details.statusCode || 0);
    if (code >= 500 || isBurst) {
      return {
        rule_id: ruleId,
        fault_name: 'HTTP_SERVER_ERROR',
        severity: isBurst ? 'CRITICAL' : 'HIGH',
        confidence_score: 0.98,
        description: `HTTP gateway or application server error (HTTP ${code || 500}).`,
        root_cause: 'Backend application crash, reverse proxy gateway timeout, or unhandled server exception.',
        recommended_action: 'Check upstream application service logs, verify backend daemon health, and scale web server capacity.'
      };
    }
    if (code === 404) {
      return {
        rule_id: ruleId,
        fault_name: 'HTTP_RESOURCE_NOT_FOUND',
        severity: 'LOW',
        confidence_score: 0.90,
        description: `Requested URI '${details.uri || ''}' not found on server (HTTP 404).`,
        root_cause: 'Dead link, broken route, or missing static asset.',
        recommended_action: 'Check web server route mapping and client request path.'
      };
    }
    if (code === 401 || code === 403) {
      return {
        rule_id: ruleId,
        fault_name: 'HTTP_ACCESS_FORBIDDEN',
        severity: 'MEDIUM',
        confidence_score: 0.94,
        description: `Client access denied or unauthorized for URI '${details.uri || ''}' (HTTP ${code}).`,
        root_cause: 'Missing credentials, invalid session token, or restrictive ACLs.',
        recommended_action: 'Verify user authentication headers and web server access permissions.'
      };
    }
  }

  // 4. SMTP Classifications
  if (p === 'SMTP') {
    const replyCode = Number(details.reply_code || details.replyCode || 0);
    if (replyCode >= 550) {
      return {
        rule_id: ruleId,
        fault_name: 'SMTP_MAIL_RELAY_REJECTED',
        severity: 'MEDIUM',
        confidence_score: 0.94,
        description: `Mail transfer agent rejected transaction with code ${replyCode}.`,
        root_cause: 'Relay access denied, sender blocked by SPF/DMARC/RBL, or recipient mailbox unavailable.',
        recommended_action: 'Check mail server relay policy, verify SPF/DKIM DNS records, and validate recipient address.'
      };
    }
    return {
      rule_id: ruleId,
      fault_name: 'SMTP_TRANSACTION_FAILURE',
      severity: 'MEDIUM',
      confidence_score: 0.88,
      description: 'SMTP command failed during mail exchange.',
      root_cause: 'Temporary server failure or transmission channel closed.',
      recommended_action: 'Review MTA mail log (/var/log/maillog).'
    };
  }

  // 5. FTP Classifications
  if (p === 'FTP') {
    const replyCode = Number(details.reply_code || details.replyCode || 0);
    if (replyCode === 530) {
      return {
        rule_id: ruleId,
        fault_name: 'FTP_AUTHENTICATION_FAILURE',
        severity: isBurst ? 'HIGH' : 'MEDIUM',
        confidence_score: 0.95,
        description: 'FTP user authentication failed (Code 530 Login incorrect).',
        root_cause: 'Invalid password provided or automated brute-force credential stuffing attack.',
        recommended_action: 'Check FTP server authentication logs, enforce rate limiting / fail2ban, and verify user credentials.'
      };
    }
    return {
      rule_id: ruleId,
      fault_name: 'FTP_COMMAND_ERROR',
      severity: 'LOW',
      confidence_score: 0.85,
      description: `FTP command failed with reply code ${replyCode}.`,
      root_cause: 'File not found, permission denied, or passive mode port closed.',
      recommended_action: 'Verify FTP filesystem permissions and data port range.'
    };
  }

  // 6. DHCP Classifications
  if (p === 'DHCP') {
    const msgType = (details.message_type || '').toUpperCase();
    if (msgType === 'NAK' || details.assigned_ip === null) {
      return {
        rule_id: ruleId,
        fault_name: 'DHCP_SCOPE_EXHAUSTION',
        severity: 'CRITICAL',
        confidence_score: 0.97,
        description: 'DHCP server refused lease request or sent DHCPNAK.',
        root_cause: 'Subnet IP address pool fully allocated (scope exhaustion) or client requested wrong subnet IP.',
        recommended_action: 'Expand DHCP IP address pool scope, reduce lease duration, or release stale leases.'
      };
    }
    if (msgType === 'DECLINE') {
      return {
        rule_id: ruleId,
        fault_name: 'DHCP_IP_CONFLICT',
        severity: 'HIGH',
        confidence_score: 0.93,
        description: 'Client issued DHCPDECLINE indicating IP address conflict on the local wire.',
        root_cause: 'Static IP address collision with dynamic DHCP lease pool.',
        recommended_action: 'Scan network for rogue static IP devices and exclude conflicting IPs from DHCP scope.'
      };
    }
  }

  // 7. SNMP Classifications
  if (p === 'SNMP') {
    const errStatus = (details.error_status || details.errorStatus || '').toLowerCase();
    if (errStatus === 'nosuchname') {
      return {
        rule_id: ruleId,
        fault_name: 'SNMP_UNKNOWN_OID_ERROR',
        severity: 'HIGH',
        confidence_score: 0.92,
        description: 'SNMP agent reported noSuchName error for requested MIB variable.',
        root_cause: 'Target network device does not implement the queried MIB object or firmware version is outdated.',
        recommended_action: 'Verify device MIB support in manufacturer documentation and update SNMP polling templates.'
      };
    }
    if (errStatus === 'authorizationerror') {
      return {
        rule_id: ruleId,
        fault_name: 'SNMP_AUTH_FAILURE',
        severity: 'HIGH',
        confidence_score: 0.96,
        description: 'SNMP agent rejected request due to authorization error.',
        root_cause: 'Invalid SNMP community string or unauthorized polling host IP.',
        recommended_action: 'Update SNMP community string in monitoring configuration and check device ACLs.'
      };
    }
    return {
      rule_id: ruleId,
      fault_name: 'SNMP_AGENT_ERROR',
      severity: 'HIGH',
      confidence_score: 0.88,
      description: `SNMP agent returned error: ${details.error_status || 'genErr'}.`,
      root_cause: 'Device SNMP daemon error or communication failure.',
      recommended_action: 'Restart SNMP service on target device and verify UDP port 161 reachability.'
    };
  }

  // Fallback Classification
  return {
    rule_id: ruleId,
    fault_name: matchedRule?.fault_name || `${p}_FAULT_DETECTED`,
    severity: matchedRule?.priority || 'MEDIUM',
    confidence_score: 0.85,
    description: matchedRule?.description || `Protocol ${p} fault detected under rule '${ruleName}'.`,
    root_cause: 'Rule condition matched observed log record attributes.',
    recommended_action: 'Investigate supporting packet capture logs in detail.'
  };
}

module.exports = { classifyFault };
