/**
 * CYBER COMMAND HUD // TELEMETRY BRIDGE & VISUALIZERS
 * Replaces synthetic random client loops with real 5 Hz WebSocket telemetry.
 * Drives 3D Gyro Tesseract, Sparkline, Gaussian Bell Curve, Posture Dial, and Packet Stream.
 */

(function () {
  'use strict';

  // --- STATE & METRICS ---
  let socket = null;
  let isConnected = false;
  let telemetry = {
    pps: 0,
    mu: 0,
    sigma: 0,
    z_score: 0,
    is_anomaly: false,
    is_warmed_up: false,
    posture_score: 100,
    status: 'nominal',
    syn_ratio: 0,
    port_entropy: 0,
    delta_t_ms: 0,
    total_packets: 0,
    total_dropped: 0,
    mode: 'synthetic',
    active_bans: [],
    recent_packets: [],
  };

  // Sparkline buffer (rolling last 80 values)
  const sparklineBuffer = [];
  const MAX_SPARKLINE_POINTS = 80;

  // DOM Elements
  const wsBadge = document.getElementById('ws-badge');
  const wsStatusText = document.getElementById('ws-status-text');
  const modeText = document.getElementById('mode-text');
  const postureScoreVal = document.getElementById('posture-score-val');
  const postureGaugeCircle = document.getElementById('posture-gauge-circle');
  const threatIndicator = document.getElementById('threat-indicator');

  const metricPps = document.getElementById('metric-pps');
  const metricDelta = document.getElementById('metric-delta');
  const metricSyn = document.getElementById('metric-syn');
  const metricEntropy = document.getElementById('metric-entropy');
  const metricWarmup = document.getElementById('metric-warmup');
  const metricTotalPkts = document.getElementById('metric-total-pkts');
  const metricTotalDropped = document.getElementById('metric-total-dropped');

  const valMu = document.getElementById('val-mu');
  const valSigma = document.getElementById('val-sigma');
  const valZ = document.getElementById('val-z');
  const zBadge = document.getElementById('z-badge');

  const rulesTbody = document.getElementById('firewall-rules-tbody');
  const rulesCountBadge = document.getElementById('rules-count-badge');
  const terminalStream = document.getElementById('terminal-stream');

  const tesseractCanvas = document.getElementById('tesseract-canvas');
  const sparklineCanvas = document.getElementById('sparkline-canvas');
  const gaussianCanvas = document.getElementById('gaussian-canvas');

  const tesseractOmega = document.getElementById('tesseract-omega');
  const tesseractStateLabel = document.getElementById('tesseract-state-label');
  const tesseractBloomLabel = document.getElementById('tesseract-bloom-label');

  // Colors
  const COLORS = {
    cyan: '#00f0ff',
    cyanGlow: 'rgba(0, 240, 255, 0.45)',
    amber: '#ffb700',
    amberGlow: 'rgba(255, 183, 0, 0.55)',
    red: '#ff003c',
    redGlow: 'rgba(255, 0, 60, 0.75)',
    green: '#00ff66',
  };

  // -------------------------------------------------------------
  // 1. WEBSOCKET TELEMETRY CLIENT
  // -------------------------------------------------------------
  function getWsUrl() {
    if (window.location.protocol === 'file:' || !window.location.host) {
      return 'ws://127.0.0.1:8000/ws/telemetry';
    }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${window.location.host}/ws/telemetry`;
  }

  function initWebSocket() {
    const url = getWsUrl();
    try {
      socket = new WebSocket(url);
    } catch (e) {
      handleDisconnect();
      return;
    }

    socket.onopen = function () {
      isConnected = true;
      wsBadge.classList.remove('disconnected');
      wsBadge.classList.add('connected');
      wsStatusText.textContent = 'CONNECTED [5 Hz]';
      wsStatusText.style.color = COLORS.green;
      logToTerminal('[SYSTEM]', 'Telemetry feed established with host kernel IPS (5 Hz).', 'INFO', 'SYSTEM');
    };

    socket.onmessage = function (event) {
      try {
        const data = JSON.parse(event.data);
        handleTelemetry(data);
      } catch (err) {
        console.error('Failed to parse telemetry frame:', err);
      }
    };

    socket.onclose = function () {
      handleDisconnect();
    };

    socket.onerror = function () {
      handleDisconnect();
    };
  }

  function handleDisconnect() {
    isConnected = false;
    wsBadge.classList.remove('connected');
    wsBadge.classList.add('disconnected');
    wsStatusText.textContent = 'RECONNECTING...';
    wsStatusText.style.color = COLORS.amber;
    setTimeout(initWebSocket, 2000);
  }

  // -------------------------------------------------------------
  // 2. TELEMETRY HANDLER & UI DISPATCHER
  // -------------------------------------------------------------
  let lastLoggedPacketTime = 0;

  function handleTelemetry(data) {
    telemetry = data;

    // Push into Sparkline buffer
    sparklineBuffer.push(data.pps);
    if (sparklineBuffer.length > MAX_SPARKLINE_POINTS) {
      sparklineBuffer.shift();
    }

    // Update Top / Status Badges
    modeText.textContent = (data.mode || 'SYNTHETIC').toUpperCase();

    // Update System Posture Dial
    const score = Math.max(0, Math.min(100, data.posture_score || 100));
    postureScoreVal.textContent = score;

    // SVG dashoffset calculation: 2 * PI * 60 ~= 377
    const dashoffset = 377 * (1 - score / 100);
    postureGaugeCircle.style.strokeDashoffset = dashoffset;

    let themeColor = COLORS.cyan;
    let themeGlow = COLORS.cyanGlow;
    let postureText = 'NOMINAL';

    if (data.status === 'critical' || score < 45 || data.is_anomaly) {
      themeColor = COLORS.red;
      themeGlow = COLORS.redGlow;
      postureText = 'CRITICAL IPS ENGAGED';
    } else if (data.status === 'warning' || score < 80) {
      themeColor = COLORS.amber;
      themeGlow = COLORS.amberGlow;
      postureText = 'ELEVATED THREAT';
    }

    postureGaugeCircle.style.stroke = themeColor;
    postureGaugeCircle.style.filter = `drop-shadow(0 0 8px ${themeGlow})`;
    threatIndicator.textContent = postureText;
    threatIndicator.style.color = themeColor;
    threatIndicator.style.borderColor = themeColor;
    threatIndicator.style.backgroundColor = `${themeColor}1a`;

    // Threat Feature Matrix
    metricPps.textContent = Number(data.pps).toFixed(1);
    metricPps.style.color = themeColor;
    metricDelta.textContent = `${Number(data.delta_t_ms).toFixed(1)} ms`;
    metricSyn.textContent = `${(Number(data.syn_ratio) * 100).toFixed(1)}%`;
    if (data.syn_ratio > 0.6) {
      metricSyn.style.color = COLORS.red;
    } else {
      metricSyn.style.color = '#f8fafc';
    }

    metricEntropy.textContent = `${Number(data.port_entropy).toFixed(2)} bits`;
    if (data.port_entropy > 3.5) {
      metricEntropy.style.color = COLORS.amber;
    } else {
      metricEntropy.style.color = '#f8fafc';
    }

    if (data.is_warmed_up) {
      metricWarmup.textContent = 'CALIBRATED';
      metricWarmup.style.color = COLORS.green;
    } else {
      metricWarmup.textContent = `WARMING (${data.warm_up_progress || 0}%)`;
      metricWarmup.style.color = COLORS.amber;
    }

    metricTotalPkts.textContent = (data.total_packets || 0).toLocaleString();
    metricTotalDropped.textContent = (data.total_dropped || 0).toLocaleString();

    // Gaussian Bell Curve stats
    valMu.textContent = Number(data.mu).toFixed(2);
    valSigma.textContent = Number(data.sigma).toFixed(2);
    valZ.textContent = (data.z_score >= 0 ? '+' : '') + Number(data.z_score).toFixed(2);
    valZ.style.color = themeColor;

    zBadge.textContent = `Z = ${(data.z_score >= 0 ? '+' : '') + Number(data.z_score).toFixed(2)}σ`;
    zBadge.style.color = themeColor;
    zBadge.style.borderColor = themeColor;

    // Active Drop Rules Table
    renderFirewallTable(data.active_bans || []);

    // Feed real packet logs to terminal
    if (data.recent_packets && data.recent_packets.length > 0) {
      for (const pkt of data.recent_packets) {
        if (pkt.timestamp > lastLoggedPacketTime) {
          lastLoggedPacketTime = pkt.timestamp;
          appendPacketToTerminal(pkt);
        }
      }
    }
  }

  // -------------------------------------------------------------
  // 3. AUTONOMOUS FIREWALL TABLE RENDERER
  // -------------------------------------------------------------
  function renderFirewallTable(bans) {
    rulesCountBadge.textContent = `${bans.length} ACTIVE`;
    rulesCountBadge.style.color = bans.length > 0 ? COLORS.red : COLORS.cyan;

    if (!bans || bans.length === 0) {
      rulesTbody.innerHTML = '<tr><td colspan="4" class="empty-rules">NO ACTIVE BANS // SYSTEM NOMINAL</td></tr>';
      return;
    }

    let rowsHtml = '';
    for (const b of bans) {
      rowsHtml += `
        <tr>
          <td style="color: ${COLORS.red}; font-weight: 700;">${b.ip}</td>
          <td style="color: #cbd5e1; max-width: 120px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${b.reason}">${b.reason}</td>
          <td style="color: ${COLORS.amber}; font-weight: 600;">${b.remaining_ttl}s</td>
          <td><button class="unban-btn" onclick="window.unbanIp('${b.ip}')">RELEASE</button></td>
        </tr>
      `;
    }
    rulesTbody.innerHTML = rowsHtml;
  }

  window.unbanIp = async function (ip) {
    try {
      await fetch('/api/firewall/unban', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: ip }),
      });
    } catch (e) {
      console.error('Failed to unban IP:', e);
    }
  };

  // -------------------------------------------------------------
  // 4. KERNEL PACKET STREAM TERMINAL
  // -------------------------------------------------------------
  function appendPacketToTerminal(pkt) {
    const d = new Date(pkt.timestamp * 1000);
    const timeStr = d.toTimeString().split(' ')[0] + '.' + String(d.getMilliseconds()).padStart(3, '0');

    const line = document.createElement('div');
    line.className = 'terminal-line';

    const actionClass = pkt.action === 'DROPPED' ? 'log-action-drop' : 'log-action-allow';
    const actionText = pkt.action === 'DROPPED' ? '[DROP]' : '[ALLOW]';

    const flagsStr = pkt.flags ? `[${pkt.flags}]` : '-';
    const portDst = pkt.dst_port ? `:${pkt.dst_port}` : '';
    const portSrc = pkt.src_port ? `:${pkt.src_port}` : '';

    line.innerHTML = `
      <span class="log-ts">${timeStr}</span>
      <span class="${actionClass}">${actionText}</span>
      <span class="log-proto">${pkt.proto || 'RAW'}</span>
      <span class="log-ip">${pkt.src_ip}${portSrc} → ${pkt.dst_ip}${portDst}</span>
      <span class="log-flags">${flagsStr}</span>
      <span style="color: var(--text-muted);">${pkt.size}B</span>
    `;

    terminalStream.appendChild(line);

    // Limit log lines to 150
    if (terminalStream.children.length > 150) {
      terminalStream.removeChild(terminalStream.firstElementChild);
    }

    terminalStream.scrollTop = terminalStream.scrollHeight;
  }

  function logToTerminal(tag, message, level = 'INFO', proto = 'IPS') {
    const d = new Date();
    const timeStr = d.toTimeString().split(' ')[0];
    const line = document.createElement('div');
    line.className = 'terminal-line';
    line.innerHTML = `
      <span class="log-ts">${timeStr}</span>
      <span class="log-proto">${proto}</span>
      <span style="color: ${COLORS.cyan}; font-weight: 700;">${tag}</span>
      <span style="color: #e2e8f0;">${message}</span>
    `;
    terminalStream.appendChild(line);
    terminalStream.scrollTop = terminalStream.scrollHeight;
  }

  // -------------------------------------------------------------
  // 5. 3D GYRO TESSERACT (4D HYPERCUBE WIREFRAME) RENDERER
  // -------------------------------------------------------------
  // 16 4D Vertices: (x, y, z, w) where each is +/- 1
  const vertices4D = [];
  for (let i = 0; i < 16; i++) {
    vertices4D.push([
      (i & 1) ? 1 : -1,
      (i & 2) ? 1 : -1,
      (i & 4) ? 1 : -1,
      (i & 8) ? 1 : -1,
    ]);
  }

  // 32 Edges connecting vertices with Hamming distance == 1
  const edges4D = [];
  for (let i = 0; i < 16; i++) {
    for (let j = i + 1; j < 16; j++) {
      let diff = 0;
      for (let k = 0; k < 4; k++) {
        if (vertices4D[i][k] !== vertices4D[j][k]) diff++;
      }
      if (diff === 1) {
        edges4D.push([i, j]);
      }
    }
  }

  // 4D Rotation Angles
  let angleXW = 0;
  let angleYZ = 0;
  let angleXZ = 0;
  let angleYW = 0;

  function rotate4D(v, aXW, aYZ, aXZ, aYW) {
    let [x, y, z, w] = v;

    // Rotate in X-W plane
    let cos = Math.cos(aXW), sin = Math.sin(aXW);
    let x1 = x * cos - w * sin;
    let w1 = x * sin + w * cos;

    // Rotate in Y-Z plane
    cos = Math.cos(aYZ); sin = Math.sin(aYZ);
    let y1 = y * cos - z * sin;
    let z1 = y * sin + z * cos;

    // Rotate in X-Z plane
    cos = Math.cos(aXZ); sin = Math.sin(aXZ);
    let x2 = x1 * cos - z1 * sin;
    let z2 = x1 * sin + z1 * cos;

    // Rotate in Y-W plane
    cos = Math.cos(aYW); sin = Math.sin(aYW);
    let y2 = y1 * cos - w1 * sin;
    let w2 = y1 * sin + w1 * cos;

    return [x2, y2, z2, w2];
  }

  function project4Dto3D(v, d = 2.4) {
    const [x, y, z, w] = v;
    const inv = 1 / (d - w);
    return [x * inv, y * inv, z * inv];
  }

  function project3Dto2D(v, width, height, scale = 160) {
    const [x, y, z] = v;
    const dist = 3.2;
    const factor = 1 / (dist - z);
    return [
      x * factor * scale + width / 2,
      y * factor * scale + height / 2,
      z, // depth for sorting
    ];
  }

  function renderTesseract() {
    if (!tesseractCanvas) return;
    const ctx = tesseractCanvas.getContext('2d');
    const width = (tesseractCanvas.width = tesseractCanvas.clientWidth);
    const height = (tesseractCanvas.height = tesseractCanvas.clientHeight);

    ctx.clearRect(0, 0, width, height);

    // Calculate rotation speed driven by telemetry (PPS & Z-score)
    const baseSpeed = 0.012;
    const ppsBoost = Math.min(0.045, (telemetry.pps || 0) * 0.00035);
    const zBoost = Math.min(0.06, Math.abs(telemetry.z_score || 0) * 0.009);
    const angularSpeed = baseSpeed + ppsBoost + zBoost;

    angleXW += angularSpeed * 1.0;
    angleYZ += angularSpeed * 0.75;
    angleXZ += angularSpeed * 0.55;
    angleYW += angularSpeed * 0.40;

    // Update overlay text
    const speedRatio = (angularSpeed / baseSpeed).toFixed(2);
    tesseractOmega.textContent = `${speedRatio}x`;

    // Determine Bloom Color & State
    let mainColor = COLORS.cyan;
    let glowColor = COLORS.cyanGlow;
    let bloomText = 'CYAN NOMINAL BLOOM';
    let stateLabel = 'STABLE STATISTICAL ENVELOPE';

    if (telemetry.status === 'critical' || telemetry.is_anomaly || Math.abs(telemetry.z_score) > 3.0) {
      mainColor = COLORS.red;
      glowColor = COLORS.redGlow;
      bloomText = 'RED CRITICAL BLOOM (IPS ARMED)';
      stateLabel = 'CRITICAL ANOMALY // INTRUSION DETECTED';
    } else if (telemetry.status === 'warning' || Math.abs(telemetry.z_score) > 2.0) {
      mainColor = COLORS.amber;
      glowColor = COLORS.amberGlow;
      bloomText = 'AMBER WARNING BLOOM';
      stateLabel = 'ELEVATED INGESTION DRIFT';
    }

    tesseractBloomLabel.textContent = bloomText;
    tesseractBloomLabel.style.color = mainColor;
    tesseractStateLabel.textContent = stateLabel;
    tesseractStateLabel.style.color = mainColor;

    // 1. Draw outer 3D Gyroscope Gimbal Rings
    ctx.save();
    ctx.lineWidth = 1.2;
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.08)';

    // Yaw Ring
    ctx.beginPath();
    ctx.ellipse(width / 2, height / 2, 110, 35, angleXW, 0, Math.PI * 2);
    ctx.stroke();

    // Pitch Ring
    ctx.beginPath();
    ctx.ellipse(width / 2, height / 2, 35, 110, angleYZ, 0, Math.PI * 2);
    ctx.stroke();
    ctx.restore();

    // 2. Project all 16 4D Vertices to 2D Screen
    const projected2D = [];
    for (let i = 0; i < vertices4D.length; i++) {
      const rot = rotate4D(vertices4D[i], angleXW, angleYZ, angleXZ, angleYW);
      const p3 = project4Dto3D(rot);
      const p2 = project3Dto2D(p3, width, height, Math.min(width, height) * 0.85);
      projected2D.push(p2);
    }

    // 3. Render 32 4D Hypercube Edges with Glowing Bloom
    ctx.save();
    ctx.lineWidth = 1.6;
    ctx.strokeStyle = mainColor;
    ctx.shadowColor = mainColor;
    ctx.shadowBlur = 12;

    for (const [u, v] of edges4D) {
      const p1 = projected2D[u];
      const p2 = projected2D[v];

      ctx.beginPath();
      ctx.moveTo(p1[0], p1[1]);
      ctx.lineTo(p2[0], p2[1]);
      ctx.stroke();
    }
    ctx.restore();

    // 4. Render Vertex Nodes
    ctx.save();
    for (const p of projected2D) {
      ctx.fillStyle = mainColor;
      ctx.shadowColor = mainColor;
      ctx.shadowBlur = 10;
      ctx.beginPath();
      ctx.arc(p[0], p[1], 2.8, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();

    requestAnimationFrame(renderTesseract);
  }

  // -------------------------------------------------------------
  // 6. REAL-TIME PPS SPARKLINE RENDERER
  // -------------------------------------------------------------
  function renderSparkline() {
    if (!sparklineCanvas) return;
    const ctx = sparklineCanvas.getContext('2d');
    const width = (sparklineCanvas.width = sparklineCanvas.clientWidth);
    const height = (sparklineCanvas.height = sparklineCanvas.clientHeight);

    ctx.clearRect(0, 0, width, height);

    if (sparklineBuffer.length < 2) {
      return;
    }

    // Determine Y-scale range
    const maxVal = Math.max(120, ...sparklineBuffer, (telemetry.mu || 0) + (telemetry.sigma || 0) * 3.5);
    const minVal = 0;
    const padding = 15;

    function getY(val) {
      return height - padding - ((val - minVal) / (maxVal - minVal)) * (height - padding * 2);
    }

    function getX(idx) {
      return (idx / (MAX_SPARKLINE_POINTS - 1)) * (width - 20) + 10;
    }

    // 1. Draw Grid Lines
    ctx.save();
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.04)';
    ctx.lineWidth = 1;
    for (let g = 0; g <= 4; g++) {
      const gy = padding + (g / 4) * (height - padding * 2);
      ctx.beginPath();
      ctx.moveTo(10, gy);
      ctx.lineTo(width - 10, gy);
      ctx.stroke();
    }
    ctx.restore();

    // 2. Draw Rolling Mean (mu) Dashed Reference Line
    const muY = getY(telemetry.mu || 0);
    ctx.save();
    ctx.strokeStyle = '#94a3b8';
    ctx.lineWidth = 1;
    ctx.setLineDash([4, 4]);
    ctx.beginPath();
    ctx.moveTo(10, muY);
    ctx.lineTo(width - 10, muY);
    ctx.stroke();
    ctx.restore();

    // 3. Draw +3.0 Sigma Critical Threshold Line
    const thresholdVal = (telemetry.mu || 0) + 3.0 * (telemetry.sigma || 0);
    const thresholdY = getY(thresholdVal);
    ctx.save();
    ctx.strokeStyle = COLORS.red;
    ctx.lineWidth = 1.2;
    ctx.setLineDash([6, 3]);
    ctx.beginPath();
    ctx.moveTo(10, thresholdY);
    ctx.lineTo(width - 10, thresholdY);
    ctx.stroke();
    ctx.restore();

    // 4. Sparkline Path & Gradient Fill
    const pointsCount = sparklineBuffer.length;
    const offset = MAX_SPARKLINE_POINTS - pointsCount;

    let lineColor = COLORS.cyan;
    if (telemetry.is_anomaly || Math.abs(telemetry.z_score) > 3.0) {
      lineColor = COLORS.red;
    } else if (Math.abs(telemetry.z_score) > 2.0) {
      lineColor = COLORS.amber;
    }

    // Fill Gradient under curve
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(getX(offset), height - padding);
    for (let i = 0; i < pointsCount; i++) {
      ctx.lineTo(getX(offset + i), getY(sparklineBuffer[i]));
    }
    ctx.lineTo(getX(offset + pointsCount - 1), height - padding);
    ctx.closePath();

    const gradient = ctx.createLinearGradient(0, 0, 0, height);
    gradient.addColorStop(0, `${lineColor}33`);
    gradient.addColorStop(1, 'transparent');
    ctx.fillStyle = gradient;
    ctx.fill();
    ctx.restore();

    // Stroke Sparkline Line
    ctx.save();
    ctx.beginPath();
    ctx.strokeStyle = lineColor;
    ctx.lineWidth = 2;
    ctx.shadowColor = lineColor;
    ctx.shadowBlur = 8;
    for (let i = 0; i < pointsCount; i++) {
      const x = getX(offset + i);
      const y = getY(sparklineBuffer[i]);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();

    // Pulsing head point
    const lastX = getX(offset + pointsCount - 1);
    const lastY = getY(sparklineBuffer[pointsCount - 1]);
    ctx.fillStyle = lineColor;
    ctx.beginPath();
    ctx.arc(lastX, lastY, 4, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();
  }

  // -------------------------------------------------------------
  // 7. GAUSSIAN BELL CURVE MODAL / WIDGET RENDERER
  // -------------------------------------------------------------
  function renderGaussianCurve() {
    if (!gaussianCanvas) return;
    const ctx = gaussianCanvas.getContext('2d');
    const width = (gaussianCanvas.width = gaussianCanvas.clientWidth);
    const height = (gaussianCanvas.height = gaussianCanvas.clientHeight);

    ctx.clearRect(0, 0, width, height);

    const paddingX = 14;
    const paddingY = 16;
    const zMin = -4.5;
    const zMax = 4.5;

    function getX(z) {
      return paddingX + ((z - zMin) / (zMax - zMin)) * (width - paddingX * 2);
    }

    function gaussianPdf(z) {
      return (1 / Math.sqrt(2 * Math.PI)) * Math.exp(-0.5 * z * z);
    }

    const peak = gaussianPdf(0);
    function getY(p) {
      return height - paddingY - (p / peak) * (height - paddingY * 2);
    }

    // 1. Shaded Critical Rejection Zones (|Z| > 3.0)
    ctx.save();
    ctx.fillStyle = 'rgba(255, 0, 60, 0.25)';

    // Left Rejection (-4.5 to -3.0)
    ctx.beginPath();
    ctx.moveTo(getX(-4.5), height - paddingY);
    for (let z = -4.5; z <= -3.0; z += 0.1) {
      ctx.lineTo(getX(z), getY(gaussianPdf(z)));
    }
    ctx.lineTo(getX(-3.0), height - paddingY);
    ctx.closePath();
    ctx.fill();

    // Right Rejection (+3.0 to +4.5)
    ctx.beginPath();
    ctx.moveTo(getX(3.0), height - paddingY);
    for (let z = 3.0; z <= 4.5; z += 0.1) {
      ctx.lineTo(getX(z), getY(gaussianPdf(z)));
    }
    ctx.lineTo(getX(4.5), height - paddingY);
    ctx.closePath();
    ctx.fill();
    ctx.restore();

    // 2. Bell Curve Outline
    ctx.save();
    ctx.beginPath();
    ctx.strokeStyle = COLORS.cyan;
    ctx.lineWidth = 1.8;
    ctx.shadowColor = COLORS.cyan;
    ctx.shadowBlur = 6;
    for (let z = zMin; z <= zMax; z += 0.1) {
      const x = getX(z);
      const y = getY(gaussianPdf(z));
      if (z === zMin) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
    ctx.restore();

    // 3. Threshold Marker Lines at -3.0 and +3.0
    ctx.save();
    ctx.strokeStyle = COLORS.red;
    ctx.lineWidth = 1;
    ctx.setLineDash([3, 3]);

    const xLeftCrit = getX(-3.0);
    ctx.beginPath();
    ctx.moveTo(xLeftCrit, getY(gaussianPdf(-3.0)));
    ctx.lineTo(xLeftCrit, height - paddingY);
    ctx.stroke();

    const xRightCrit = getX(3.0);
    ctx.beginPath();
    ctx.moveTo(xRightCrit, getY(gaussianPdf(3.0)));
    ctx.lineTo(xRightCrit, height - paddingY);
    ctx.stroke();
    ctx.restore();

    // 4. Dynamic Instantaneous Z-Score Needle
    const currentZ = telemetry.z_score || 0;
    const clampedZ = Math.max(zMin, Math.min(zMax, currentZ));
    const needleX = getX(clampedZ);
    const needleColor = Math.abs(currentZ) > 3.0 ? COLORS.red : (Math.abs(currentZ) > 2.0 ? COLORS.amber : COLORS.cyan);

    ctx.save();
    ctx.strokeStyle = needleColor;
    ctx.lineWidth = 2.4;
    ctx.shadowColor = needleColor;
    ctx.shadowBlur = 10;
    ctx.beginPath();
    ctx.moveTo(needleX, 6);
    ctx.lineTo(needleX, height - paddingY);
    ctx.stroke();

    // Needle top marker
    ctx.fillStyle = needleColor;
    ctx.beginPath();
    ctx.arc(needleX, 7, 4, 0, Math.PI * 2);
    ctx.fill();

    // Z-Score label above needle
    ctx.font = '10px JetBrains Mono, monospace';
    ctx.fillStyle = needleColor;
    ctx.textAlign = 'center';
    ctx.fillText(`Z=${(currentZ >= 0 ? '+' : '') + Number(currentZ).toFixed(1)}`, needleX, 20);
    ctx.restore();
  }

  // -------------------------------------------------------------
  // 8. INTERACTIVE ATTACK SIMULATION BUTTONS
  // -------------------------------------------------------------
  function setupSimulationTriggers() {
    const btnBurst = document.getElementById('btn-burst');
    const btnSyn = document.getElementById('btn-syn');
    const btnScan = document.getElementById('btn-scan');
    const btnFlush = document.getElementById('btn-flush');

    if (btnBurst) {
      btnBurst.onclick = async () => {
        logToTerminal('[SIMULATOR]', 'Triggering 150-packet high-volume ingestion burst...', 'WARN', 'SIM');
        try {
          await fetch('/api/simulate/burst', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ count: 150, ip: '203.0.113.50' }),
          });
        } catch (e) {
          console.error(e);
        }
      };
    }

    if (btnSyn) {
      btnSyn.onclick = async () => {
        logToTerminal('[SIMULATOR]', 'Triggering TCP SYN flood attack (180 SYN pkts) from 198.51.100.42...', 'CRIT', 'SIM');
        try {
          await fetch('/api/simulate/syn_flood', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ count: 180, ip: '198.51.100.42' }),
          });
        } catch (e) {
          console.error(e);
        }
      };
    }

    if (btnScan) {
      btnScan.onclick = async () => {
        logToTerminal('[SIMULATOR]', 'Triggering randomized port scan reconnaissance across ports 1-1024...', 'WARN', 'SIM');
        try {
          await fetch('/api/simulate/port_scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ count: 120, ip: '203.0.113.88' }),
          });
        } catch (e) {
          console.error(e);
        }
      };
    }

    if (btnFlush) {
      btnFlush.onclick = async () => {
        logToTerminal('[FIREWALL]', 'Manual operator request: Flushing all quarantine drop rules...', 'INFO', 'FW');
        try {
          const res = await fetch('/api/firewall/flush', { method: 'POST' });
          const json = await res.json();
          logToTerminal('[FIREWALL]', `Flushed ${json.cleared_count} active drop rules.`, 'INFO', 'FW');
        } catch (e) {
          console.error(e);
        }
      };
    }
  }

  // -------------------------------------------------------------
  // 9. ANIMATION LOOP
  // -------------------------------------------------------------
  function startVisualizers() {
    renderTesseract();
    setInterval(() => {
      renderSparkline();
      renderGaussianCurve();
    }, 100); // 10 Hz chart redraws
  }

  // Initialize
  window.addEventListener('DOMContentLoaded', () => {
    initWebSocket();
    setupSimulationTriggers();
    startVisualizers();
  });
})();
