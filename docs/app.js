// Sopdu 3D Z-axis scroll-driven fly-through animation & calm blue frontier particles.

(function () {
  const runway = document.getElementById("scroll-runway");
  const layers = Array.from(document.querySelectorAll(".layer"));
  const dots = Array.from(document.querySelectorAll(".hud-dot"));
  const pctLabel = document.getElementById("hud-pct");
  const autoplayBtn = document.getElementById("autoplay-btn");
  const autoplayIcon = document.getElementById("autoplay-icon");
  const autoplayLabel = document.getElementById("autoplay-label");
  const soundBtn = document.getElementById("sound-btn");
  const soundIcon = document.getElementById("sound-icon");
  const soundLabel = document.getElementById("sound-label");
  const canvas = document.getElementById("frontier-bg");
  const ctx = canvas.getContext("2d");

  const layerCount = layers.length;
  let targetProgress = 0;
  let currentProgress = 0;
  let autoplaying = false;
  let lastTimestamp = null;
  let lastLayerIdx = 0;

  // --- Procedural Web Audio "Vice Frontier" 104 BPM Synthwave Groove ---
  let audioCtx = null;
  let masterGain = null;
  let soundEnabled = false;
  let stepTimer = null;
  let stepIdx = 0;

  // 4-bar synthwave progression: Fmaj7 -> G6 -> Am9 -> Em7
  const BASS_ROOTS = [87.31, 98.0, 110.0, 82.41]; // F2, G2, A2, E2
  const CHORDS = [
    [174.61, 220.0, 261.63, 329.63], // Fmaj7
    [196.0, 246.94, 293.66, 329.63], // G6
    [220.0, 261.63, 329.63, 392.0],  // Am7
    [164.81, 196.0, 246.94, 293.66], // Em7
  ];
  const ARP_NOTES = [523.25, 659.25, 783.99, 987.77, 783.99, 659.25, 587.33, 493.88];
  const WHOOSH_NOTES = [440.0, 523.25, 659.25, 783.99, 987.77];

  let noiseBuffer = null;

  function initAudio() {
    if (audioCtx) return;
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    audioCtx = new AC();

    masterGain = audioCtx.createGain();
    masterGain.gain.value = 0.0;
    masterGain.connect(audioCtx.destination);

    // Pre-build short white-noise buffer for snare/hi-hat
    const len = Math.floor(audioCtx.sampleRate * 0.2);
    noiseBuffer = audioCtx.createBuffer(1, len, audioCtx.sampleRate);
    const data = noiseBuffer.getChannelData(0);
    for (let i = 0; i < len; i++) data[i] = Math.random() * 2 - 1;
  }

  function triggerKick(t) {
    const osc = audioCtx.createOscillator();
    const g = audioCtx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(128, t);
    osc.frequency.exponentialRampToValueAtTime(42, t + 0.14);
    g.gain.setValueAtTime(0.42, t);
    g.gain.exponentialRampToValueAtTime(0.001, t + 0.24);
    osc.connect(g);
    g.connect(masterGain);
    osc.start(t);
    osc.stop(t + 0.25);
  }

  function triggerSnare(t) {
    const src = audioCtx.createBufferSource();
    src.buffer = noiseBuffer;
    const filter = audioCtx.createBiquadFilter();
    filter.type = "bandpass";
    filter.frequency.value = 1800;
    const g = audioCtx.createGain();
    g.gain.setValueAtTime(0.16, t);
    g.gain.exponentialRampToValueAtTime(0.001, t + 0.14);
    src.connect(filter);
    filter.connect(g);
    g.connect(masterGain);
    src.start(t);
  }

  function triggerHat(t, accent) {
    const src = audioCtx.createBufferSource();
    src.buffer = noiseBuffer;
    const filter = audioCtx.createBiquadFilter();
    filter.type = "highpass";
    filter.frequency.value = 7500;
    const g = audioCtx.createGain();
    g.gain.setValueAtTime(accent ? 0.06 : 0.028, t);
    g.gain.exponentialRampToValueAtTime(0.001, t + 0.045);
    src.connect(filter);
    filter.connect(g);
    g.connect(masterGain);
    src.start(t);
  }

  function triggerBass(t, freq) {
    const osc = audioCtx.createOscillator();
    const filter = audioCtx.createBiquadFilter();
    const g = audioCtx.createGain();
    osc.type = "sawtooth";
    osc.frequency.setValueAtTime(freq, t);
    filter.type = "lowpass";
    filter.frequency.setValueAtTime(640, t);
    filter.frequency.exponentialRampToValueAtTime(160, t + 0.18);
    g.gain.setValueAtTime(0.18, t);
    g.gain.exponentialRampToValueAtTime(0.001, t + 0.2);
    osc.connect(filter);
    filter.connect(g);
    g.connect(masterGain);
    osc.start(t);
    osc.stop(t + 0.21);
  }

  function triggerChord(t, freqs) {
    const filter = audioCtx.createBiquadFilter();
    filter.type = "lowpass";
    filter.frequency.value = 1100;
    const g = audioCtx.createGain();
    g.gain.setValueAtTime(0.001, t);
    g.gain.linearRampToValueAtTime(0.06, t + 0.08);
    g.gain.exponentialRampToValueAtTime(0.001, t + 1.05);
    filter.connect(g);
    g.connect(masterGain);
    freqs.forEach((f) => {
      const osc = audioCtx.createOscillator();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(f, t);
      osc.connect(filter);
      osc.start(t);
      osc.stop(t + 1.1);
    });
  }

  function triggerArp(t, freq) {
    const osc = audioCtx.createOscillator();
    const g = audioCtx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(freq, t);
    g.gain.setValueAtTime(0.045, t);
    g.gain.exponentialRampToValueAtTime(0.001, t + 0.22);
    osc.connect(g);
    g.connect(masterGain);
    osc.start(t);
    osc.stop(t + 0.24);
  }

  function runSequencerStep() {
    if (!soundEnabled || !audioCtx || audioCtx.state !== "running") return;
    const t = audioCtx.currentTime + 0.02;
    const bar = Math.floor(stepIdx / 8) % 4;
    const beatStep = stepIdx % 8; // 8th-note grid at 104 BPM (~288ms per 8th)

    if (beatStep === 0 || beatStep === 4) triggerKick(t);
    if (beatStep === 2 || beatStep === 6) triggerSnare(t);
    triggerHat(t, beatStep % 2 === 1);
    triggerBass(t, BASS_ROOTS[bar]);
    if (beatStep === 0) triggerChord(t, CHORDS[bar]);
    if (beatStep % 2 === 1 || beatStep === 0) {
      triggerArp(t, ARP_NOTES[stepIdx % ARP_NOTES.length]);
    }
    stepIdx = (stepIdx + 1) % 32;
  }

  function setSound(on) {
    soundEnabled = on;
    if (on) {
      initAudio();
      if (audioCtx && audioCtx.state === "suspended") {
        audioCtx.resume();
      }
      if (audioCtx && masterGain) {
        masterGain.gain.cancelScheduledValues(audioCtx.currentTime);
        masterGain.gain.linearRampToValueAtTime(0.55, audioCtx.currentTime + 0.3);
      }
      if (!stepTimer) {
        stepIdx = 0;
        runSequencerStep();
        stepTimer = setInterval(runSequencerStep, 288); // ~104 BPM 8th notes
      }
    } else {
      if (stepTimer) {
        clearInterval(stepTimer);
        stepTimer = null;
      }
      if (audioCtx && masterGain) {
        masterGain.gain.cancelScheduledValues(audioCtx.currentTime);
        masterGain.gain.linearRampToValueAtTime(0.0, audioCtx.currentTime + 0.2);
      }
    }
    if (soundBtn) soundBtn.classList.toggle("playing", on);
    if (soundLabel) soundLabel.textContent = on ? "Sound On" : "Sound";
    if (soundIcon) {
      soundIcon.innerHTML = on
        ? '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/>'
        : '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/>';
    }
  }

  function playLayerChime(layerIdx) {
    if (!soundEnabled || !audioCtx || audioCtx.state !== "running") return;
    const now = audioCtx.currentTime;
    const osc = audioCtx.createOscillator();
    const g = audioCtx.createGain();
    osc.type = "triangle";
    osc.frequency.setValueAtTime(WHOOSH_NOTES[layerIdx % WHOOSH_NOTES.length], now);
    osc.frequency.exponentialRampToValueAtTime(
      WHOOSH_NOTES[layerIdx % WHOOSH_NOTES.length] * 1.25,
      now + 0.18
    );
    g.gain.setValueAtTime(0.001, now);
    g.gain.linearRampToValueAtTime(0.08, now + 0.03);
    g.gain.exponentialRampToValueAtTime(0.001, now + 0.25);
    osc.connect(g);
    g.connect(masterGain);
    osc.start(now);
    osc.stop(now + 0.26);
  }

  if (soundBtn) {
    soundBtn.addEventListener("click", () => setSound(!soundEnabled));
  }

  // Soft blue frontier particles
  const particles = Array.from({ length: 85 }, () => ({
    x: (Math.random() - 0.5) * 2,
    y: (Math.random() - 0.5) * 2,
    z: Math.random(),
  }));

  function resizeCanvas() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
  }
  window.addEventListener("resize", resizeCanvas);
  resizeCanvas();

  function setAutoplay(on) {
    autoplaying = on;
    if (autoplayBtn) autoplayBtn.classList.toggle("playing", on);
    if (autoplayLabel) autoplayLabel.textContent = on ? "Pause" : "Autoplay";
    if (autoplayIcon) {
      autoplayIcon.innerHTML = on
        ? '<rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/>'
        : '<polygon points="6 4 20 12 6 20 6 4"/>';
    }
  }

  if (autoplayBtn) {
    autoplayBtn.addEventListener("click", () => {
      if (!autoplaying && currentProgress >= 0.98) {
        window.scrollTo({ top: 0 });
        targetProgress = 0;
        currentProgress = 0;
      }
      if (!autoplaying && !soundEnabled) {
        setSound(true);
      }
      setAutoplay(!autoplaying);
    });
  }

  // Stop autoplay if the user manually scrolls with wheel or touch
  window.addEventListener("wheel", () => { if (autoplaying) setAutoplay(false); }, { passive: true });
  window.addEventListener("touchstart", () => { if (autoplaying) setAutoplay(false); }, { passive: true });

  function updateTargetScroll() {
    if (autoplaying) return;
    const maxScroll = Math.max(1, runway.offsetHeight - window.innerHeight);
    targetProgress = Math.min(1, Math.max(0, window.scrollY / maxScroll));
  }
  window.addEventListener("scroll", updateTargetScroll, { passive: true });
  updateTargetScroll();

  function jumpToLayer(index) {
    setAutoplay(false);
    const maxScroll = Math.max(1, runway.offsetHeight - window.innerHeight);
    const targetY = (index / (layerCount - 1)) * maxScroll;
    window.scrollTo({ top: targetY, behavior: "smooth" });
  }

  dots.forEach((dot, idx) => dot.addEventListener("click", () => jumpToLayer(idx)));
  document.querySelectorAll("[data-jump]").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.preventDefault();
      const idx = parseInt(el.getAttribute("data-jump"), 10);
      if (!Number.isNaN(idx)) jumpToLayer(idx);
    });
  });

  function renderFrame(ts) {
    const dt = lastTimestamp ? Math.min(0.05, (ts - lastTimestamp) / 1000) : 0.016;
    lastTimestamp = ts;

    if (autoplaying) {
      targetProgress = Math.min(1, targetProgress + dt / 15); // 15-second cinematic tour
      const maxScroll = Math.max(1, runway.offsetHeight - window.innerHeight);
      window.scrollTo(0, targetProgress * maxScroll);
      if (targetProgress >= 1) {
        setAutoplay(false);
      }
    }

    const prev = currentProgress;
    currentProgress += (targetProgress - currentProgress) * 0.09;
    const velocity = Math.abs(currentProgress - prev) * 60;

    const activeFloat = currentProgress * (layerCount - 1);
    const nearestIdx = Math.round(activeFloat);
    if (nearestIdx !== lastLayerIdx) {
      lastLayerIdx = nearestIdx;
      playLayerChime(nearestIdx);
    }

    layers.forEach((layer, idx) => {
      const delta = activeFloat - idx;
      let opacity = 0;
      let translateZ = 0;
      let scale = 1;
      let blur = 0;

      if (delta < 0) {
        const t = Math.min(1, -delta);
        opacity = Math.max(0, 1 - t * 1.4);
        translateZ = -t * 760;
        scale = Math.max(0.5, 1 - t * 0.42);
        blur = t * 4;
      } else {
        const t = Math.min(1, delta);
        opacity = Math.max(0, 1 - t * 1.5);
        translateZ = t * 560;
        scale = 1 + t * 1.25;
        blur = t * 5;
      }

      layer.style.opacity = opacity.toFixed(3);
      layer.style.transform = `translate3d(0, 0, ${translateZ.toFixed(1)}px) scale(${scale.toFixed(3)})`;
      layer.style.filter = blur > 0.2 ? `blur(${blur.toFixed(1)}px)` : "none";
      layer.classList.toggle("is-active", Math.abs(delta) < 0.35);
    });

    dots.forEach((d, idx) => d.classList.toggle("active", idx === nearestIdx));
    if (pctLabel) pctLabel.textContent = `${Math.round(currentProgress * 100)}%`;

    const w = canvas.width;
    const h = canvas.height;
    const cx = w * 0.5;
    const cy = h * 0.5;
    ctx.clearRect(0, 0, w, h);

    const speed = 0.0009 + Math.min(0.022, velocity * 0.025);
    for (const p of particles) {
      p.z -= speed;
      if (p.z <= 0.02) {
        p.x = (Math.random() - 0.5) * 2;
        p.y = (Math.random() - 0.5) * 2;
        p.z = 1;
      }
      const sx = cx + (p.x / p.z) * (w * 0.45);
      const sy = cy + (p.y / p.z) * (h * 0.45);
      const radius = Math.max(0.8, (1 - p.z) * 2.6);
      const alpha = Math.min(0.35, (1 - p.z) * 0.45);

      ctx.beginPath();
      ctx.arc(sx, sy, radius, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(26, 115, 232, ${alpha.toFixed(2)})`;
      ctx.fill();
    }

    requestAnimationFrame(renderFrame);
  }

  requestAnimationFrame(renderFrame);
})();
