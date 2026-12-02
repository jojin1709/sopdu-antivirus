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

  // --- Procedural Web Audio "Frontier Vibe" Engine ---
  let audioCtx = null;
  let masterGain = null;
  let soundEnabled = false;
  const CHIME_NOTES = [523.25, 587.33, 659.25, 783.99, 1046.5]; // C5 D5 E5 G5 C6

  function initAudio() {
    if (audioCtx) return;
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    audioCtx = new AC();

    masterGain = audioCtx.createGain();
    masterGain.gain.value = 0.0;
    masterGain.connect(audioCtx.destination);

    // Warm low-pass filter for lush ambient pad
    const filter = audioCtx.createBiquadFilter();
    filter.type = "lowpass";
    filter.frequency.value = 380;
    filter.Q.value = 0.7;
    filter.connect(masterGain);

    // Slow breathing LFO on filter cutoff
    const lfo = audioCtx.createOscillator();
    const lfoGain = audioCtx.createGain();
    lfo.frequency.value = 0.12;
    lfoGain.gain.value = 130;
    lfo.connect(lfoGain);
    lfoGain.connect(filter.frequency);
    lfo.start();

    // Calm Cmaj9 ambient pad voices (C3, G3, B3, D4, E4)
    const freqs = [130.81, 196.0, 246.94, 293.66, 329.63];
    freqs.forEach((f, idx) => {
      const osc = audioCtx.createOscillator();
      const oscGain = audioCtx.createGain();
      osc.type = idx % 2 === 0 ? "sine" : "triangle";
      osc.frequency.value = f;
      osc.detune.value = (idx - 2) * 4;
      oscGain.gain.value = idx === 0 ? 0.28 : 0.14;
      osc.connect(oscGain);
      oscGain.connect(filter);
      osc.start();
    });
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
        masterGain.gain.linearRampToValueAtTime(0.16, audioCtx.currentTime + 0.8);
      }
    } else if (audioCtx && masterGain) {
      masterGain.gain.cancelScheduledValues(audioCtx.currentTime);
      masterGain.gain.linearRampToValueAtTime(0.0, audioCtx.currentTime + 0.35);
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
    osc.type = "sine";
    osc.frequency.setValueAtTime(CHIME_NOTES[layerIdx % CHIME_NOTES.length], now);
    g.gain.setValueAtTime(0.0001, now);
    g.gain.linearRampToValueAtTime(0.055, now + 0.04);
    g.gain.exponentialRampToValueAtTime(0.0001, now + 0.85);
    osc.connect(g);
    g.connect(audioCtx.destination);
    osc.start(now);
    osc.stop(now + 0.9);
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
