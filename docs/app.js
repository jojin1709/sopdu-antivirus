// Sopdu 3D Z-axis scroll-driven fly-through animation & calm blue frontier particles.

(function () {
  const runway = document.getElementById("scroll-runway");
  const layers = Array.from(document.querySelectorAll(".layer"));
  const dots = Array.from(document.querySelectorAll(".hud-dot"));
  const pctLabel = document.getElementById("hud-pct");
  const autoplayBtn = document.getElementById("autoplay-btn");
  const autoplayIcon = document.getElementById("autoplay-icon");
  const autoplayLabel = document.getElementById("autoplay-label");
  const canvas = document.getElementById("frontier-bg");
  const ctx = canvas.getContext("2d");

  const layerCount = layers.length;
  let targetProgress = 0;
  let currentProgress = 0;
  let autoplaying = false;
  let lastTimestamp = null;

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
