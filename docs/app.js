// Sopdu 3D Z-axis scroll-driven fly-through animation & frontier particle field.

(function () {
  const runway = document.getElementById("scroll-runway");
  const layers = Array.from(document.querySelectorAll(".layer"));
  const dots = Array.from(document.querySelectorAll(".hud-dot"));
  const pctLabel = document.getElementById("hud-pct");
  const canvas = document.getElementById("frontier-bg");
  const ctx = canvas.getContext("2d");

  const layerCount = layers.length;
  let targetProgress = 0;
  let currentProgress = 0;

  // Starfield / Frontier particles
  const particles = Array.from({ length: 120 }, () => ({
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

  function updateTargetScroll() {
    const maxScroll = Math.max(1, runway.offsetHeight - window.innerHeight);
    targetProgress = Math.min(1, Math.max(0, window.scrollY / maxScroll));
  }
  window.addEventListener("scroll", updateTargetScroll, { passive: true });
  updateTargetScroll();

  // Clickable HUD dots & navbar links to jump smoothly to any layer
  function jumpToLayer(index) {
    const maxScroll = Math.max(1, runway.offsetHeight - window.innerHeight);
    const targetY = (index / (layerCount - 1)) * maxScroll;
    window.scrollTo({ top: targetY, behavior: "smooth" });
  }

  dots.forEach((dot, idx) => {
    dot.addEventListener("click", () => jumpToLayer(idx));
  });

  document.querySelectorAll("[data-jump]").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.preventDefault();
      const idx = parseInt(el.getAttribute("data-jump"), 10);
      if (!Number.isNaN(idx)) jumpToLayer(idx);
    });
  });

  function renderFrame() {
    const prev = currentProgress;
    currentProgress += (targetProgress - currentProgress) * 0.085;
    const velocity = Math.abs(currentProgress - prev) * 60;

    // 1. Update 3D Z-axis layers
    const activeFloat = currentProgress * (layerCount - 1);
    const nearestIdx = Math.round(activeFloat);

    layers.forEach((layer, idx) => {
      const delta = activeFloat - idx; // <0: approaching from distance, 0: focus, >0: flying past camera

      let opacity = 0;
      let translateZ = 0;
      let scale = 1;
      let blur = 0;

      if (delta < 0) {
        // Approaching from deep background
        const t = Math.min(1, -delta);
        opacity = Math.max(0, 1 - t * 1.35);
        translateZ = -t * 780;
        scale = Math.max(0.45, 1 - t * 0.45);
        blur = t * 5;
      } else {
        // Zooming past camera toward viewer (GTA 6 fly-through feel)
        const t = Math.min(1, delta);
        opacity = Math.max(0, 1 - t * 1.45);
        translateZ = t * 580;
        scale = 1 + t * 1.35;
        blur = t * 6;
      }

      layer.style.opacity = opacity.toFixed(3);
      layer.style.transform = `translate3d(0, 0, ${translateZ.toFixed(1)}px) scale(${scale.toFixed(3)})`;
      layer.style.filter = blur > 0.2 ? `blur(${blur.toFixed(1)}px)` : "none";

      if (Math.abs(delta) < 0.35) {
        layer.classList.add("is-active");
      } else {
        layer.classList.remove("is-active");
      }
    });

    // 2. Update HUD dots & percentage
    dots.forEach((d, idx) => d.classList.toggle("active", idx === nearestIdx));
    if (pctLabel) {
      pctLabel.textContent = `${Math.round(currentProgress * 100)}%`;
    }

    // 3. Render frontier particle warp
    const w = canvas.width;
    const h = canvas.height;
    const cx = w * 0.5;
    const cy = h * 0.5;
    ctx.clearRect(0, 0, w, h);

    const speed = 0.0012 + Math.min(0.025, velocity * 0.03);
    for (const p of particles) {
      p.z -= speed;
      if (p.z <= 0.02) {
        p.x = (Math.random() - 0.5) * 2;
        p.y = (Math.random() - 0.5) * 2;
        p.z = 1;
      }
      const sx = cx + (p.x / p.z) * (w * 0.45);
      const sy = cy + (p.y / p.z) * (h * 0.45);
      const radius = Math.max(0.6, (1 - p.z) * 2.4);
      const alpha = Math.min(0.75, (1 - p.z) * 0.9);

      ctx.beginPath();
      ctx.arc(sx, sy, radius, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(96, 165, 250, ${alpha.toFixed(2)})`;
      ctx.fill();
    }

    requestAnimationFrame(renderFrame);
  }

  requestAnimationFrame(renderFrame);
})();
