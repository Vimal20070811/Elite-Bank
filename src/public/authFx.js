/**
 * Full-page cursor movement & drag animation controller for the Elite Bank auth screen.
 * Uses GPU-friendly canvas + CSS custom properties without altering page layout.
 * Respects prefers-reduced-motion and pauses automatically when the auth screen is hidden.
 */
export function initAuthEffects() {
  const authScreen = document.getElementById('auth-screen');
  const canvas = document.getElementById('auth-fx-canvas');
  const showcase = document.querySelector('.hero-showcase');
  const authCard = document.querySelector('.auth-card');
  const cursorDot = document.querySelector('.auth-cursor-ring');
  const orbs = Array.from(document.querySelectorAll('.auth-full-bg .hero-orb'));

  if (!authScreen || !canvas) return;
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reducedMotion) return;

  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let dpr = 1;
  let rafId = null;
  let lastTime = performance.now();

  // Pointer tracking (raw + smoothly interpolated)
  let pointerInside = false;
  let isDragging = false;
  let targetX = window.innerWidth * 0.5;
  let targetY = window.innerHeight * 0.5;
  let smoothX = targetX;
  let smoothY = targetY;
  let lastTrailX = targetX;
  let lastTrailY = targetY;
  let lastDragX = targetX;
  let lastDragY = targetY;

  // Dynamic effect pools
  const particles = [];
  const moveTrail = [];
  const dragRibbon = [];
  const sparks = [];
  const ripples = [];

  function seedParticles() {
    particles.length = 0;
    const count = Math.min(46, Math.max(20, Math.round((width * height) / 34000)));
    for (let i = 0; i < count; i++) {
      particles.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.34,
        vy: -0.14 - Math.random() * 0.28,
        r: 1.2 + Math.random() * 2.4,
        alpha: 0.16 + Math.random() * 0.35,
        hue: i % 5 === 0 ? '56, 189, 248' : i % 7 === 0 ? '251, 191, 36' : '52, 211, 153',
      });
    }
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    seedParticles();
  }

  function spawnRipple(x, y, maxRadius = 68, strong = false) {
    ripples.push({
      x,
      y,
      r: 8,
      maxR: maxRadius,
      life: 1,
      speed: strong ? 150 : 115,
      color: strong ? '52, 211, 153' : '110, 231, 183',
      lineWidth: strong ? 2.4 : 1.5,
    });
  }

  function spawnSparks(x, y, dx, dy, count = 3) {
    for (let i = 0; i < count; i++) {
      const angle = Math.atan2(-dy, -dx) + (Math.random() - 0.5) * 1.4;
      const speed = 0.6 + Math.random() * 2.6;
      sparks.push({
        x,
        y,
        vx: Math.cos(angle) * speed + (Math.random() - 0.5) * 0.8,
        vy: Math.sin(angle) * speed + (Math.random() - 0.5) * 0.8,
        r: 1.4 + Math.random() * 2.2,
        life: 1,
        decay: 0.025 + Math.random() * 0.025,
        color: Math.random() > 0.3 ? '52, 211, 153' : '125, 211, 252',
      });
    }
    if (sparks.length > 140) sparks.splice(0, sparks.length - 140);
  }

  function updateCssVars() {
    authScreen.style.setProperty('--mx', `${smoothX.toFixed(1)}px`);
    authScreen.style.setProperty('--my', `${smoothY.toFixed(1)}px`);

    const nx = (smoothX / Math.max(1, width)) * 2 - 1; // -1..1
    const ny = (smoothY / Math.max(1, height)) * 2 - 1;

    if (cursorDot) {
      cursorDot.style.transform = `translate3d(${smoothX.toFixed(1)}px, ${smoothY.toFixed(1)}px, 0) translate(-50%, -50%) scale(${isDragging ? 1.55 : 1})`;
    }

    // Subtle parallax on ambient orbs (pure transform, zero layout shift)
    orbs.forEach((orb, idx) => {
      const strength = (idx + 1) * 14;
      orb.style.setProperty('--px', `${(nx * strength).toFixed(1)}px`);
      orb.style.setProperty('--py', `${(ny * strength).toFixed(1)}px`);
    });

    // Subtle 3D parallax tilt on the floating Elite Bank showcase card
    if (showcase) {
      showcase.style.setProperty('--tilt-x', `${(-ny * 7).toFixed(2)}deg`);
      showcase.style.setProperty('--tilt-y', `${(nx * 8).toFixed(2)}deg`);
      showcase.style.setProperty('--pill-x', `${(nx * 10).toFixed(1)}px`);
      showcase.style.setProperty('--pill-y', `${(ny * 8).toFixed(1)}px`);
    }

    // Subtle interactive sheen border on the auth card
    if (authCard) {
      const rect = authCard.getBoundingClientRect();
      authCard.style.setProperty('--card-mx', `${(smoothX - rect.left).toFixed(1)}px`);
      authCard.style.setProperty('--card-my', `${(smoothY - rect.top).toFixed(1)}px`);
    }
  }

  function step(now) {
    if (authScreen.hidden) {
      rafId = null;
      return;
    }

    const dt = Math.min(0.05, (now - lastTime) / 1000);
    lastTime = now;

    // Smooth cursor interpolation
    const ease = isDragging ? 0.36 : 0.16;
    smoothX += (targetX - smoothX) * ease;
    smoothY += (targetY - smoothY) * ease;

    updateCssVars();
    ctx.clearRect(0, 0, width, height);

    // 1. Ambient drifting particles + gentle cursor interaction
    for (const p of particles) {
      p.x += p.vx;
      p.y += p.vy;

      if (pointerInside) {
        const dx = p.x - smoothX;
        const dy = p.y - smoothY;
        const dist = Math.hypot(dx, dy);
        if (dist > 0.1 && dist < 130) {
          const push = ((130 - dist) / 130) * (isDragging ? 1.8 : 0.65);
          p.x += (dx / dist) * push;
          p.y += (dy / dist) * push;
        }
      }

      if (p.y < -12) { p.y = height + 12; p.x = Math.random() * width; }
      if (p.x < -12) p.x = width + 12;
      if (p.x > width + 12) p.x = -12;

      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(${p.hue}, ${p.alpha})`;
      ctx.fill();
    }

    // 2. Soft connecting lines between close particles near cursor
    if (pointerInside) {
      for (let i = 0; i < particles.length; i++) {
        const a = particles[i];
        const da = Math.hypot(a.x - smoothX, a.y - smoothY);
        if (da > 180) continue;
        const lineAlpha = (1 - da / 180) * (isDragging ? 0.3 : 0.16);
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(smoothX, smoothY);
        ctx.strokeStyle = `rgba(52, 211, 153, ${lineAlpha.toFixed(3)})`;
        ctx.lineWidth = 1;
        ctx.stroke();
      }
    }

    // 3. Soft cursor movement trail dots
    for (let i = moveTrail.length - 1; i >= 0; i--) {
      const t = moveTrail[i];
      t.life -= dt * 2.2;
      if (t.life <= 0) {
        moveTrail.splice(i, 1);
        continue;
      }
      ctx.beginPath();
      ctx.arc(t.x, t.y, t.r * t.life, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(52, 211, 153, ${(t.life * 0.28).toFixed(3)})`;
      ctx.fill();
    }

    // 4. Glowing cursor drag ribbon
    for (let i = dragRibbon.length - 1; i >= 0; i--) {
      const pt = dragRibbon[i];
      pt.life -= dt * 1.9;
      if (pt.life <= 0) {
        dragRibbon.splice(i, 1);
      }
    }
    if (dragRibbon.length > 1) {
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';
      for (let i = 1; i < dragRibbon.length; i++) {
        const prev = dragRibbon[i - 1];
        const curr = dragRibbon[i];
        if (Math.hypot(curr.x - prev.x, curr.y - prev.y) > 90) continue;
        const alpha = Math.min(prev.life, curr.life);
        // Outer glow stroke
        ctx.beginPath();
        ctx.moveTo(prev.x, prev.y);
        ctx.lineTo(curr.x, curr.y);
        ctx.strokeStyle = `rgba(16, 185, 129, ${(alpha * 0.35).toFixed(3)})`;
        ctx.lineWidth = 14 * alpha;
        ctx.stroke();
        // Crisp inner core stroke
        ctx.beginPath();
        ctx.moveTo(prev.x, prev.y);
        ctx.lineTo(curr.x, curr.y);
        ctx.strokeStyle = `rgba(167, 243, 208, ${(alpha * 0.9).toFixed(3)})`;
        ctx.lineWidth = 3.5 * alpha;
        ctx.stroke();
      }
    }

    // 5. Drag sparks
    for (let i = sparks.length - 1; i >= 0; i--) {
      const s = sparks[i];
      s.x += s.vx;
      s.y += s.vy;
      s.vx *= 0.96;
      s.vy *= 0.96;
      s.life -= s.decay;
      if (s.life <= 0) {
        sparks.splice(i, 1);
        continue;
      }
      ctx.beginPath();
      ctx.arc(s.x, s.y, s.r * s.life, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(${s.color}, ${(s.life * 0.85).toFixed(3)})`;
      ctx.fill();
    }

    // 6. Click / drag-start / release ripples
    for (let i = ripples.length - 1; i >= 0; i--) {
      const rp = ripples[i];
      rp.r += rp.speed * dt;
      rp.life = Math.max(0, 1 - rp.r / rp.maxR);
      if (rp.life <= 0) {
        ripples.splice(i, 1);
        continue;
      }
      ctx.beginPath();
      ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(${rp.color}, ${(rp.life * 0.65).toFixed(3)})`;
      ctx.lineWidth = rp.lineWidth * rp.life;
      ctx.stroke();
    }

    rafId = requestAnimationFrame(step);
  }

  function ensureRunning() {
    if (!authScreen.hidden && rafId === null) {
      lastTime = performance.now();
      rafId = requestAnimationFrame(step);
    }
  }

  // Event listeners scoped cleanly to the auth screen
  authScreen.addEventListener('pointermove', (e) => {
    pointerInside = true;
    targetX = e.clientX;
    targetY = e.clientY;
    authScreen.classList.add('pointer-active');

    const distMove = Math.hypot(e.clientX - lastTrailX, e.clientY - lastTrailY);
    if (distMove > 9) {
      moveTrail.push({ x: e.clientX, y: e.clientY, r: 4.5, life: 1 });
      if (moveTrail.length > 34) moveTrail.shift();
      lastTrailX = e.clientX;
      lastTrailY = e.clientY;
    }

    if (isDragging) {
      const dx = e.clientX - lastDragX;
      const dy = e.clientY - lastDragY;
      if (Math.hypot(dx, dy) > 4) {
        dragRibbon.push({ x: e.clientX, y: e.clientY, life: 1 });
        if (dragRibbon.length > 60) dragRibbon.shift();
        spawnSparks(e.clientX, e.clientY, dx, dy, 2);
        lastDragX = e.clientX;
        lastDragY = e.clientY;
      }
    }

    ensureRunning();
  }, { passive: true });

  authScreen.addEventListener('pointerdown', (e) => {
    pointerInside = true;
    isDragging = true;
    targetX = e.clientX;
    targetY = e.clientY;
    lastDragX = e.clientX;
    lastDragY = e.clientY;
    authScreen.classList.add('pointer-dragging');
    dragRibbon.push({ x: e.clientX, y: e.clientY, life: 1 });
    spawnRipple(e.clientX, e.clientY, 82, true);
    spawnSparks(e.clientX, e.clientY, 0, -1, 6);
    ensureRunning();
  }, { passive: true });

  const endDrag = (e) => {
    if (!isDragging) return;
    isDragging = false;
    authScreen.classList.remove('pointer-dragging');
    if (e && typeof e.clientX === 'number') {
      spawnRipple(e.clientX, e.clientY, 58, false);
    }
  };

  window.addEventListener('pointerup', endDrag, { passive: true });
  window.addEventListener('pointercancel', endDrag, { passive: true });

  authScreen.addEventListener('pointerleave', () => {
    pointerInside = false;
    authScreen.classList.remove('pointer-active');
  });

  window.addEventListener('resize', resize, { passive: true });

  // Observe hidden attribute changes so animation stops immediately after login
  const observer = new MutationObserver(() => {
    if (!authScreen.hidden) {
      resize();
      ensureRunning();
    }
  });
  observer.observe(authScreen, { attributes: true, attributeFilter: ['hidden'] });

  resize();
  ensureRunning();
}
