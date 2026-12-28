// Globe - a spinning world with a red line from each recent attacker to my server.
// d3 does the map maths, and it all gets drawn on a <canvas> so it stays smooth.
// app.js calls Globe.update(attacks) every time new data comes in.

const Globe = (() => {
  // where my server is. only the region (Oracle's Toronto data centre), not the real address
  const TRAP = [-79.4, 43.7];             // [longitude, latitude]
  const ARCS = 40;                        // how many of the newest attacks get a line
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;

  const canvas = document.getElementById('globe-canvas');
  const ctx = canvas.getContext('2d');
  const projection = d3.geoOrthographic().clipAngle(90);   // clipAngle hides the back of the globe
  const path = d3.geoPath(projection, ctx);
  const grid = d3.geoGraticule10();

  let land = null;        // world outline, loaded below
  let spots = [];         // one dot per attacker location, sized by how many attacks
  let arcs = [];          // the newest attacks, drawn as lines travelling to the trap
  let rotate = [60, -25]; // start looking at the Atlantic so Europe and North America are both visible
  let size = 0;
  let drag = null;

  // world map outline (public dataset, part of the world-atlas package)
  fetch('https://cdn.jsdelivr.net/npm/world-atlas@2/land-110m.json')
    .then(r => r.json())
    .then(t => { land = topojson.feature(t, t.objects.land); });

  // keep the canvas sharp on retina screens and fit it to its box
  function resize() {
    size = Math.min(canvas.parentElement.clientWidth, 620);
    const dpr = window.devicePixelRatio || 1;
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    canvas.style.width = canvas.style.height = size + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    projection.scale(size / 2 - 4).translate([size / 2, size / 2]);
  }
  addEventListener('resize', resize);
  resize();

  // drag to spin it by hand
  canvas.addEventListener('pointerdown', e => { drag = [e.clientX, e.clientY, ...rotate]; canvas.setPointerCapture(e.pointerId); });
  canvas.addEventListener('pointermove', e => {
    if (!drag) return;
    rotate = [drag[2] + (e.clientX - drag[0]) * 0.4, Math.max(-60, Math.min(60, drag[3] - (e.clientY - drag[1]) * 0.4))];
  });
  canvas.addEventListener('pointerup', () => { drag = null; });

  // is a point on the side of the globe facing me?
  const facing = p => d3.geoDistance(p, [-rotate[0], -rotate[1]]) < Math.PI / 2;

  function update(attacks) {
    const located = attacks.filter(a => a.lat !== null && a.lon !== null);

    // group by location so 50 attacks from one city are one bigger dot, not 50 dots on top of each other
    const groups = new Map();
    for (const a of located) {
      const key = a.lat + ',' + a.lon;
      if (!groups.has(key)) groups.set(key, { at: [a.lon, a.lat], n: 0 });
      groups.get(key).n++;
    }
    spots = [...groups.values()];

    // attacks.json is newest first, so the first ARCS are the latest. each one starts a bit after the last
    arcs = located.slice(0, ARCS).map((a, i) => ({
      line: d3.geoInterpolate([a.lon, a.lat], TRAP),
      delay: i * 450,
    }));

    document.getElementById('globe-note').textContent =
      `${located.length} recent attacks from ${spots.length} places · lines show the latest ${arcs.length}`;
  }

  function draw(time) {
    if (!drag && !still) rotate[0] += 0.06;   // slow spin
    projection.rotate(rotate);
    ctx.clearRect(0, 0, size, size);

    // ocean, grid lines, land
    ctx.beginPath(); path({ type: 'Sphere' }); ctx.fillStyle = '#0e0d12'; ctx.fill();
    ctx.beginPath(); path(grid); ctx.strokeStyle = '#1c1b22'; ctx.lineWidth = 0.6; ctx.stroke();
    if (land) { ctx.beginPath(); path(land); ctx.fillStyle = '#2a2830'; ctx.fill(); }

    // attack lines: each one draws itself from the attacker to the trap, then fades, on a loop
    const loop = ARCS * 450;
    ctx.lineWidth = 1.3;
    for (const a of arcs) {
      const p = (((time - a.delay) % loop) + loop) % loop / 2200;   // 0 to 1 = drawing, 1 to 1.5 = fading
      if (p > 1.5) continue;
      const end = Math.min(p, 1);
      const points = d3.range(0, 25).map(i => a.line(end * i / 24));
      ctx.globalAlpha = p <= 1 ? 0.9 : 1 - (p - 1) * 2;
      ctx.beginPath(); path({ type: 'LineString', coordinates: points });
      ctx.strokeStyle = '#c3142f'; ctx.stroke();
    }
    ctx.globalAlpha = 1;

    // attacker dots, bigger = more attacks from there
    ctx.fillStyle = '#e9e4dc';
    for (const s of spots) {
      if (!facing(s.at)) continue;
      const [x, y] = projection(s.at);
      ctx.beginPath(); ctx.arc(x, y, 1.5 + Math.sqrt(s.n) * 0.9, 0, 2 * Math.PI); ctx.fill();
    }

    // the trap itself, a pulsing green dot
    if (facing(TRAP)) {
      const [x, y] = projection(TRAP);
      const pulse = still ? 0 : (time % 1600) / 1600;
      ctx.beginPath(); ctx.arc(x, y, 4 + pulse * 14, 0, 2 * Math.PI);
      ctx.strokeStyle = `rgba(11,160,70,${1 - pulse})`; ctx.lineWidth = 1.5; ctx.stroke();
      ctx.beginPath(); ctx.arc(x, y, 4, 0, 2 * Math.PI); ctx.fillStyle = '#0ba046'; ctx.fill();
    }

    requestAnimationFrame(draw);
  }
  requestAnimationFrame(draw);

  return { update };
})();