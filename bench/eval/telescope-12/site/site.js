/* Shared helpers for the telescope benchmark pages: navigation, tooltips,
   number formats and four chart forms (lines, scatter, HTML bars, stacks). */
window.TB = (() => {
  const PAGES = [
    ['index.html', 'Overview'], ['traces.html', 'Per trace'], ['composition.html', 'Composition'],
    ['ablation.html', 'Techniques'], ['levels.html', 'Codecs and levels'], ['variants.html', 'Dedup, blocks, index'],
    ['threads.html', 'Threads']];
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const f1 = x => x.toFixed(1), f2 = x => x.toFixed(2), f0 = x => Math.round(x).toLocaleString('en-US');
  const gb = x => (x / 1e9).toFixed(2) + ' GB', mb = x => (x / 1e6).toFixed(1) + ' MB';
  const pct = x => (x > 0 ? '+' : '') + x.toFixed(1) + '%';
  const mem = m => m < 1024 ? m + ' MiB' : (m / 1024).toFixed(2) + ' GiB';

  function nav(cur) {
    const n = document.createElement('nav');
    n.className = 'site';
    n.setAttribute('aria-label', 'Benchmark pages');
    n.innerHTML = '<div class="in">' + PAGES.map(([h, t]) =>
      `<a href="${h}"${h === cur ? ' aria-current="page"' : ''}>${t}</a>`).join('') + '</div>';
    document.body.prepend(n);
  }

  let tipEl;
  function show(e, html) {
    if (!tipEl) { tipEl = document.createElement('div'); tipEl.className = 'tip'; tipEl.hidden = true; document.body.append(tipEl); }
    tipEl.innerHTML = html; tipEl.hidden = false;
    const x = Math.min(e.clientX + 14, innerWidth - tipEl.offsetWidth - 8), y = Math.min(e.clientY + 14, innerHeight - tipEl.offsetHeight - 8);
    tipEl.style.left = x + 'px'; tipEl.style.top = y + 'px';
  }
  const hide = () => { if (tipEl) tipEl.hidden = true; };
  function hover(root, sel, fn) {
    root.querySelectorAll(sel).forEach(el => {
      el.addEventListener('mousemove', e => show(e, fn(el)));
      el.addEventListener('mouseleave', hide);
    });
  }

  function fig(el, draw) { const ro = new ResizeObserver(() => draw(el.clientWidth, el.clientHeight)); ro.observe(el); return () => draw(el.clientWidth, el.clientHeight); }

  // scale: {min,max,log}
  function scale(s, a, b) {
    if (s.log) { const l0 = Math.log10(s.min), l1 = Math.log10(s.max); return v => a + (Math.log10(v) - l0) / (l1 - l0) * (b - a); }
    return v => a + (v - s.min) / (s.max - s.min) * (b - a);
  }

  function axes(W, H, m, X, Y, o) {
    let s = '';
    o.y.ticks.forEach(v => s += `<line x1="${m.l}" x2="${W - m.r}" y1="${Y(v)}" y2="${Y(v)}" stroke="var(--line)"/><text x="${m.l - 8}" y="${Y(v) + 4}" text-anchor="end">${o.y.fmt(v)}</text>`);
    const xt = W < 520 && o.x.ticks.length > 5 ? o.x.ticks.filter((_, i) => i % 2 === 0) : o.x.ticks;
    xt.forEach(v => s += `<line x1="${X(v)}" x2="${X(v)}" y1="${H - m.b}" y2="${H - m.b + 5}" stroke="var(--line2)"/><text x="${X(v)}" y="${H - m.b + 20}" text-anchor="middle">${o.x.fmt(v)}</text>`);
    s += `<line x1="${m.l}" x2="${W - m.r}" y1="${H - m.b}" y2="${H - m.b}" stroke="var(--line2)"/>`;
    if (o.x.title) s += `<text x="${(m.l + W - m.r) / 2}" y="${H - 4}" text-anchor="middle">${o.x.title}</text>`;
    return s;
  }

  const SHAPE = {
    circle: (x, y, r) => `<circle cx="${x}" cy="${y}" r="${r}"`,
    square: (x, y, r) => `<rect x="${x - r * .9}" y="${y - r * .9}" width="${r * 1.8}" height="${r * 1.8}"`,
    triangle: (x, y, r) => `<path d="M${x},${y - r * 1.15}L${x + r * 1.1},${y + r * .75}L${x - r * 1.1},${y + r * .75}Z"`
  };

  // o: {x,y scales+ticks, points:[{x,y,color,shape,hollow,label,lx,ly,anchor,tip,strong}], frontier:[[x,y]...], m}
  function scatter(el, o) {
    return fig(el, (W, H) => {
      const m = Object.assign({ l: 46, r: 18, t: 14, b: 44 }, o.m || {});
      const X = scale(o.x, m.l, W - m.r), Y = scale(o.y, H - m.b, m.t);
      let s = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(o.aria || '')}">` + axes(W, H, m, X, Y, o);
      if (o.frontier) s += `<path d="${o.frontier.map((p, i) => (i ? 'L' : 'M') + X(p[0]) + ',' + Y(p[1])).join('')}" fill="none" stroke="var(--line2)" stroke-width="1.5" stroke-dasharray="5 4"/>`;
      o.points.forEach((p, i) => {
        const x = X(p.x), y = Y(p.y), r = p.r || 6;
        s += SHAPE[p.shape || 'circle'](x, y, r) + ` fill="${p.hollow ? 'var(--raised)' : `var(${p.color})`}" stroke="${p.hollow ? `var(${p.color})` : 'var(--raised)'}" stroke-width="2"/>`;
        if (p.label && (W >= 480 || p.strong)) s += `<text x="${x + (p.lx ?? 9)}" y="${y + (p.ly ?? 4)}" text-anchor="${p.anchor || 'start'}"${p.strong ? ' class="ink"' : ''}>${esc(p.label)}</text>`;
        s += `<circle cx="${x}" cy="${y}" r="13" fill="transparent" data-i="${i}"/>`;
      });
      el.innerHTML = s + '</svg>';
      hover(el, '[data-i]', t => o.points[t.dataset.i].tip);
    });
  }

  // o: {x,y, series:[{name,color,dash,pts:[[x,y,tipHtml]]}], m, endLabels}
  function lines(el, o) {
    return fig(el, (W, H) => {
      const m = Object.assign({ l: 46, r: o.endLabels && W >= 520 ? 96 : 16, t: 14, b: 44 }, o.m || {});
      const X = scale(o.x, m.l, W - m.r), Y = scale(o.y, H - m.b, m.t);
      let s = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(o.aria || '')}">` + axes(W, H, m, X, Y, o);
      o.series.forEach((se, k) => {
        s += `<polyline fill="none" stroke="var(${se.color})" stroke-width="2" stroke-linejoin="round"${se.dash ? ' stroke-dasharray="6 4"' : ''} points="${se.pts.map(p => X(p[0]) + ',' + Y(p[1])).join(' ')}"/>`;
        if (o.marks !== false) se.pts.forEach(p => s += `<circle cx="${X(p[0])}" cy="${Y(p[1])}" r="4" fill="var(${se.color})" stroke="var(--raised)" stroke-width="2"/>`);
        if (o.endLabels && W >= 520) { const p = se.pts[se.pts.length - 1]; s += `<text x="${X(p[0]) + 9}" y="${Y(p[1]) + 4 + (se.ldy || 0)}">${esc(se.name)}</text>`; }
      });
      s += `<line class="xh" x1="0" x2="0" y1="${m.t}" y2="${H - m.b}" stroke="var(--line2)" visibility="hidden"/><rect class="hit" x="${m.l}" y="${m.t}" width="${W - m.l - m.r}" height="${H - m.t - m.b}" fill="transparent"/>`;
      el.innerHTML = s + '</svg>';
      const xs = [...new Set(o.series.flatMap(se => se.pts.map(p => p[0])))].sort((a, b) => a - b);
      const hit = el.querySelector('.hit'), xh = el.querySelector('.xh');
      hit.addEventListener('mousemove', e => {
        const bx = el.getBoundingClientRect(), px = e.clientX - bx.left;
        let best = xs[0]; xs.forEach(v => { if (Math.abs(X(v) - px) < Math.abs(X(best) - px)) best = v; });
        xh.setAttribute('x1', X(best)); xh.setAttribute('x2', X(best)); xh.setAttribute('visibility', 'visible');
        show(e, `<b>${o.x.fmt(best)}</b><br>` + o.series.map(se => { const p = se.pts.find(q => q[0] === best); return p ? `${esc(se.name)}: ${p[2] || o.y.fmt(p[1])}` : ''; }).filter(Boolean).join('<br>'));
      });
      hit.addEventListener('mouseleave', () => { xh.setAttribute('visibility', 'hidden'); hide(); });
    });
  }

  // rows: [{label, value, color, text, tip, hl, sub}] ; o: {max, ref:{value,label}}
  function bars(el, rows, o = {}) {
    const max = o.max || Math.max(...rows.filter(r => !r.sub).map(r => r.value));
    el.classList.add('bars');
    el.innerHTML = rows.map((r, i) => r.sub ? `<div class="sub">${esc(r.sub)}</div>` :
      `<div class="row${r.hl ? ' hl' : ''}" data-i="${i}"><span>${esc(r.label)}</span><div class="track">${o.ref ? `<div class="ref" style="left:${o.ref.value / max * 100}%" title="${esc(o.ref.label)}"></div>` : ''}<div class="bar" style="width:${Math.max(0.4, r.value / max * 100)}%;background:var(${r.color || '--d1'})"></div></div><span class="v">${r.text}</span></div>`).join('');
    hover(el, '[data-i]', t => rows[t.dataset.i].tip || `${esc(rows[t.dataset.i].label)}: ${rows[t.dataset.i].text}`);
  }

  function table(el, head, rows, hl) {
    el.innerHTML = `<thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>` +
      rows.map((r, i) => `<tr${hl && hl(i) ? ' class="hl"' : ''}>${r.map(c => `<td${c && c.win ? ' class="win"' : ''}>${c && c.v !== undefined ? c.v : c}</td>`).join('')}</tr>`).join('') + '</tbody>';
  }

  function tabs(el, names, on) {
    el.innerHTML = names.map((n, i) => `<button type="button" aria-pressed="${i === 0}">${esc(n)}</button>`).join('');
    const bs = [...el.querySelectorAll('button')];
    bs.forEach((b, i) => b.addEventListener('click', () => { bs.forEach((x, j) => x.setAttribute('aria-pressed', i === j)); on(i); }));
  }

  async function data() { const r = await fetch('eval.json'); return r.json(); }

  return { nav, show, hide, hover, fig, scale, scatter, lines, bars, table, tabs, data, esc, f0, f1, f2, gb, mb, pct, mem };
})();
