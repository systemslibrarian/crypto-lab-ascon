/**
 * The exhibit strip: a numbered jump menu to every exhibit, then the Challenge.
 * It marks the link of the exhibit being read with aria-current="true".
 */
const ITEMS: ReadonlyArray<{ id: string; title: string }> = [
  { id: 'exhibit-sponge', title: 'The Sponge Construction' },
  { id: 'exhibit-diffusion', title: 'The Avalanche' },
  { id: 'exhibit-aead', title: 'AEAD Encryption' },
  { id: 'exhibit-nonce', title: 'Nonce Reuse' },
  { id: 'exhibit-hash', title: 'Ascon-Hash256' },
  { id: 'exhibit-xof', title: 'Ascon-XOF128' },
  { id: 'exhibit-compare', title: 'Ascon vs AES-GCM vs ChaCha20-Poly1305' },
  { id: 'exhibit-iot', title: 'Why Ascon for IoT?' },
  { id: 'exhibit-bench', title: 'Benchmark' },
  { id: 'exhibit-quiz', title: 'Check Yourself' },
  { id: 'challenge', title: 'Challenge' },
];

export function stripHtml(): string {
  const items = ITEMS.map(({ id, title }, index) => {
    const number = String(index + 1).padStart(2, '0');
    return `<li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${number}</span> ${title}</a></li>`;
  }).join('\n      ');
  return `<nav class="exhibit-strip" aria-label="Exhibits">
    <ol role="list">
      ${items}
    </ol>
  </nav>`;
}

/** Two panels in one row of the grid share a top edge, give or take the entrance animation. */
const SAME_ROW = 12;

export function wireStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));

  const mark = (): void => {
    // A strip link lands its panel just under the sticky top bar (scroll-margin-top in style.css).
    const line = (document.querySelector('.cl-topbar')?.getBoundingClientRect().bottom ?? 0) + 32;
    let current: HTMLAnchorElement | null = null;
    let currentTop = Number.NEGATIVE_INFINITY;
    for (const link of links) {
      const top = document.getElementById(link.hash.slice(1))?.getBoundingClientRect().top;
      if (top === undefined || top > line) continue;
      // The first panel of the last row reached, unless the reader asked for another one in that row.
      const newRow = top > currentTop + SAME_ROW;
      if (newRow || link.hash === location.hash) current = link;
      if (newRow) currentTop = top;
    }
    for (const link of links) {
      if (link === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
  };

  // Browsers fire scroll at most once per frame, so mark needs no throttle.
  window.addEventListener('scroll', mark, { passive: true });
  window.addEventListener('resize', mark);
  window.addEventListener('hashchange', mark);

  // The panels are drawn by script, so a link to one of them needs a second look once they exist.
  // The Challenge handles its own links.
  if (location.hash !== '#challenge' && links.some((link) => link.hash === location.hash)) {
    document.getElementById(location.hash.slice(1))?.scrollIntoView();
  }
  mark();
}
