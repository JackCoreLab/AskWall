// Original AskWall artwork. Run with Node and sharp in an empty output folder.
// PNG and ICO files ship with the sources, so Cargo does not require Node.
const sharp = require(process.argv[2] || 'sharp');
const fs = require('node:fs');
const path = require('node:path');
const dir = process.argv[3] || __dirname;
const write = (name, data) => fs.writeFileSync(path.join(dir, name), data, {flag:'wx'});
// The window, executable and tray share one mark. Only the palette changes.
function app(paused) {
    const [top, middle, bottom] = paused
        ? ['#B6BAC1', '#888D95', '#555A65']
        : ['#FF962F', '#FF651C', '#E6390B'];
    // A single app inside two open network boundaries. The mark occupies
    // a centered 172 × 172 square, with a clear gap at tray sizes.
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">
  <defs>
    <linearGradient id="base" x1=".15" y1="0" x2=".85" y2="1">
      <stop stop-color="${top}"/><stop offset=".54" stop-color="${middle}"/>
      <stop offset="1" stop-color="${bottom}"/>
    </linearGradient>
  </defs>
  <rect x="8" y="8" width="240" height="240" rx="61" fill="url(#base)"/>
  <path fill="none" stroke="white" stroke-width="26" stroke-linecap="round"
    d="M101 55L69 74Q55 82 55 99V157Q55 174 69 182L101 201
       M155 55L187 74Q201 82 201 99V157Q201 174 187 182L155 201"/>
  <circle fill="white" cx="128" cy="128" r="28"/>
</svg>`;
}

// The toolbar uses a monochrome network glyph beside the status text.
const globe = '<g transform="rotate(-24 128 128)"><circle cx="128" cy="128" r="109"/><ellipse cx="128" cy="128" rx="46" ry="109"/><path d="M19 128H237"/></g>';
const smallGlobe = '<g transform="translate(1 1) scale(.0859375)" stroke-width="20">'+globe+'</g>';
const glyphs = {
    protect: smallGlobe,
    pause: smallGlobe,
    notify: '<path d="M9 20q3 3 6 0M12 3c-4 0-6 3-6 7 0 5-2.5 5-2.5 7h17C20.5 15 18 15 18 10c0-4-2-7-6-7Z"/>',
    muted: '<path d="M9 20q3 3 6 0M6 9c0 5-2.5 6-2.5 8h11M9 3.8A6 6 0 0 1 12 3c4 0 6 3 6 7q0 2 .5 3.5M3 3l18 18"/>',
    add: '<rect x="3" y="3" width="18" height="18" rx="5"/><path d="M12 8v8m-4-4h8"/>',
    rules: '<rect x="4" y="3" width="16" height="18" rx="3"/><path d="M8 8h8m-8 4h8m-8 4h4"/>',
    refresh: '<path d="M20 4v6h-6m6 0A8.3 8.3 0 1 0 20 15"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="m10 2-1 2.7-2 .9-2.6-.8-2 3.5 2 2.1v3.2l-2 2.1 2 3.5 2.6-.8 2 .9 1 2.7h4l1-2.7 2-.9 2.6.8 2-3.5-2-2.1v-3.2l2-2.1-2-3.5-2.6.8-2-.9L14 2Z"/>'
};
async function render() {
    for (const name of ['app','paused']) {
        const svg = app(name === 'paused');
        write(name+'.svg', svg+'\n');
        const sizes = [16,20,24,32,40,48,64,96,128,256];
        const header = Buffer.alloc(6 + sizes.length*16);
        header.writeUInt16LE(1,2);
        header.writeUInt16LE(sizes.length,4);
        const parts = [header];
        let offset = header.length;
        for (const [i,n] of sizes.entries()) {
            const png = await sharp(Buffer.from(svg),{density:288}).resize(n,n).png().toBuffer();
            const e = 6+i*16;
            header[e] = header[e+1] = n % 256;
            header.writeUInt16LE(1,e+4);
            header.writeUInt16LE(32,e+6);
            header.writeUInt32LE(png.length,e+8);
            header.writeUInt32LE(offset,e+12);
            parts.push(png);
            offset += png.length;
            if (n===256) write(name+'.png',png);
        }
        write(name+'.ico',Buffer.concat(parts));
    }
    for (const [name,drawing] of Object.entries(glyphs)) {
        const ink = name === 'pause' || name === 'muted' ? '#818794' : '#2682e8';
        const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="72" height="72" viewBox="0 0 24 24" stroke="'+ink+'" stroke-width="1.9" fill="none" stroke-linejoin="round" stroke-linecap="round">'+drawing+'</svg>';
        write(name+'.png',await sharp(Buffer.from(svg)).png().toBuffer());
    }
}
render().catch(error => { console.error(error); process.exitCode=1; });
