const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME_BIN || '/usr/bin/google-chrome', headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  try {
    const page = await browser.newPage();
    const errors = []; let sockets = 0;
    page.on('pageerror', error => errors.push(error.message));
    page.on('websocket', socket => { if (new URL(socket.url()).pathname.startsWith('/ws/')) sockets++; });
    await page.goto('http://127.0.0.1:5174');
    await page.locator('input[name=username]').fill('replay-admin');
    await page.locator('input[name=password]').fill('browser-test-password');
    await page.getByRole('button', { name: 'Sign in to workspace', exact: true }).click();
    await page.getByRole('button', { name: 'Remote sessions', exact: true }).click();
    await page.getByRole('button', { name: 'Replay', exact: true }).click();
    const dialog = page.getByRole('dialog', { name: 'Session #1 recording' });
    await dialog.getByRole('button', { name: 'Play', exact: true }).click();
    await delay(250); // Stop after img, before blob/end: never wait for an unfinished image.
    await dialog.getByRole('button', { name: 'Pause', exact: true }).click();
    const slider = dialog.getByRole('slider', { name: 'Recording position' });
    await slider.focus(); await page.keyboard.press('End');
    const play = dialog.getByRole('button', { name: 'Play', exact: true });
    const deadline = Date.now() + 10000;
    while (await play.isDisabled()) {
      if (Date.now() > deadline) throw new Error('Seek stalled on an unfinished image stream');
      await delay(50);
    }
    let pixel;
    const imageDeadline = Date.now() + 10000;
    do {
      pixel = await dialog.locator('canvas').evaluateAll(canvases => {
        const canvas = canvases.find(c => c.width >= 640 && c.height >= 480);
        return canvas ? Array.from(canvas.getContext('2d').getImageData(0, 0, 1, 1).data) : [];
      });
      if (pixel.join(',') === '255,0,0,255') break;
      await delay(50);
    } while (Date.now() < imageDeadline);
    if(pixel.join(',')!=='255,0,0,255'){console.error({position:await slider.inputValue(),max:await slider.getAttribute('max'),disabled:await play.isDisabled(),canvases:await dialog.locator('canvas').evaluateAll(cs=>cs.map(c=>({width:c.width,height:c.height}))),errors});await page.screenshot({path:'/tmp/securegate-replay-regression-failure.png',fullPage:true});}
    assert.deepEqual(pixel, [255, 0, 0, 255], 'Completed PNG must render after seeking across a partial stream');
    await slider.focus(); await page.keyboard.press('Home');
    while (await play.isDisabled()) await delay(50);
    await play.click(); await delay(1800);
    assert(Number(await slider.inputValue()) >= Number(await slider.getAttribute('max')) - .11,
      'Timed playback must advance past img to the later blob/end');
    assert.equal(await dialog.getByRole('button',{name:'Play',exact:true}).count(),1,'Timed playback must finish');
    assert.equal(sockets, 0, 'Replay must not open any remote connection');
    assert.deepEqual(errors, []);
    console.log('RDP image-stream playback, pause/seek and connection isolation passed.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
