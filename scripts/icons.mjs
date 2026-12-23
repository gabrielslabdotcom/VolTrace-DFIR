// Draw the app icons and the logo in the app from src-tauri/icons/source.
// Runs on a Mac with Google Chrome: node scripts/icons.mjs
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const icons = "src-tauri/icons";
const logo = `data:image/png;base64,${readFileSync(`${icons}/source/logo.png`, "base64")}`;
const svg = (name) => `data:image/svg+xml;base64,${Buffer.from(readFileSync(`${icons}/source/${name}.svg`, "utf8").replace('href="logo.png"', `href="${logo}"`)).toString("base64")}`;
const full = svg("icon-full"), small = svg("icon-small");
/** The orbits blur together below 64 pixels, so small icons show only the G. */
const picture = (size) => (size < 64 ? small : full);

const temp = mkdtempSync(join(tmpdir(), "voltrace-icons-"));
const chrome = spawn(CHROME, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${temp}/profile`, "--no-first-run", "--disable-background-networking", "about:blank"]);
try {
  const { port } = new URL(await new Promise((ready, fail) => {
    let text = "";
    chrome.on("error", fail);
    chrome.stderr.on("data", (part) => { text += part; const found = /ws:\/\/\S+/.exec(text); if (found) ready(found[0]); });
    setTimeout(() => fail(new Error("Chrome did not start.")), 15_000).unref();
  }));
  const page = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: "PUT" })).json();
  const socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((ready) => { socket.onopen = ready; });
  let last = 0;
  const waiting = new Map();
  socket.onmessage = ({ data }) => { const reply = JSON.parse(data); waiting.get(reply.id)?.(reply.result); };
  const evaluate = async (expression) => {
    const reply = await new Promise((ready) => { waiting.set(++last, ready); socket.send(JSON.stringify({ id: last, method: "Runtime.evaluate", params: { expression, awaitPromise: true, returnByValue: true } })); });
    if (reply.exceptionDetails) throw new Error(reply.exceptionDetails.exception?.description ?? "Drawing failed.");
    return Buffer.from(reply.result.value, "base64");
  };
  /** `crop` is the part of the picture to keep, `margin` the empty edge around it. Both are fractions. */
  const draw = (source, size, { margin = 0, crop = 1, raw = false } = {}) => evaluate(`(async () => {
    const image = new Image(); image.src = ${JSON.stringify(source)}; await image.decode();
    const canvas = new OffscreenCanvas(${size}, ${size}), context = canvas.getContext("2d");
    context.imageSmoothingQuality = "high";
    const inner = ${size} * ${1 - 2 * margin}, whole = inner / ${crop}, start = (${size} - whole) / 2;
    context.drawImage(image, start, start, whole, whole);
    const bytes = ${raw} ? context.getImageData(0, 0, ${size}, ${size}).data : new Uint8Array(await (await canvas.convertToBlob()).arrayBuffer());
    let text = ""; for (const byte of bytes) text += String.fromCharCode(byte);
    return btoa(text);
  })()`);

  const squares = [30, 44, 71, 89, 107, 142, 150, 284, 310].map((size) => [`Square${size}x${size}Logo`, size]);
  for (const [name, size] of [["32x32", 32], ["64x64", 64], ["128x128", 128], ["128x128@2x", 256], ["icon", 512], ["StoreLogo", 50], ...squares]) {
    writeFileSync(`${icons}/${name}.png`, await draw(picture(size), size));
  }

  // Mac icons have an empty edge of 100 in 1024 pixels.
  const set = join(temp, "icon.iconset");
  mkdirSync(set);
  for (const size of [16, 32, 128, 256, 512]) {
    writeFileSync(`${set}/icon_${size}x${size}.png`, await draw(picture(size), size, { margin: 100 / 1024 }));
    writeFileSync(`${set}/icon_${size}x${size}@2x.png`, await draw(picture(size * 2), size * 2, { margin: 100 / 1024 }));
  }
  execFileSync("iconutil", ["-c", "icns", set, "-o", `${icons}/icon.icns`]);

  const images = [];
  for (const size of [32, 16, 24, 48, 64, 256]) {
    images.push({ size, data: size === 256 ? await draw(picture(size), size) : bitmap(size, await draw(picture(size), size, { raw: true })) });
  }
  writeFileSync(`${icons}/icon.ico`, ico(images));
  writeFileSync("ui/public/logo.png", await draw(logo, 168, { crop: 590 / 1024 }));
} finally {
  const closed = new Promise((done) => chrome.once("close", done));
  chrome.kill();
  await closed;
  rmSync(temp, { recursive: true, force: true, maxRetries: 5 });
}

/** Windows reads only the 256 pixel image as PNG. The others are BGRA bitmaps, bottom row first. */
function bitmap(size, rgba) {
  const mask = Math.ceil(size / 32) * 4 * size;
  const out = Buffer.alloc(40 + size * size * 4 + mask);
  out.writeUInt32LE(40, 0); out.writeInt32LE(size, 4); out.writeInt32LE(size * 2, 8);
  out.writeUInt16LE(1, 12); out.writeUInt16LE(32, 14); out.writeUInt32LE(size * size * 4 + mask, 20);
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const from = (y * size + x) * 4, to = 40 + ((size - 1 - y) * size + x) * 4;
      out[to] = rgba[from + 2]; out[to + 1] = rgba[from + 1]; out[to + 2] = rgba[from]; out[to + 3] = rgba[from + 3];
    }
  }
  return out;
}

function ico(list) {
  const head = Buffer.alloc(6 + 16 * list.length);
  head.writeUInt16LE(1, 2); head.writeUInt16LE(list.length, 4);
  let offset = head.length;
  list.forEach(({ size, data }, at) => {
    const entry = 6 + 16 * at;
    head[entry] = head[entry + 1] = size % 256;
    head.writeUInt16LE(1, entry + 4); head.writeUInt16LE(32, entry + 6);
    head.writeUInt32LE(data.length, entry + 8); head.writeUInt32LE(offset, entry + 12);
    offset += data.length;
  });
  return Buffer.concat([head, ...list.map((item) => item.data)]);
}
