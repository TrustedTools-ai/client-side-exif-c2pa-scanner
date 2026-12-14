/**
 * client-side-exif-c2pa-scanner
 * Zero-dependency, read-only metadata scanner for JPEG, PNG and WebP images.
 * Maintained by TrustedTools.ai - https://github.com/trustedtools-ai/client-side-exif-c2pa-scanner
 *
 * Everything runs in the browser. Files are never uploaded anywhere.
 *
 * @license MIT
 */

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

/** JPEG "Start Of Frame" markers - these carry the pixel dimensions. */
const JPEG_SOF = new Set([0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF]);

/** TIFF/EXIF tag IDs used by the privacy audit. */
const TAG = {
  MAKE: 0x010F,        // Camera manufacturer (IFD0)
  MODEL: 0x0110,       // Camera model (IFD0)
  EXIF_IFD: 0x8769,    // Pointer to the Exif sub-IFD
  GPS_IFD: 0x8825,     // Pointer to the GPS sub-IFD
  LENS_MAKE: 0xA433,   // Exif sub-IFD
  LENS_MODEL: 0xA434,  // Exif sub-IFD
  BODY_SERIAL: 0xA431, // Camera body serial number (Exif sub-IFD)
  LENS_SERIAL: 0xA435, // Lens serial number (Exif sub-IFD)
  GPS_LAT: 0x0002,     // GPSLatitude (GPS sub-IFD)
  GPS_LON: 0x0004      // GPSLongitude (GPS sub-IFD)
};

/** Keyword signals searched for in metadata regions. Read-only string matching. */
const AI_KEYWORDS = [
  { re: /trainedAlgorithmicMedia/, signal: 'iptc:digitalSourceType=trainedAlgorithmicMedia' },
  { re: /compositeWithTrainedAlgorithmicMedia/, signal: 'iptc:digitalSourceType=compositeWithTrainedAlgorithmicMedia' },
  { re: /Adobe Firefly/i, signal: 'keyword:Adobe Firefly' },
  { re: /Generative Fill/i, signal: 'keyword:Generative Fill' },
  { re: /Midjourney/i, signal: 'keyword:Midjourney' },
  { re: /ComfyUI/i, signal: 'keyword:ComfyUI' },
  { re: /Stable Diffusion/i, signal: 'keyword:Stable Diffusion' },
  { re: /DALL[-\u00B7\s]?E/i, signal: 'keyword:DALL-E' }
];

const SUPPORTED_OUTPUT = ['image/jpeg', 'image/png', 'image/webp'];
const MAX_INFLATED_BYTES = 1024 * 1024; // safety cap when decompressing PNG zTXt/iTXt

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

const ascii = (b, s, e) => {
  let out = '';
  for (let i = s; i < e && i < b.length; i++) out += String.fromCharCode(b[i]);
  return out;
};
const latin1 = (b) => new TextDecoder('latin1').decode(b);
const utf8 = (b) => new TextDecoder('utf-8').decode(b);

/**
 * Normalises a File, Blob, ArrayBuffer or typed array into a Uint8Array.
 * @param {File|Blob|ArrayBuffer|ArrayBufferView} input
 * @returns {Promise<Uint8Array>}
 */
async function toBytes(input) {
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  if (typeof Blob !== 'undefined' && input instanceof Blob) {
    if (typeof input.arrayBuffer === 'function') return new Uint8Array(await input.arrayBuffer());
    return new Promise((resolve, reject) => { // FileReader fallback for older browsers
      const fr = new FileReader();
      fr.onload = () => resolve(new Uint8Array(fr.result));
      fr.onerror = () => reject(fr.error || new Error('FileReader failed.'));
      fr.readAsArrayBuffer(input);
    });
  }
  throw new TypeError('scanImageMetadata expects a File, Blob, ArrayBuffer or typed array.');
}

/**
 * Detects the true container from magic bytes (the file extension is ignored).
 * JPEG: FF D8 FF | PNG: 89 50 4E 47 0D 0A 1A 0A | WebP: "RIFF" .... "WEBP"
 * @param {Uint8Array} b
 * @returns {'image/jpeg'|'image/png'|'image/webp'|null}
 */
function detectMime(b) {
  if (b.length < 12) return null;
  if (b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return 'image/jpeg';
  if (b[0] === 0x89 && ascii(b, 1, 4) === 'PNG' && b[4] === 0x0D && b[5] === 0x0A && b[6] === 0x1A && b[7] === 0x0A) return 'image/png';
  if (ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 12) === 'WEBP') return 'image/webp';
  return null;
}

/**
 * Inflates zlib data (PNG zTXt / compressed iTXt) with a size cap.
 * Returns null when DecompressionStream is unavailable or the data is invalid.
 * @param {Uint8Array} u8
 * @returns {Promise<Uint8Array|null>}
 */
async function inflate(u8) {
  if (typeof DecompressionStream === 'undefined') return null;
  try {
    const reader = new Blob([u8]).stream().pipeThrough(new DecompressionStream('deflate')).getReader();
    const chunks = [];
    let total = 0;
    while (total < MAX_INFLATED_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
    reader.cancel().catch(() => {});
    const out = new Uint8Array(Math.min(total, MAX_INFLATED_BYTES));
    let o = 0;
    for (const c of chunks) { const n = Math.min(c.length, out.length - o); out.set(c.subarray(0, n), o); o += n; }
    return out;
  } catch { return null; }
}

/* ------------------------------------------------------------------ */
/* EXIF / TIFF parsing                                                 */
/* ------------------------------------------------------------------ */

/**
 * Parses just enough of a TIFF structure (as used by EXIF) to list tag IDs
 * in IFD0, the Exif sub-IFD and the GPS sub-IFD. Values are never decoded -
 * only tag presence is needed, so no coordinates are ever read out.
 * @param {Uint8Array} b      Whole file bytes.
 * @param {number} start      Offset of the TIFF header ("II" or "MM").
 * @param {number} end        End offset of the containing segment.
 * @returns {{ifd0:Map, exif:Map, gps:Map}|null}
 */
function parseTiff(b, start, end) {
  if (end - start < 8) return null;
  const dv = new DataView(b.buffer, b.byteOffset + start, end - start);
  const order = dv.getUint16(0, false);
  const little = order === 0x4949;                    // "II" = little endian, "MM" = big endian
  if (!little && order !== 0x4D4D) return null;
  if (dv.getUint16(2, little) !== 42) return null;    // TIFF magic number

  const readIfd = (off) => {
    const map = new Map();
    if (off < 8 || off + 2 > dv.byteLength) return map;
    const count = dv.getUint16(off, little);
    for (let i = 0; i < count; i++) {
      const p = off + 2 + i * 12;                     // each entry is 12 bytes
      if (p + 12 > dv.byteLength) break;
      map.set(dv.getUint16(p, little), {
        type: dv.getUint16(p + 2, little),
        count: dv.getUint32(p + 4, little),
        valueOffset: dv.getUint32(p + 8, little)
      });
    }
    return map;
  };

  const ifd0 = readIfd(dv.getUint32(4, little));
  const ptr = (map, tag) => (map.has(tag) ? map.get(tag).valueOffset : 0);
  return {
    ifd0,
    exif: ptr(ifd0, TAG.EXIF_IFD) ? readIfd(ptr(ifd0, TAG.EXIF_IFD)) : new Map(),
    gps: ptr(ifd0, TAG.GPS_IFD) ? readIfd(ptr(ifd0, TAG.GPS_IFD)) : new Map()
  };
}

/* ------------------------------------------------------------------ */
/* Container scanners (JPEG / PNG / WebP)                              */
/* ------------------------------------------------------------------ */

/** Creates the shared result shape returned by every container scanner. */
const newResult = () => ({
  width: null, height: null, tiff: null, hasExif: false,
  regions: [],        // Uint8Array[] metadata byte ranges to keyword-scan (XMP, JUMBF, comments...)
  texts: [],          // PNG text chunks: { key, text }
  c2paContainer: false, // true when a C2PA-specific container (PNG caBX / WebP C2PA) exists
  overhead: 0, warnings: []
});

/**
 * Walks JPEG marker segments until Start Of Scan (0xFFDA).
 *  - SOFn (0xC0-0xCF)  -> dimensions
 *  - APP1 (0xFFE1)     -> "Exif\0\0" + TIFF, or the XMP packet
 *  - APP11 (0xFFEB)    -> JUMBF boxes ("JP" header) used by C2PA Content Credentials
 *  - APP13 (0xFFED)    -> Photoshop / IPTC data
 *  - COM (0xFFFE)      -> comment
 * @param {Uint8Array} b
 * @param {DataView} dv
 */
function scanJpeg(b, dv) {
  const r = newResult();
  let p = 2; // skip SOI (FF D8)
  while (p + 4 <= b.length && b[p] === 0xFF) {
    const m = b[p + 1];
    if (m === 0xFF) { p++; continue; }                             // fill byte
    if (m === 0xDA || m === 0xD9) break;                           // SOS / EOI: pixel data begins
    if (m === 0x01 || (m >= 0xD0 && m <= 0xD7)) { p += 2; continue; } // standalone markers
    const len = dv.getUint16(p + 2), ds = p + 4, end = p + 2 + len;
    if (len < 2 || end > b.length) { r.warnings.push(`Truncated or invalid JPEG segment at byte ${p}.`); break; }

    if (JPEG_SOF.has(m) && end >= ds + 5) {
      r.height = dv.getUint16(ds + 1);
      r.width = dv.getUint16(ds + 3);
    } else if (m === 0xE1) {
      r.overhead += len + 2;
      if (ascii(b, ds, ds + 6) === 'Exif\0\0') {
        r.hasExif = true;
        r.tiff = parseTiff(b, ds + 6, end);
      } else if (ascii(b, ds, ds + 28) === 'http://ns.adobe.com/xap/1.0/') {
        r.regions.push(b.subarray(ds, end));
      }
    } else if (m === 0xEB) {
      r.overhead += len + 2;
      if (b[ds] === 0x4A && b[ds + 1] === 0x50) r.regions.push(b.subarray(ds, end)); // "JP" = JPEG XT / JUMBF
    } else if (m === 0xED || m === 0xFE) {
      r.overhead += len + 2;
      r.regions.push(b.subarray(ds, end));
    } else if (m >= 0xE2 && m <= 0xEF) {
      r.overhead += len + 2; // other APPn segments (ICC profile, Adobe, MPF ...)
    }
    p = end;
  }
  return r;
}

/**
 * Walks PNG chunks: length(4) + type(4) + data + CRC(4).
 *  - IHDR -> dimensions | eXIf -> raw TIFF | caBX -> C2PA JUMBF
 *  - tEXt / zTXt / iTXt -> text metadata (Stable Diffusion "parameters", ComfyUI "prompt", XMP ...)
 * @param {Uint8Array} b
 * @param {DataView} dv
 */
async function scanPng(b, dv) {
  const r = newResult();
  let p = 8; // skip the 8-byte signature
  while (p + 12 <= b.length) {
    const len = dv.getUint32(p), type = ascii(b, p + 4, p + 8), ds = p + 8, total = len + 12;
    if (ds + len > b.length) { r.warnings.push(`Truncated PNG chunk "${type}".`); break; }
    const data = b.subarray(ds, ds + len);

    if (type === 'IHDR' && len >= 8) {
      r.width = dv.getUint32(ds);
      r.height = dv.getUint32(ds + 4);
    } else if (type === 'eXIf') {
      r.hasExif = true; r.overhead += total;
      r.tiff = parseTiff(b, ds, ds + len);
    } else if (type === 'caBX') {
      r.c2paContainer = true; r.overhead += total;
      r.regions.push(data);
    } else if (type === 'tEXt') {
      r.overhead += total;
      const z = data.indexOf(0);
      if (z > 0) r.texts.push({ key: latin1(data.subarray(0, z)), text: latin1(data.subarray(z + 1, z + 1 + 65536)) });
    } else if (type === 'zTXt') {
      r.overhead += total;
      const z = data.indexOf(0);
      if (z > 0) {
        const inflated = await inflate(data.subarray(z + 2)); // skip the compression-method byte
        r.texts.push({ key: latin1(data.subarray(0, z)), text: inflated ? latin1(inflated) : '' });
      }
    } else if (type === 'iTXt') {
      r.overhead += total;
      const z = data.indexOf(0);
      if (z > 0) {
        const compressed = data[z + 1] === 1;
        const langEnd = data.indexOf(0, z + 3);
        const transEnd = langEnd >= 0 ? data.indexOf(0, langEnd + 1) : -1;
        if (transEnd >= 0) {
          let body = data.subarray(transEnd + 1);
          if (compressed) body = (await inflate(body)) || new Uint8Array(0);
          r.texts.push({ key: utf8(data.subarray(0, z)), text: utf8(body.subarray(0, 65536)) });
        }
      }
    } else if (!['IDAT', 'IEND', 'PLTE', 'tRNS'].includes(type)) {
      r.overhead += total; // any other ancillary chunk (iCCP, pHYs, gAMA, tIME ...)
    }
    p += total;
    if (type === 'IEND') break;
  }
  return r;
}

/**
 * Walks WebP RIFF chunks: fourCC(4) + size(4, little-endian) + data (+1 pad byte).
 *  - VP8X / VP8 / VP8L -> dimensions | EXIF | XMP  | ICCP | C2PA
 * @param {Uint8Array} b
 * @param {DataView} dv
 */
function scanWebp(b, dv) {
  const r = newResult();
  let vp8xSeen = false;
  let p = 12; // skip "RIFF" + size + "WEBP"
  while (p + 8 <= b.length) {
    const cc = ascii(b, p, p + 4), size = dv.getUint32(p + 4, true), ds = p + 8, total = 8 + size + (size & 1);
    if (ds + size > b.length) { r.warnings.push(`Truncated WebP chunk "${cc}".`); break; }

    if (cc === 'VP8X' && size >= 10) {
      vp8xSeen = true;
      r.width = 1 + (b[ds + 4] | (b[ds + 5] << 8) | (b[ds + 6] << 16));
      r.height = 1 + (b[ds + 7] | (b[ds + 8] << 8) | (b[ds + 9] << 16));
    } else if (cc === 'VP8 ' && !vp8xSeen && size >= 10 && b[ds + 3] === 0x9D && b[ds + 4] === 0x01 && b[ds + 5] === 0x2A) {
      r.width = dv.getUint16(ds + 6, true) & 0x3FFF;   // lossy bitstream start code 9D 01 2A
      r.height = dv.getUint16(ds + 8, true) & 0x3FFF;
    } else if (cc === 'VP8L' && !vp8xSeen && size >= 5 && b[ds] === 0x2F) {
      const bits = dv.getUint32(ds + 1, true);         // lossless: 14-bit width-1, 14-bit height-1
      r.width = (bits & 0x3FFF) + 1;
      r.height = ((bits >>> 14) & 0x3FFF) + 1;
    } else if (cc === 'EXIF') {
      r.hasExif = true; r.overhead += total;
      const off = ascii(b, ds, ds + 6) === 'Exif\0\0' ? ds + 6 : ds; // some writers include the Exif prefix
      r.tiff = parseTiff(b, off, ds + size);
    } else if (cc === 'XMP ') {
      r.overhead += total; r.regions.push(b.subarray(ds, ds + size));
    } else if (cc === 'C2PA') {
      r.overhead += total; r.c2paContainer = true; r.regions.push(b.subarray(ds, ds + size));
    } else if (!['VP8 ', 'VP8L', 'VP8X', 'ALPH', 'ANIM', 'ANMF'].includes(cc)) {
      r.overhead += total; // ICCP and any unknown chunk
    }
    p += total;
  }
  return r;
}

/* ------------------------------------------------------------------ */
/* AI provenance (read-only)                                           */
/* ------------------------------------------------------------------ */

/**
 * Looks for provenance hints. This is a *read-only string/structure scan*:
 * it does NOT validate C2PA signatures or certificate trust.
 * @param {object} parsed Result from one of the container scanners.
 */
function analyzeAi(parsed) {
  const signals = [];
  const text = parsed.regions.map(latin1).join('\n');

  // C2PA manifests live in JUMBF boxes: box type "jumb" containing a "c2pa" label.
  const jumbf = parsed.c2paContainer || (text.includes('jumb') && text.includes('c2pa'));
  if (jumbf) signals.push('c2pa:jumbf-manifest');

  const haystacks = [text, ...parsed.texts.map((t) => `${t.key} ${t.text}`)];
  for (const { re, signal } of AI_KEYWORDS) {
    if (haystacks.some((h) => re.test(h)) && !signals.includes(signal)) signals.push(signal);
  }
  for (const { key, text: t } of parsed.texts) {
    if (key === 'parameters' && /Steps:\s*\d+/.test(t)) signals.push('png-text:stable-diffusion-parameters');
    if ((key === 'prompt' || key === 'workflow') && /class_type|"nodes"/.test(t)) signals.push('png-text:comfyui-workflow');
    if (key === 'invokeai_metadata' || key === 'sd-metadata') signals.push('png-text:invokeai-metadata');
  }
  const unique = [...new Set(signals)];
  return {
    hasC2paJUMBF: jumbf,
    hasAiKeywords: unique.some((s) => !s.startsWith('c2pa:')),
    detectedSignals: unique
  };
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

/**
 * Scans an image's binary headers and returns a structured, read-only report.
 * Nothing is modified or uploaded.
 *
 * @param {File|Blob|ArrayBuffer|ArrayBufferView} fileOrArrayBuffer
 * @returns {Promise<{
 *   format: 'image/jpeg'|'image/png'|'image/webp',
 *   fileSizeBytes: number,
 *   dimensions: {width: number|null, height: number|null},
 *   privacyAudit: {hasExif: boolean, hasGps: boolean, cameraInfoDetected: boolean,
 *                  serialNumberDetected: boolean, hasGpsIfdPointer: boolean},
 *   aiProvenanceReadOnly: {hasC2paJUMBF: boolean, hasAiKeywords: boolean, detectedSignals: string[]},
 *   metadataOverheadBytes: number,
 *   warnings: string[]
 * }>}
 * @throws {TypeError} for unsupported input types
 * @throws {Error} when the bytes are not a JPEG, PNG or WebP image
 */
export async function scanImageMetadata(fileOrArrayBuffer) {
  const bytes = await toBytes(fileOrArrayBuffer);
  const format = detectMime(bytes);
  if (!format) throw new Error('Unsupported or corrupted image: expected JPEG, PNG or WebP magic bytes.');

  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const parsed = format === 'image/jpeg' ? scanJpeg(bytes, dv)
    : format === 'image/png' ? await scanPng(bytes, dv)
      : scanWebp(bytes, dv);

  const t = parsed.tiff;
  const ai = analyzeAi(parsed);
  return {
    format,
    fileSizeBytes: bytes.length,
    dimensions: { width: parsed.width, height: parsed.height },
    privacyAudit: {
      hasExif: parsed.hasExif,
      // GPS counts only when latitude AND longitude entries exist, not just an empty GPS IFD.
      hasGps: !!t && t.gps.has(TAG.GPS_LAT) && t.gps.has(TAG.GPS_LON),
      hasGpsIfdPointer: !!t && t.ifd0.has(TAG.GPS_IFD),
      cameraInfoDetected: !!t && [TAG.MAKE, TAG.MODEL].some((k) => t.ifd0.has(k)) ||
        !!t && [TAG.LENS_MAKE, TAG.LENS_MODEL].some((k) => t.exif.has(k)),
      serialNumberDetected: !!t && (t.exif.has(TAG.BODY_SERIAL) || t.exif.has(TAG.LENS_SERIAL))
    },
    aiProvenanceReadOnly: ai,
    metadataOverheadBytes: parsed.overhead, // estimate: EXIF/XMP/ICC/text/C2PA bytes, not pixel data
    warnings: parsed.warnings
  };
}

/**
 * Redraws an image on an HTML5 canvas and exports it as a new Blob. Because the
 * original file bytes are never copied, EXIF (including GPS coordinates and
 * serial numbers), XMP, IPTC, ICC profiles and C2PA manifests are all dropped.
 *
 * Note on quality: PNG output keeps pixels exactly. JPEG and WebP output are
 * re-encoded and therefore lossy; raise `quality` (max 1) to minimise the loss.
 * Intended for personal location/device privacy - not for altering provenance.
 *
 * @param {File|Blob} file                 Source image (any format the browser can decode).
 * @param {'image/jpeg'|'image/png'|'image/webp'} [outputMime='image/jpeg']
 * @param {number} [quality=0.92]          0-1, used for JPEG and WebP only.
 * @returns {Promise<Blob>} Metadata-free image.
 * @throws {TypeError|RangeError|Error}
 */
export async function stripMetadataLosslessCanvas(file, outputMime = 'image/jpeg', quality = 0.92) {
  if (typeof Blob === 'undefined' || !(file instanceof Blob)) throw new TypeError('Expected a File or Blob.');
  if (!SUPPORTED_OUTPUT.includes(outputMime)) throw new RangeError(`outputMime must be one of: ${SUPPORTED_OUTPUT.join(', ')}`);
  const q = Number.isFinite(quality) && quality >= 0 && quality <= 1 ? quality : 0.92;

  const bitmap = await decodeImage(file);
  try {
    const { width, height } = bitmap;
    const useDom = typeof document !== 'undefined';
    const canvas = useDom ? Object.assign(document.createElement('canvas'), { width, height }) : new OffscreenCanvas(width, height);
    const ctx = canvas.getContext('2d');
    if (outputMime === 'image/jpeg') { ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, width, height); } // JPEG has no alpha
    ctx.drawImage(bitmap, 0, 0);

    const blob = useDom
      ? await new Promise((resolve) => canvas.toBlob(resolve, outputMime, q))
      : await canvas.convertToBlob({ type: outputMime, quality: q });
    if (!blob || blob.type !== outputMime) throw new Error(`This browser cannot encode ${outputMime}. Try image/png or image/jpeg.`);
    return blob;
  } finally {
    if (typeof bitmap.close === 'function') bitmap.close();
  }
}

/**
 * Decodes a Blob to something drawable, honouring EXIF orientation where supported.
 * @param {Blob} blob
 */
async function decodeImage(blob) {
  if (typeof createImageBitmap === 'function') {
    try { return await createImageBitmap(blob, { imageOrientation: 'from-image' }); }
    catch { try { return await createImageBitmap(blob); } catch { /* fall through to <img> */ } }
  }
  if (typeof Image === 'undefined') throw new Error('No image decoder available in this environment.');
  const url = URL.createObjectURL(blob);
  try {
    const img = new Image();
    img.decoding = 'async';
    img.src = url;
    await img.decode();
    return Object.assign(img, { width: img.naturalWidth, height: img.naturalHeight });
  } finally { URL.revokeObjectURL(url); }
}
