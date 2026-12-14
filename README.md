# client-side-exif-c2pa-scanner

A small, dependency-free JavaScript module that inspects JPEG, PNG and WebP files in the browser. It reports dimensions, privacy-relevant EXIF markers (including GPS), and read-only AI-provenance hints such as C2PA/JUMBF boxes and common generator tags. A canvas helper can also export a copy with all embedded metadata removed.

Everything runs locally. No files are uploaded, and there is nothing to install.

Maintained by [TrustedTools.ai](https://trustedtools.ai).

## Live Browser Demos

If you want a full interface instead of a library, these browser tools by the same maintainers run entirely on your device:

- [AI Metadata & C2PA Inspector](https://trustedtools.ai/apps/ai-metadata-inspector): deeper C2PA, XMP and PNG chunk forensics.
- [Image Metadata & EXIF Editor](https://trustedtools.ai/apps/image-metadata-editor): edit copyright fields and strip GPS metadata locally.

## Features

- Detects the real container from magic bytes (the file extension is ignored).
- Reads pixel dimensions straight from the JPEG, PNG and WebP headers.
- Privacy audit: EXIF presence, GPS latitude/longitude tags, camera/lens info and serial-number tags. It only checks which tags exist and never decodes coordinates.
- Read-only provenance scan: C2PA JUMBF containers, the IPTC `trainedAlgorithmicMedia` value, common generator keywords, and Stable Diffusion / ComfyUI / InvokeAI PNG text chunks.
- Estimates how many bytes of the file are metadata rather than pixels.
- Canvas helper that exports a metadata-free copy.
- Pure ES modules, no build step, no dependencies.

## Quick Start

Copy `src/metadata-scanner.js` into your project and import it:

```html
<input type="file" id="picker" accept="image/jpeg,image/png,image/webp">
<script type="module">
  import { scanImageMetadata, stripMetadataLosslessCanvas } from './src/metadata-scanner.js';

  document.getElementById('picker').addEventListener('change', async (e) => {
    const file = e.target.files;
    if (!file) return;

    const report = await scanImageMetadata(file);
    console.log(report);

    if (report.privacyAudit.hasGps) {
      const clean = await stripMetadataLosslessCanvas(file, 'image/jpeg', 0.92);
      console.log('Cleaned copy:', clean.size, 'bytes');
    }
  });
</script>
```

To run the demo, serve the repo over HTTP (browsers block ES modules on `file://`):

```bash
python3 -m http.server 8000
# open http://localhost:8000/demo/
```

## API Reference

### `scanImageMetadata(fileOrArrayBuffer)`

Accepts a `File`, `Blob`, `ArrayBuffer` or typed array. Returns a `Promise` that resolves to:

```json
{
  "format": "image/jpeg",
  "fileSizeBytes": 2483921,
  "dimensions": { "width": 4032, "height": 3024 },
  "privacyAudit": {
    "hasExif": true,
    "hasGps": true,
    "hasGpsIfdPointer": true,
    "cameraInfoDetected": true,
    "serialNumberDetected": false
  },
  "aiProvenanceReadOnly": {
    "hasC2paJUMBF": false,
    "hasAiKeywords": false,
    "detectedSignals": []
  },
  "metadataOverheadBytes": 18724,
  "warnings": []
}
```

| Field | Meaning |
|---|---|
| `format` | MIME type detected from magic bytes. |
| `dimensions` | Width and height from the binary header, or `null` if not found. |
| `privacyAudit.hasGps` | GPS latitude and longitude tags exist in the EXIF GPS IFD. |
| `privacyAudit.hasGpsIfdPointer` | IFD0 contains a GPS pointer (tag `0x8825`), even if the GPS IFD is empty. |
| `privacyAudit.cameraInfoDetected` | Make, model or lens tags are present. |
| `aiProvenanceReadOnly.hasC2paJUMBF` | A JUMBF/C2PA container was found (JPEG APP11, PNG `caBX`, WebP `C2PA`). |
| `aiProvenanceReadOnly.hasAiKeywords` | A known generator or IPTC digital-source keyword was found. |
| `metadataOverheadBytes` | Estimated non-pixel bytes (EXIF, XMP, ICC, text chunks, C2PA). |

It throws a `TypeError` for unsupported input types and an `Error` if the bytes are not a JPEG, PNG or WebP image.

### `stripMetadataLosslessCanvas(file, outputMime = 'image/jpeg', quality = 0.92)`

Draws the image onto a canvas and returns a new `Blob`. Because the original bytes are never copied, EXIF, GPS, serial numbers, XMP, IPTC, ICC profiles and C2PA manifests are all dropped.

- `outputMime`: `image/jpeg`, `image/png` or `image/webp`.
- `quality`: 0 to 1, used for JPEG and WebP.

PNG output keeps pixels exactly. JPEG and WebP output are re-encoded and therefore lossy. The function name reflects that no metadata survives, not that every format is pixel-lossless. Embedded colour profiles are dropped too, so wide-gamut images may look slightly different.

## Limitations

- The provenance scan is a structural and keyword check. It does not verify C2PA signatures or certificate trust. Use the official C2PA tooling for validation.
- Keyword matches are hints, not proof that an image is or isn't AI-generated. Many AI images carry no metadata at all.
- A missing signal does not mean an image is human-made.
- `metadataOverheadBytes` is an estimate.

## Policy & Compliance Note

C2PA inspection in this project is strictly read-only. The library never creates, edits or forges Content Credentials. The metadata-stripping helper is intended for personal location and device privacy, such as removing GPS coordinates before posting a photo. It is not intended to misrepresent where an image came from or to evade platform or legal disclosure rules. Re-encoding an image also removes any C2PA manifest it carried.

## Browser Support

Any modern browser with ES modules, `DataView` and `createImageBitmap` (or `HTMLImageElement.decode`). Compressed PNG text chunks (`zTXt`, compressed `iTXt`) need `DecompressionStream`; without it they are skipped. Encoding to WebP depends on the browser.

## Contributing

Issues and pull requests are welcome. Please keep the module dependency-free, and include a small sample file or a clear description of the binary structure with any parser change.

## License

MIT. See [LICENSE](LICENSE).
