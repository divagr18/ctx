# ADR-003: Lossless Capture and Accurate Excerpt Labeling

- **Status:** Accepted
- **Date:** 2026-12-17
- **Context:** Users expect the bytes they capture to remain intact, yet web clipping often captures only a user selection or simplified excerpt rather than the full original webpage or file.
- **Decision:**
  1. Capture is bit-for-bit lossless for every byte the user chooses to retain. Stored payloads are never mutated by renderers, projections, or profiles.
  2. A distilled web excerpt or DOM selection is explicitly labeled as a partial/derived capture (`captureKind: "excerpt"` or `derivedFrom`) rather than claiming to be the complete source document.
  3. External URLs/references stored in a node remain inert until explicitly resolved by the user.
- **Consequences:** Clear distinction between verbatim originals and partial captures; specialist binaries never suffer silent transcoding or loss.
