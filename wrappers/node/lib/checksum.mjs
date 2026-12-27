import crypto from "node:crypto";
import fs from "node:fs";

const CHECKSUM_LINE_RE = /^([a-fA-F0-9]{64})\s+\*?(\S+)$/;

export function parseSha256Sums(text) {
  if (typeof text !== "string") {
    throw new Error("SHA256SUMS content must be a string.");
  }

  const map = new Map();
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line || line.startsWith("#")) {
      continue;
    }

    const match = CHECKSUM_LINE_RE.exec(line);
    if (!match) {
      throw new Error(`Malformed SHA256SUMS entry on line ${i + 1}: "${line}"`);
    }

    const digest = match[1].toLowerCase();
    const filename = match[2];

    if (map.has(filename) && map.get(filename) !== digest) {
      throw new Error(
        `Conflicting SHA256SUMS entries for "${filename}" on line ${i + 1}.`,
      );
    }
    map.set(filename, digest);
  }

  return map;
}

export function sha256Buffer(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

export function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

export function digestsEqual(a, b) {
  const bufA = Buffer.from(a, "hex");
  const bufB = Buffer.from(b, "hex");
  if (bufA.length !== 32 || bufB.length !== 32) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export async function verifyArchiveChecksum(
  archivePath,
  archiveName,
  checksumsText,
) {
  const sums = parseSha256Sums(checksumsText);
  const expected = sums.get(archiveName);
  if (!expected) {
    throw new Error(
      `SHA256SUMS does not contain an entry for "${archiveName}".`,
    );
  }

  const actual = await sha256File(archivePath);
  if (!digestsEqual(actual, expected)) {
    throw new Error(
      `SHA-256 verification failed for "${archiveName}": expected ${expected}, got ${actual}.`,
    );
  }

  return actual;
}
