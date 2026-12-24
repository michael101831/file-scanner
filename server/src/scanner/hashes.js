import { createHash } from "node:crypto";

export function hashBuffer(buffer) {
  return {
    md5: createHash("md5").update(buffer).digest("hex"),
    sha1: createHash("sha1").update(buffer).digest("hex"),
    sha256: createHash("sha256").update(buffer).digest("hex"),
  };
}
