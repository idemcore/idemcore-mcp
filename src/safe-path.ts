// Reads caller-named files only from one fixed directory (IDEMCORE_AUDIT_DIR).
import { closeSync, fstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, relative, resolve, sep, win32, posix } from "node:path";

export const MAX_FILE_BYTES = 64 * 1024 * 1024;

/** Error whose message is fixed text only; safe to return to the caller. */
export class FileAccessError extends Error {
  constructor(message = "file not available: pass a file name relative to IDEMCORE_AUDIT_DIR") { super(message); this.name = "FileAccessError"; }
}

function inside(base: string, target: string): boolean {
  const rel = relative(base, target);
  return rel !== "" && !isAbsolute(rel) && !rel.split(sep).includes("..");
}

/** Resolve `name` inside `baseDir`, following symlinks, and read it as UTF-8. Throws FileAccessError only. */
export function readInside(baseDir: string, name: string): string {
  if (typeof name !== "string" || name.length === 0 || name.length > 4096 || name.includes("\0")) throw new FileAccessError();
  if (isAbsolute(name) || posix.isAbsolute(name) || win32.isAbsolute(name)) throw new FileAccessError();
  if (name.split(/[\\/]+/).includes("..")) throw new FileAccessError();
  let fd: number | undefined;
  try {
    const base = realpathSync(resolve(baseDir));
    const lexical = resolve(base, name);
    if (!inside(base, lexical)) throw new FileAccessError();
    const real = realpathSync(lexical);
    if (!inside(base, real)) throw new FileAccessError();
    fd = openSync(real, "r");
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > MAX_FILE_BYTES) throw new FileAccessError();
    return readFileSync(fd, "utf8");
  } catch {
    throw new FileAccessError();
  } finally {
    if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ }
  }
}
