/**
 * True when a request path must not reach the UI's static file handler: anything
 * under /api or /downloads, and anything this check and the file server could
 * read differently.
 *
 * express.static (the `send` library) decodes the path before it looks on disk, so
 * a check on the raw path can be walked around: "/%64ownloads/file" does not start
 * with "/downloads/", yet static serves "<ui dist>/downloads/file". The UI build
 * copies ui/public into its dist folder, so that was a second, unguarded download
 * root.
 *
 * Predicting how `send` resolves every path is fragile (on POSIX it treats "a\b" as
 * one segment, so "/a\b/../downloads/x" resolves into downloads). So the check does
 * not try: a path that fails to decode, or that contains a backslash, a NUL or a
 * ".." segment, is refused outright. No page or asset has such a path, and browsers
 * resolve ".." before sending.
 *
 * The first segment is compared after Unicode compatibility folding and
 * lower-casing, because a case-insensitive filesystem opens "Downloads" and
 * "downloadſ" (long s) as "downloads".
 */
export function isReservedPath(rawPath: string): boolean {
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return true;
  }
  if (decoded.includes('\\') || decoded.includes('\0')) return true;

  const segments = decoded.split('/');
  if (segments.includes('..')) return true;

  const first = segments.find((s) => s !== '' && s !== '.') ?? '';
  const folded = first
    .normalize('NFKC')
    .toLowerCase()
    .normalize('NFKC')
    .replace(/[. ]+$/, ''); // Windows opens "downloads." and "downloads " as "downloads"
  return folded === 'api' || folded === 'downloads';
}
