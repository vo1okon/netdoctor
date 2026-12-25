export function stripFlagEmojis(raw: string): string {
  return raw
    .replace(/[\u{1F1E6}-\u{1F1FF}]/gu, "")
    .replace(/[\uFE0F\u200D]/g, "")
    .replace(/^[\s\-–—·|•:.,]+/, "")
    .replace(/\s{2,}/g, " ")
    .trim();
}

export function extractCountryCode(name: string, region?: string): string {
  const match = name.match(/[\u{1F1E6}-\u{1F1FF}]{2}/u);
  if (match) {
    const chars = Array.from(match[0]);
    const a = chars[0].codePointAt(0);
    const b = chars[1].codePointAt(0);
    if (a !== undefined && b !== undefined) {
      return (
        String.fromCharCode(a - 0x1f1e6 + 65) +
        String.fromCharCode(b - 0x1f1e6 + 65)
      );
    }
  }
  const cleanRegion = (region || "").trim().toUpperCase();
  if (
    cleanRegion.length === 2 &&
    cleanRegion !== "OO" &&
    cleanRegion !== "XX" &&
    /^[A-Z]{2}$/.test(cleanRegion)
  ) {
    return cleanRegion;
  }
  return "EU";
}

export function cleanNodeName(displayName: string, fallbackTag: string): string {
  const stripped = stripFlagEmojis(displayName || fallbackTag);
  return stripped || fallbackTag;
}

export function formatNodeDisplayName(
  displayName: string,
  fallbackTag: string,
  region?: string
): { code: string; name: string } {
  const source = displayName || fallbackTag;
  const code = extractCountryCode(source, region);
  const name = cleanNodeName(source, fallbackTag);
  return { code, name };
}
