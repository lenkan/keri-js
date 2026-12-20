/** As KERI writes a time: in microseconds, with an offset */
export function keriTimestamp(date: Date): string {
  return date.toISOString().replace("Z", "000+00:00");
}
