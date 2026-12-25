const RUNS = ["0123456789", "9876543210", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx3edc"];
const USUAL = ["password", "passw", "pass", "admin", "change", "welcome", "secret", "backup", "server", "login", "letmein", "root", "test", "user"];
const SWAPS: Record<string, string> = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", $: "s", "!": "i" };

/** Why a password looks chosen by a person rather than made up; "" when it does not. The manager's rule
 * (tripwires.chosen), asked while it is typed; tests/chosen_passwords.json holds both to the same answers. */
export function chosen(password: string): string {
  const text = password.trim();
  const low = text.toLowerCase();
  if (text.length < 12) return "it is short";
  if (/(?<!\d)(19[5-9]\d|20[0-4]\d)(?!\d)/.test(text)) return "it has a year in it";
  if (RUNS.some((run) => Array.from({ length: run.length - 3 }, (_, i) => run.slice(i, i + 4)).some((part) => low.includes(part))) || /(.)\1\1/.test(low)) return "it has a pattern in it";
  const plain = low.replace(/[013457@$!]/g, (c) => SWAPS[c]);
  if (USUAL.some((word) => plain.includes(word))) return "it has a word in it";
  const words = [...text.matchAll(/[A-Z]?[a-z]{3,}|[A-Z]{4,}/g)].map(([word]) => word).filter((word) => {
    const vowels = [...word.toLowerCase()].filter((c) => "aeiou".includes(c)).length / word.length;
    return vowels >= 0.25 && vowels <= 0.6;
  });
  if (words.some((word) => word.length >= 7) || 2 * words.join("").length >= text.length) return "it has a word in it";
  return "";
}

/** A password for bait: 18 characters nobody uses anywhere. */
export function madeUp(): string {
  const letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  for (;;) {
    const made = Array.from(crypto.getRandomValues(new Uint32Array(16)), (n) => letters[n % letters.length]).join("") + "!" + (crypto.getRandomValues(new Uint32Array(1))[0] % 10);
    if (!chosen(made)) return made;
  }
}
