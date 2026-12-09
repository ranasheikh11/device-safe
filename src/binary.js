/**
 * binary.js — identify executables/archives by their real bytes (magic numbers),
 * not by file extension (malware is often renamed, e.g. "logo.png" that is really an .exe).
 */

export function isBinary(buf) {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

export function detectType(buf) {
  if (buf.length < 4) return null;
  const u32be = buf.readUInt32BE(0);
  const u32le = buf.readUInt32LE(0);

  // Mach-O (macOS executables / dylibs)
  if ([0xfeedface, 0xfeedfacf].includes(u32be) || [0xfeedface, 0xfeedfacf].includes(u32le)) return { kind: 'exec', label: 'macOS executable (Mach-O)' };
  // 0xCAFEBABE = Mach-O universal binary OR Java .class; Java class has major version ≥ 45 at bytes 6-7.
  if (u32be === 0xcafebabe) {
    const archCount = buf.length >= 8 ? buf.readUInt32BE(4) : 0;
    return archCount > 0 && archCount < 30
      ? { kind: 'exec', label: 'macOS universal executable (Mach-O)' }
      : { kind: 'class', label: 'Java class file' };
  }
  // ELF (Linux)
  if (u32be === 0x7f454c46) return { kind: 'exec', label: 'Linux executable (ELF)' };
  // PE (Windows .exe/.dll/.scr) — "MZ" + valid PE header offset
  if (buf[0] === 0x4d && buf[1] === 0x5a) {
    const peOffset = buf.length >= 0x40 ? buf.readUInt32LE(0x3c) : 0;
    if (peOffset > 0 && peOffset + 4 <= buf.length && buf.readUInt32BE(peOffset) === 0x50450000) {
      return { kind: 'exec', label: 'Windows executable (PE .exe/.dll)' };
    }
    return { kind: 'exec', label: 'Windows/DOS executable (MZ)' };
  }
  // Windows shortcut (.lnk) — frequently used to launch hidden PowerShell
  if (u32le === 0x0000004c && buf.length >= 20 && buf.readUInt32LE(4) === 0x00021401) return { kind: 'lnk', label: 'Windows shortcut (.lnk)' };
  // Archives
  if (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    const encrypted = buf.length >= 8 && (buf.readUInt16LE(6) & 0x1) === 1;
    return { kind: 'zip', label: 'ZIP archive', encrypted };
  }
  if (buf.subarray(0, 6).toString('latin1') === '7z\xbc\xaf\x27\x1c') return { kind: 'archive', label: '7-Zip archive' };
  if (buf.subarray(0, 4).toString('latin1') === 'Rar!') return { kind: 'archive', label: 'RAR archive' };
  // Installers / disk images
  if (buf.subarray(0, 4).toString('latin1') === 'xar!') return { kind: 'installer', label: 'macOS installer package (.pkg)' };
  if (u32be === 0xd0cf11e0) return { kind: 'ole', label: 'MSI installer / legacy Office document' };
  return null;
}

// Extension-based rules (used together with magic detection).
export const EXTENSION_RULES = [
  { re: /\.(?:scr|pif|hta|cpl|vbe|jse|wsf|wsh|msc|gadget|application|appref-ms|inf|reg)$/i, severity: 'high', title: 'Windows file type that executes when double-clicked' },
  { re: /\.(?:docm|dotm|xlsm|xltm|xlam|pptm|potm|ppam|sldm)$/i, severity: 'high', title: 'Office document with macros' },
  { re: /\.(?:command|tool|terminal|workflow|scpt)$/i, severity: 'medium', title: 'macOS file that runs in Terminal / Automator when double-clicked' },
  { re: /\.(?:dmg|pkg|mpkg|msi|msix|appx|deb|rpm|apk|ipa|xapk)$/i, severity: 'medium', title: 'Installer / app package committed to the repo' },
  { re: /\.(?:7z|rar|iso|img|vhd|vhdx|cab)$/i, severity: 'medium', title: 'Archive / disk image (contents cannot be scanned)' },
];
