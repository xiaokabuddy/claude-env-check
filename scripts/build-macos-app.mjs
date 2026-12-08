#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.platform !== 'darwin') {
  console.error('macOS app packaging requires macOS (xcrun swiftc, iconutil, hdiutil).');
  process.exit(1);
}

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const releaseDir = path.join(root, 'release');
const appName = 'IP 检测.app';
const appDir = path.join(releaseDir, appName);
const contentsDir = path.join(appDir, 'Contents');
const macOSDir = path.join(contentsDir, 'MacOS');
const resourcesDir = path.join(contentsDir, 'Resources');
const webDir = path.join(resourcesDir, 'web');
const dmgPath = path.join(releaseDir, 'IP-Check-macOS-universal.dmg');

function run(cmd, args, opts = {}) {
  execFileSync(cmd, args, { stdio: 'inherit', cwd: root, ...opts });
}

console.log('1/5 Building web assets...');
run('npm', ['run', 'build']);

console.log('2/5 Generating macOS AppIcon.icns...');
const workTmp = mkdtempSync(path.join(tmpdir(), 'ip-check-build-'));
try {
  const basePng = path.join(workTmp, 'icon-1024.png');
  const iconsetDir = path.join(workTmp, 'AppIcon.iconset');
  const icnsPath = path.join(workTmp, 'AppIcon.icns');
  mkdirSync(iconsetDir, { recursive: true });

  run('/usr/bin/swift', [path.join(root, 'macos', 'make-icon.swift'), basePng]);
  const sizes = [
    [16, 'icon_16x16.png'],
    [32, 'icon_16x16@2x.png'],
    [32, 'icon_32x32.png'],
    [64, 'icon_32x32@2x.png'],
    [128, 'icon_128x128.png'],
    [256, 'icon_128x128@2x.png'],
    [256, 'icon_256x256.png'],
    [512, 'icon_256x256@2x.png'],
    [512, 'icon_512x512.png'],
    [1024, 'icon_512x512@2x.png'],
  ];
  for (const [px, filename] of sizes) {
    run('/usr/bin/sips', ['-z', String(px), String(px), basePng, '--out', path.join(iconsetDir, filename)], { stdio: 'ignore' });
  }
  run('/usr/bin/iconutil', ['-c', 'icns', iconsetDir, '-o', icnsPath]);

  console.log('3/5 Compiling native Swift macOS app (Universal arm64 + x86_64, macOS 13.0+)...');
  rmSync(appDir, { recursive: true, force: true });
  mkdirSync(macOSDir, { recursive: true });
  mkdirSync(webDir, { recursive: true });

  const swiftDir = path.join(root, 'macos', 'Sources');
  const swiftFiles = readdirSync(swiftDir)
    .filter(name => name.endsWith('.swift'))
    .sort()
    .map(name => path.join(swiftDir, name));

  const commonFlags = [
    'swiftc',
    '-swift-version', '5',
    '-O',
    '-framework', 'AppKit',
    '-framework', 'WebKit',
    '-framework', 'Foundation',
    '-framework', 'Security',
    ...swiftFiles,
  ];
  const arm64Bin = path.join(workTmp, 'IPCheck-arm64');
  const x86Bin = path.join(workTmp, 'IPCheck-x86_64');
  const finalBin = path.join(macOSDir, 'IPCheck');

  run('/usr/bin/xcrun', [...commonFlags, '-target', 'arm64-apple-macosx13.0', '-o', arm64Bin]);
  run('/usr/bin/xcrun', [...commonFlags, '-target', 'x86_64-apple-macosx13.0', '-o', x86Bin]);
  run('/usr/bin/lipo', ['-create', arm64Bin, x86Bin, '-output', finalBin]);

  console.log('4/5 Assembling app bundle & signing...');
  cpSync(path.join(root, 'macos', 'Info.plist'), path.join(contentsDir, 'Info.plist'));
  cpSync(icnsPath, path.join(resourcesDir, 'AppIcon.icns'));
  cpSync(path.join(root, 'dist', 'client'), webDir, { recursive: true });

  run('/usr/bin/codesign', ['--force', '--deep', '--sign', '-', appDir]);

  console.log('5/5 Packaging DMG...');
  if (existsSync(dmgPath)) rmSync(dmgPath, { force: true });
  const dmgStage = path.join(workTmp, 'dmg-stage');
  mkdirSync(dmgStage, { recursive: true });
  cpSync(appDir, path.join(dmgStage, appName), { recursive: true });
  symlinkSync('/Applications', path.join(dmgStage, 'Applications'));

  run('/usr/bin/hdiutil', [
    'create',
    '-volname', 'IP 检测',
    '-srcfolder', dmgStage,
    '-ov',
    '-format', 'UDZO',
    dmgPath,
  ]);

  console.log(`\nDone!\n- App: ${appDir}\n- DMG: ${dmgPath}`);
} finally {
  rmSync(workTmp, { recursive: true, force: true });
}
