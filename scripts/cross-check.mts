import * as fs from 'fs';
import * as path from 'path';
import { execFileSync, spawn } from 'child_process';
// A bare specifier must resolve from the CWD's node_modules with ESM rules (the
// package is ESM-only with an exports map), so import it through a shim written there.
const spec = process.env.SPD_LIB_IMPORT ?? path.resolve(process.cwd(), 'src/index.ts');
let target = spec;
if (!spec.startsWith('/') && !spec.startsWith('.')) {
  target = path.join(process.cwd(), '.spd-cross-check-loader.mjs');
  fs.writeFileSync(target, `export * from ${JSON.stringify(spec)};\n`);
}
const mod = await import(target);
const { SPD, SPDRecipient, SPDShamir } = mod;
const dir = process.argv[2];
let mode = process.argv[3] ?? 'full';
if (mode === 'auto') {
  // The full set needs spd-lib >= 2.1.0 on the TypeScript side (SPDy index tail, composite signatures, recipients).
  const v: string = mod.SPD_LIB_VERSION ?? (() => { try { return JSON.parse(fs.readFileSync(path.join(process.cwd(), 'node_modules/spd-lib/package.json'), 'utf8')).version; } catch { return '0.0.0'; } })();
  const [maj, min] = v.split('.').map(Number);
  mode = maj > 2 || (maj === 2 && min >= 1) ? 'full' : 'basic';
  console.log(`cross-check: spd-lib ${v} → ${mode} set`);
}
const PASS = 'rust-fixture-passphrase-Tr0ub4dor&3';
const MASTER = new Uint8Array(Buffer.from('f0'.repeat(96), 'hex'));
const SEED = new Uint8Array(Buffer.from('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex'));
let failed = 0;
function expectPayload(d: Record<string, unknown>, label: string) {
  const ok = d.greeting === 'hello from rust' && d.n === 42 && (d.when as Date).toISOString() === '2026-10-26T00:00:00.000Z'
    && Array.from(d.bytes as Uint8Array).join() === '1,2,3,250' && JSON.stringify(d.nested) === JSON.stringify({ a: [1, 'two', null], b: true });
  report(ok, label);
}
function report(ok: boolean, label: string) { console.log((ok ? 'OK  ' : 'FAIL') + ' ' + label); if (!ok) failed++; }
expectPayload(await (await SPD.loadFromFile(path.join(dir, 'rust-json.spd'), PASS)).extractData(), 'json container');
expectPayload(await (await SPD.loadFromFileStreaming(path.join(dir, 'rust-binary.spd'), PASS)).extractData(), 'binary container');
if (fs.existsSync(path.join(dir, 'rust-generated-passphrase.txt'))) {
  // A Rust-generated passphrase: TypeScript's own strength check takes it, and the file it locked opens.
  const generated = fs.readFileSync(path.join(dir, 'rust-generated-passphrase.txt'), 'utf8');
  const words = generated.split(' ');
  const sample = new Set<string>();
  for (let i = 0; i < 400; i++) for (const w of SPD.generatePassphrase(12).split(' ')) sample.add(w);
  report(words.length === 9 && words.every(w => sample.has(w)), 'generated passphrase uses the TS word list');
  let accepted = true;
  try { const t = new SPD(); await t.setPassKey(generated); t.destroy?.(); } catch { accepted = false; }
  report(accepted, 'generated passphrase passes the TS strength check');
  expectPayload(await (await SPD.loadFromFile(path.join(dir, 'rust-generated.spd'), generated)).extractData(), 'file locked with a generated passphrase');
}
if (fs.existsSync(path.join(dir, 'rust-strength.txt'))) {
  // Both sides refuse and accept the same passphrases.
  const corpus = fs.readFileSync(new URL('./strength-corpus.txt', import.meta.url), 'utf8').split('\n').filter(l => l !== '');
  const rust = fs.readFileSync(path.join(dir, 'rust-strength.txt'), 'utf8').split('\n');
  const differ = corpus.filter((l, i) => {
    let ok = true; try { new SPD().checkPasscodeStrength(l); } catch { ok = false; }
    return (ok ? '1' : '0') !== rust[i];
  });
  report(rust.length === corpus.length && differ.length === 0, `strength check agrees on ${corpus.length} passphrases${differ.length ? ': differs on ' + JSON.stringify(differ) : ''}`);
}
if (fs.existsSync(path.join(dir, 'rust-wal.spd.wal'))) {
  const w = await SPD.loadFromFile(path.join(dir, 'rust-wal.spd'), PASS);
  report(SPD.replayWal(path.join(dir, 'rust-wal.spd.wal'), w) === 1 && (await w.extractData()).walled === 'from the rust wal', 'Rust write-ahead log replays in TS');
  let code = '';
  try { await SPD.loadFromFile(path.join(dir, 'rust-seq.spd'), PASS); } catch (e) { code = (e as { code?: string }).code ?? ''; }
  report(code === 'ESPD_ROLLBACK', 'older copy refused in TS by the Rust .seq sidecar');
}
if (mode === 'full') {
  report((await SPD.getEntry(path.join(dir, 'rust-binary.spd'), PASS, 'n')).value === 42, 'getEntry via SPDy index tail');
  const pk = new Uint8Array(Buffer.from(fs.readFileSync(path.join(dir, 'rust-signed.pub.hex'), 'utf8').trim(), 'hex'));
  expectPayload(await (await SPD.loadFromFile(path.join(dir, 'rust-signed.spd'), PASS, pk)).extractData(), 'composite signature (json)');
  expectPayload(await (await SPD.loadFromFileStreaming(path.join(dir, 'rust-signed-binary.spd'), PASS, undefined, pk)).extractData(), 'composite signature (binary)');
  let rejected = false;
  try { await SPD.loadFromFile(path.join(dir, 'rust-signed.spd'), PASS, SPD.generateSigningKeyPair({ composite: true }).publicKey); } catch { rejected = true; }
  report(rejected, 'wrong verify key rejected');
  const env = new Uint8Array(fs.readFileSync(path.join(dir, 'rust-keyless.spd.spdr')));
  report(Buffer.from(SPDRecipient.open(env, SEED)).equals(Buffer.from(MASTER)), 'X-Wing envelope opens');
  expectPayload(await (await SPD.loadFromFileSealed(path.join(dir, 'rust-keyless.spd'), SEED, { streaming: false })).extractData(), 'keyless via envelope');
  expectPayload(await (await SPD.loadStringWithRandomKey(fs.readFileSync(path.join(dir, 'rust-keyless.saveData.txt'), 'utf8'), MASTER)).extractData(), 'keyless saveData string');
  const shares = (JSON.parse(fs.readFileSync(path.join(dir, 'rust-shamir.json'), 'utf8')) as string[]).map((s: string) => SPDShamir.decodeShare(s));
  report(Buffer.from(SPDShamir.combine([shares[1], shares[3], shares[4]])).equals(Buffer.from(MASTER)), 'Shamir shares combine');
}
if (mode === 'full') {
  // Rust-written parity sidecar: TypeScript repairs the rotten copy, checks it against the file's own MAC
  // (the passphrase), and the repaired file is byte-identical to the original and opens.
  const rotten = path.join(dir, 'rust-ecc-rotten.spd');
  const r = await SPD.repairBitRot(rotten, PASS);
  report(r.repaired === true && r.verified === true && r.blocksCorrupted > 0, 'Rust .ecc sidecar repairs a rotten file in TS');
  report(Buffer.compare(fs.readFileSync(rotten), fs.readFileSync(path.join(dir, 'rust-ecc.spd'))) === 0, 'repaired file is byte-identical');
  expectPayload(await (await SPD.loadFromFileStreaming(rotten, PASS)).extractData(), 'repaired file opens');

  // The other way: a TS-written file and sidecar, rotted here, for the Rust CLI to repair (cross-check.sh).
  const tsEcc = path.join(dir, 'ts-ecc.spd');
  const t = new SPD();
  await t.setPassKey(PASS);
  await t.addData('greeting', 'hello from ts');
  await t.addData('blob', new Uint8Array(30_000).map((_, i) => (i * 7) & 0xff));
  await t.saveToFile(tsEcc, PASS, { errorCorrection: true, blockSize: 8192 });
  fs.copyFileSync(tsEcc, path.join(dir, 'ts-ecc.orig'));
  const bytes = fs.readFileSync(tsEcc);
  for (const i of [100, 2000, 9000]) if (i < bytes.length) bytes[i] ^= 0x33;
  fs.writeFileSync(tsEcc, bytes);
}
if (mode === 'full' && fs.existsSync(path.join(dir, 'pepper.bin'))) {
  // Key material: each Rust file opens with the same setting here, and not without it.
  const pepper = new Uint8Array(fs.readFileSync(path.join(dir, 'pepper.bin')));
  const keyfile = path.join(dir, 'keyfile.bin');
  const opens = async (name: string) => { try { expectPayload(await (await SPD.loadFromFile(path.join(dir, name), PASS)).extractData(), `${name} opens`); } catch (e) { report(false, `${name} opens (${(e as Error).message})`); } };
  const refused = async (name: string, why: string) => { let r = false; try { await SPD.loadFromFile(path.join(dir, name), PASS); } catch { r = true; } report(r, `${name} refused ${why}`); };
  await refused('rust-pepper.spd', 'without the pepper');
  SPD.setPepper(pepper); await opens('rust-pepper.spd');
  SPD.loadKeyfile(keyfile); await opens('rust-pepper-keyfile.spd');
  SPD.setPepper(new Uint8Array(0)); await opens('rust-keyfile.spd');
  SPD.unloadKeyfile(); await refused('rust-keyfile.spd', 'without the keyfile');
  await refused('rust-machine.spd', 'without machine binding');
  SPD.enableMachineBinding(); await opens('rust-machine.spd'); SPD.disableMachineBinding();
  const master = new Uint8Array(fs.readFileSync(path.join(dir, 'master.key')));
  expectPayload(await (await SPD.loadWithRandomKey(path.join(dir, 'rust-keyfile-only.spd'), master)).extractData(), 'keyfile-only (keyless) file opens');

  // The other way: TS writes with each setting, for the Rust CLI (cross-check.sh).
  const tsWrite = async (name: string) => { const t = new SPD(); await t.setPassKey(PASS); await t.addData('greeting', 'hello from ts'); await t.saveToFile(path.join(dir, name), PASS); };
  SPD.setPepper(pepper); await tsWrite('ts-pepper.spd');
  SPD.loadKeyfile(keyfile); await tsWrite('ts-pepper-keyfile.spd');
  SPD.setPepper(new Uint8Array(0)); await tsWrite('ts-keyfile.spd'); SPD.unloadKeyfile();
  SPD.enableMachineBinding(); await tsWrite('ts-machine.spd'); SPD.disableMachineBinding();

  // A TS write-ahead log, and an older TS copy put back over a newer save, for the Rust CLI.
  const tw = new SPD(); await tw.setPassKey(PASS); await tw.addData('greeting', 'hello from ts');
  await tw.saveToFile(path.join(dir, 'ts-wal.spd'), PASS);
  tw.enableWal(path.join(dir, 'ts-wal.spd.wal')); await tw.addData('walled', 'from the ts wal');
  await tw.saveToFile(path.join(dir, 'ts-seq.spd'), PASS);
  const oldTs = fs.readFileSync(path.join(dir, 'ts-seq.spd'));
  await tw.saveToFile(path.join(dir, 'ts-seq.spd'), PASS);
  fs.writeFileSync(path.join(dir, 'ts-seq.spd'), oldTs);

  // A lock TS holds stops a Rust save to the same file; once released, the save goes ahead.
  if (process.env.SPD_BIN) {
    const target = path.join(dir, 'locked.spd');
    const rustSave = () => { try { execFileSync(process.env.SPD_BIN!, ['encrypt', target, '--profile', 'standard', '--str', 'k=v'], { env: { ...process.env, SPD_PASSCODE: PASS }, stdio: 'pipe' }); return ''; } catch (e) { return String((e as { stderr?: Buffer }).stderr ?? ''); } };
    const token = SPD.acquireLock(target);
    const blocked = rustSave();
    SPD.releaseLock(target, token);
    report(blocked.includes('is locked') && rustSave() === '' && fs.existsSync(target), 'a TS lock holds off a Rust save until released');
  }
}
// Handshake and transport against a live Rust peer (examples/transport_peer.rs) over a framed pipe.
if (mode === 'full' && process.env.SPD_PEER) {
  const { SPDTransport, SPDHandshake } = mod;
  const peer = (args: string[], env: Record<string, string> = {}) => {
    const child = spawn(process.env.SPD_PEER!, args, { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'inherit'] });
    let buf = Buffer.alloc(0);
    const waiters: ((b: Uint8Array) => void)[] = [];
    const pump = () => {
      while (waiters.length && buf.length >= 4) {
        const n = buf.readUInt32BE(0);
        if (buf.length < 4 + n) return;
        const m = new Uint8Array(buf.subarray(4, 4 + n)); buf = buf.subarray(4 + n);
        waiters.shift()!(m);
      }
    };
    child.stdout.on('data', (d: Buffer) => { buf = Buffer.concat([buf, d]); pump(); });
    const exited = new Promise<number>((r) => child.on('close', (code) => r(code ?? -1)));
    return {
      send(b: Uint8Array) { const h = Buffer.alloc(4); h.writeUInt32BE(b.length); child.stdin.write(Buffer.concat([h, Buffer.from(b)])); },
      receive() { return new Promise<Uint8Array>((r) => { waiters.push(r); pump(); }); },
      exited,
    };
  };
  const text = (b: Uint8Array) => Buffer.from(b).toString('utf8');
  const bytes = (s: string) => new Uint8Array(Buffer.from(s, 'utf8'));
  const attempt = async (label: string, fn: () => Promise<boolean>) => { try { report(await fn(), label); } catch (e) { report(false, `${label} (${(e as Error).message})`); } };

  // TS client → Rust server, on an identity TS saved; the server is strict (signs) and the client pins it.
  const tsId = await SPDTransport.generateServerIdentity();
  const cert = SPDTransport.generateCertKeyPair();
  tsId.signingPrivKey = cert.privateKey; tsId.signingPubKey = cert.publicKey;
  SPDTransport.saveServerIdentity(path.join(dir, 'ts-server'), tsId);
  const tsClient = async (env: Record<string, string>, opts: Record<string, unknown>) => {
    const p = peer(['server', path.join(dir, 'ts-server')], { SPD_PASSCODE: PASS, ...env });
    const s = await SPDTransport.connect(tsId.publicKey, p, opts);
    p.send(s.encrypt(bytes('hello from ts')));
    const r1 = text(s.decrypt(await p.receive()));
    const w = new SPD(); await w.setPassKey(PASS); await w.addData('greeting', 'wrapped by ts');
    p.send(await s.wrapSPD(w, PASS));
    const r2 = text(s.decrypt(await p.receive()));
    return r1 === 'rust got: hello from ts' && r2 === 'wrapped by ts' && (await p.exited) === 0;
  };
  await attempt('TS client ↔ Rust server (V2, pinned ML-DSA-65, wrapped SPD)', () => tsClient({}, { pinnedSigningKey: cert.publicKey }));
  const psk = new Uint8Array(32).fill(7);
  await attempt('TS client ↔ Rust server (V2, PSK + padding)', () => tsClient({ PSK_HEX: Buffer.from(psk).toString('hex'), PADDING: '1' }, { pinnedSigningKey: cert.publicKey, psk, padding: true }));
  await attempt('TS client ↔ Rust server (V1 when allowed)', () => tsClient({ V1: '1' }, { v2: false }));

  // Rust client → TS server, on an identity Rust saved.
  execFileSync(process.env.SPD_PEER!, ['server-identity', path.join(dir, 'rust-server')]);
  const rustId = SPDTransport.loadServerIdentity(path.join(dir, 'rust-server'));
  const rustClient = async (env: Record<string, string>, psk?: Uint8Array, padding?: boolean) => {
    const p = peer(['client', path.join(dir, 'rust-server.pub'), path.join(dir, 'rust-server.cert')], env);
    const s = await SPDTransport.accept(rustId, p, psk, padding);
    const m = text(s.decrypt(await p.receive()));
    p.send(s.encrypt(bytes('ts got: ' + m)));
    return (await p.exited) === 0;
  };
  await attempt('Rust client ↔ TS server (V2, pinned ML-DSA-65)', () => rustClient({}));
  await attempt('Rust client ↔ TS server (V2, PSK + padding)', () => rustClient({ PSK_HEX: Buffer.from(psk).toString('hex'), PADDING: '1' }, psk, true));

  // Hybrid handshake with pinned identities, each side as initiator.
  const tsIdent = SPDHandshake.generateIdentity(), rustIdent = SPDHandshake.generateIdentity();
  for (const [f, k] of [['ts-ident.sk', tsIdent.secretKey], ['ts-ident.pk', tsIdent.publicKey], ['rust-ident.sk', rustIdent.secretKey], ['rust-ident.pk', rustIdent.publicKey]] as const) {
    fs.writeFileSync(path.join(dir, f), k);
  }
  await attempt('TS initiator ↔ Rust responder handshake (mutual ML-DSA-65)', async () => {
    const p = peer(['hs-responder', path.join(dir, 'rust-ident.sk'), path.join(dir, 'ts-ident.pk')]);
    const init = await SPDHandshake.createInitiator({ identity: tsIdent.secretKey, peerPublicKey: rustIdent.publicKey });
    p.send(bytes(JSON.stringify(init.hello)));
    const res = await init.finalizeInitiator(JSON.parse(text(await p.receive())));
    p.send(bytes(JSON.stringify({ commitment: res.commitment, signature: res.signature })));
    return text(await p.receive()) === res.commitment && (await p.exited) === 0;
  });
  await attempt('Rust initiator ↔ TS responder handshake (mutual ML-DSA-65)', async () => {
    const p = peer(['hs-initiator', path.join(dir, 'rust-ident.sk'), path.join(dir, 'ts-ident.pk')]);
    const resp = await SPDHandshake.createResponder(JSON.parse(text(await p.receive())), { identity: tsIdent.secretKey, peerPublicKey: rustIdent.publicKey });
    p.send(bytes(JSON.stringify(resp.hello)));
    const theirs = JSON.parse(text(await p.receive()));
    resp.verifyInitiator(theirs.signature);
    const mine = resp.responderResult().commitment;
    p.send(bytes(mine));
    return theirs.commitment === mine && (await p.exited) === 0;
  });
  await attempt('handshake refused when Rust signs with an unpinned key', async () => {
    const p = peer(['hs-responder', path.join(dir, 'ts-ident.sk'), path.join(dir, 'ts-ident.pk')]);
    const init = await SPDHandshake.createInitiator({ identity: tsIdent.secretKey, peerPublicKey: rustIdent.publicKey });
    p.send(bytes(JSON.stringify(init.hello)));
    let refused = false;
    try { await init.finalizeInitiator(JSON.parse(text(await p.receive()))); } catch { refused = true; }
    p.send(bytes('{}'));
    await p.exited;
    return refused;
  });

  // Fixed vectors for the transcript and key schedule.
  const { __testing__ } = await import(path.resolve(process.cwd(), 'src/SPDHandshake.ts'));
  const fill = (n: number, v: number) => new Uint8Array(n).fill(v);
  const t = __testing__.transcript(fill(32, 1), fill(32, 2), fill(32, 3), fill(32, 4), fill(1184, 5), fill(1088, 6));
  const r = __testing__.deriveSessionKey(fill(32, 7), fill(32, 8), t);
  const v = JSON.parse(execFileSync(process.env.SPD_PEER!, ['vectors']).toString());
  report(v.transcript === Buffer.from(t).toString('hex') && v.sessionKey === r.sessionKey && v.commitment === r.commitment, 'handshake transcript + session key vectors match');
}
if (failed) { console.error(`${failed} cross-check(s) failed`); process.exit(1); }
