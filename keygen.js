#!/usr/bin/env node
/**
 * MeshCore High-Performance Ed25519 Key Generator
 * Uses sodium-native for native C libsodium bindings
 *
 * Usage:
 *   node keygen.js <prefix>              Single prefix search
 *   node keygen.js --file prefixes.txt   Batch search from file
 *   node keygen.js --benchmark           Performance benchmark
 */

const sodium = require('sodium-native');
const crypto = require('crypto');
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');
const os = require('os');

const NUM_WORKERS = os.cpus().length;
const BATCH_SIZE = 10000;

/**
 * Convert libsodium private key to noble/RFC8032 format.
 * libsodium: seed[0:32] + pubkey[32:64]
 * noble:     clamped_scalar[0:32] + sha512_prefix[32:64]
 */
function convertToNobleFormat(secretKey) {
    const seed = secretKey.slice(0, 32);
    const hash = crypto.createHash('sha512').update(seed).digest();
    // Ed25519 clamping per RFC 8032: clear 3 low bits, clear 2 high bits, set bit 254
    hash[0] &= 248;
    hash[31] &= 63;
    hash[31] |= 64;
    return hash;
}

/** Increment a 32-byte buffer as a big-endian counter */
function incrementSeed(seed) {
    for (let i = 31; i >= 0; i--) {
        if (seed[i] < 255) { seed[i]++; return; }
        seed[i] = 0;
    }
}

/**
 * Parse a hex prefix into byte-level comparison targets
 */
function parsePrefix(prefix) {
    const fullBytes = [];
    for (let i = 0; i + 1 < prefix.length; i += 2) {
        fullBytes.push(parseInt(prefix.substring(i, i + 2), 16));
    }
    return {
        prefix,
        prefixBuf: Buffer.from(fullBytes),
        numFullBytes: fullBytes.length,
        halfNibble: (prefix.length % 2 === 1)
            ? parseInt(prefix[prefix.length - 1], 16)
            : -1,
        firstByte: fullBytes[0]
    };
}

/**
 * Worker thread code
 */
if (!isMainThread) {
    const { prefixes } = workerData;

    // Pre-compute targets grouped by first byte for fast rejection
    const targets = prefixes.map(parsePrefix);
    const byFirstByte = new Map();
    for (const t of targets) {
        if (!byFirstByte.has(t.firstByte)) byFirstByte.set(t.firstByte, []);
        byFirstByte.get(t.firstByte).push(t);
    }

    const publicKey = Buffer.alloc(sodium.crypto_sign_PUBLICKEYBYTES);
    const secretKey = Buffer.alloc(sodium.crypto_sign_SECRETKEYBYTES);
    const seed = Buffer.alloc(sodium.crypto_sign_SEEDBYTES);
    sodium.randombytes_buf(seed);

    function search() {
        for (let i = 0; i < BATCH_SIZE; i++) {
            sodium.crypto_sign_seed_keypair(publicKey, secretKey, seed);
            incrementSeed(seed);

            const candidates = byFirstByte.get(publicKey[0]);
            if (!candidates) continue;

            let converted = null;
            for (const t of candidates) {
                if (t.numFullBytes > 1 && publicKey.compare(t.prefixBuf, 0, t.numFullBytes, 0, t.numFullBytes) !== 0) continue;
                if (t.halfNibble !== -1 && (publicKey[t.numFullBytes] >> 4) !== t.halfNibble) continue;

                if (!converted) {
                    const nobleKey = convertToNobleFormat(secretKey);
                    converted = {
                        publicKey: publicKey.toString('hex').toUpperCase(),
                        privateKey: nobleKey.toString('hex').toUpperCase()
                    };
                    sodium.sodium_memzero(nobleKey);
                }
                parentPort.postMessage({ found: true, prefix: t.prefix, ...converted });
            }
        }

        parentPort.postMessage({ found: false, attempts: BATCH_SIZE });
        setImmediate(search);
    }

    search();
} else {
    // Main thread

    const fs = require('fs');
    const path = require('path');

    const resultsDir = path.join(__dirname, 'results');

    function ensureResultsDir() {
        if (!fs.existsSync(resultsDir)) fs.mkdirSync(resultsDir);
    }

    /** Save/append key to results/<PREFIX>.json */
    function saveKeyToFile(prefix, entry) {
        ensureResultsDir();
        const filePath = path.join(resultsDir, `${prefix}.json`);
        let keys = [];
        if (fs.existsSync(filePath)) {
            keys = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        }
        keys.push(entry);
        fs.writeFileSync(filePath, JSON.stringify(keys, null, 2));
        return filePath;
    }

    /**
     * Parallel search for one or more prefixes using all CPU cores
     */
    async function parallelSearch(prefixes, limits) {
        return new Promise((resolve, reject) => {
            const workers = [];
            const remaining = new Set(prefixes);
            const found = new Map(); // prefix -> [keys]
            const totalNeeded = new Map(); // prefix -> limit
            for (const p of prefixes) {
                found.set(p, []);
                totalNeeded.set(p, limits.get(p));
            }
            const totalKeys = [...limits.values()].reduce((a, b) => a + b, 0);
            let totalFound = 0;
            let totalAttempts = 0;
            const startTime = Date.now();
            let lastReportTime = startTime;

            const terminateAll = () => {
                workers.forEach(w => w.terminate());
            };

            process.on('SIGINT', () => {
                terminateAll();
                console.log('\n');
                process.exit(0);
            });

            const formatTime = (sec) => {
                const h = Math.floor(sec / 3600);
                const m = Math.floor((sec % 3600) / 60);
                const s = Math.floor(sec % 60);
                if (h > 0) return `${h}h${m}m${s}s`;
                if (m > 0) return `${m}m${s}s`;
                return `${s}s`;
            };

            const reportProgress = () => {
                const now = Date.now();
                if (now - lastReportTime >= 1000) {
                    const elapsed = (now - startTime) / 1000;
                    const keysPerSec = Math.round(totalAttempts / elapsed);
                    const time = formatTime(elapsed);
                    const status = `${totalFound}/${totalKeys} keys | ${totalAttempts.toLocaleString()} attempts | ${keysPerSec.toLocaleString()} keys/sec | ${time}`;
                    if (prefixes.length > 1) {
                        const parts = [...remaining].slice(0, 4).map(p =>
                            `${p} ${found.get(p).length}/${totalNeeded.get(p)}`
                        );
                        const waiting = parts.join(', ') + (remaining.size > 4 ? `, ... (+${remaining.size - 4})` : '');
                        process.stdout.write(`\r⏳ ${status} | pending: ${waiting}`);
                    } else {
                        process.stdout.write(`\r⏳ ${status}`);
                    }
                    lastReportTime = now;
                }
            };

            for (let i = 0; i < NUM_WORKERS; i++) {
                const worker = new Worker(__filename, {
                    workerData: { prefixes }
                });

                worker.on('message', (msg) => {
                    if (msg.found) {
                        if (!remaining.has(msg.prefix)) return;

                        const keys = found.get(msg.prefix);
                        const entry = {
                            publicKey: msg.publicKey,
                            privateKey: msg.privateKey,
                            format: 'noble/RFC8032',
                            foundAt: new Date().toISOString()
                        };
                        keys.push(entry);
                        totalFound++;

                        const filePath = saveKeyToFile(msg.prefix, entry);
                        console.log(`\r✅ [${msg.prefix}] #${keys.length}/${totalNeeded.get(msg.prefix)} ${msg.publicKey.substring(0, 20)}... → ${filePath}`);

                        if (keys.length >= totalNeeded.get(msg.prefix)) {
                            remaining.delete(msg.prefix);
                        }

                        if (remaining.size === 0) {
                            const elapsed = (Date.now() - startTime) / 1000;
                            const keysPerSec = Math.round(totalAttempts / elapsed);
                            terminateAll();
                            resolve({ found, totalFound, attempts: totalAttempts, keysPerSec, elapsed });
                        }
                    } else {
                        totalAttempts += msg.attempts;
                        reportProgress();
                    }
                });

                worker.on('error', (err) => {
                    terminateAll();
                    reject(err);
                });

                workers.push(worker);
            }

            console.log(`🚀 Starting parallel search with ${NUM_WORKERS} threads...`);
            if (prefixes.length > 1) {
                console.log(`🔍 Looking for ${prefixes.length} prefixes (${totalKeys} total keys): ${prefixes.slice(0, 5).join(', ')}${prefixes.length > 5 ? `, ... (+${prefixes.length - 5} more)` : ''}`);
            } else {
                const limit = limits.get(prefixes[0]);
                console.log(`🔍 Looking for prefix: ${prefixes[0]}${limit > 1 ? ` (${limit} keys)` : ''}`);
            }
        });
    }

    /**
     * Benchmark — uses crypto_sign_seed_keypair to match real search path
     */
    async function benchmark(duration = 5) {
        console.log(`\n📊 Benchmarking for ${duration} seconds...\n`);
        console.log(`   CPU cores: ${NUM_WORKERS}`);

        const publicKey = Buffer.alloc(sodium.crypto_sign_PUBLICKEYBYTES);
        const secretKey = Buffer.alloc(sodium.crypto_sign_SECRETKEYBYTES);
        const seed = Buffer.alloc(sodium.crypto_sign_SEEDBYTES);
        sodium.randombytes_buf(seed);

        let count = 0;
        const start = Date.now();
        while (Date.now() - start < duration * 1000) {
            sodium.crypto_sign_seed_keypair(publicKey, secretKey, seed);
            incrementSeed(seed);
            count++;
        }
        const elapsed = (Date.now() - start) / 1000;
        const singleThreadRate = Math.round(count / elapsed);

        console.log(`\n   Single-threaded: ${singleThreadRate.toLocaleString()} keys/sec`);
        console.log(`   Multi-threaded (estimated): ${(singleThreadRate * NUM_WORKERS * 0.85).toLocaleString()} keys/sec`);
        console.log(`\n✅ Benchmark complete!\n`);

        return singleThreadRate;
    }

    function validatePrefix(p) {
        if (!/^[0-9A-F]+$/.test(p)) {
            console.error(`❌ Error: Invalid prefix "${p}" — must be hexadecimal (0-9, A-F)`);
            process.exit(1);
        }
        if (p.length > 8) {
            console.error(`❌ Error: Prefix "${p}" too long (max 8 characters).`);
            process.exit(1);
        }
    }

    /**
     * Parse prefix file. Format: PREFIX [LIMIT]
     * Lines starting with # are comments. Empty lines ignored.
     * Returns { prefixes: string[], limits: Map<string, number> }
     */
    function loadPrefixesFromFile(filePath) {
        const resolved = path.resolve(filePath);
        if (!fs.existsSync(resolved)) {
            console.error(`❌ Error: File not found: ${resolved}`);
            process.exit(1);
        }
        const lines = fs.readFileSync(resolved, 'utf8').split('\n');
        const limits = new Map();
        for (const raw of lines) {
            const line = raw.trim();
            if (!line || line.startsWith('#')) continue;
            const parts = line.split(/\s+/);
            const prefix = parts[0].toUpperCase();
            const limit = parts[1] ? parseInt(parts[1], 10) : 1;
            if (isNaN(limit) || limit < 1) {
                console.error(`❌ Error: Invalid limit for prefix "${prefix}": ${parts[1]}`);
                process.exit(1);
            }
            validatePrefix(prefix);
            if (!limits.has(prefix)) {
                limits.set(prefix, limit);
            }
        }
        if (limits.size === 0) {
            console.error('❌ Error: No prefixes found in file');
            process.exit(1);
        }
        return { prefixes: [...limits.keys()], limits };
    }

    async function main() {
        const args = process.argv.slice(2);

        if (args.includes('--benchmark') || args.includes('-b')) {
            await benchmark();
            return;
        }

        if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
            console.log(`
MeshCore High-Performance Key Generator
=======================================

Usage:
  node keygen.js <prefix>              Search for key with hex prefix
  node keygen.js --file <path>         Search for multiple prefixes from file
  node keygen.js --benchmark           Run performance benchmark
  node keygen.js --help                Show this help

Prefix file format (one per line, # comments allowed):
  # prefix [limit]  — limit defaults to 1
  AA 100
  AABB 5
  DEAD

Examples:
  node keygen.js F8                    Find key starting with F8
  node keygen.js --file prefixes.txt   Find keys for all prefixes in file
`);
            return;
        }

        // Parse --file / -f flag
        let prefixes, limits;
        const fileIdx = args.findIndex(a => a === '--file' || a === '-f');
        if (fileIdx !== -1) {
            if (!args[fileIdx + 1]) {
                console.error('❌ Error: --file requires a path argument');
                process.exit(1);
            }
            ({ prefixes, limits } = loadPrefixesFromFile(args[fileIdx + 1]));
        } else {
            const prefix = args[0].toUpperCase();
            validatePrefix(prefix);
            prefixes = [prefix];
            limits = new Map([[prefix, 1]]);
        }

        const maxDifficulty = Math.max(...prefixes.map(p => Math.pow(16, p.length)));
        const totalKeys = [...limits.values()].reduce((a, b) => a + b, 0);
        console.log(`\n📊 ${prefixes.length} prefix(es), ${totalKeys} key(s) total, hardest: ~${maxDifficulty.toLocaleString()} avg attempts\n`);

        try {
            const result = await parallelSearch(prefixes, limits);

            console.log(`\n${'═'.repeat(60)}`);
            console.log(`🔑 DONE: ${result.totalFound} key(s) found in ${result.elapsed.toFixed(2)}s (${result.keysPerSec.toLocaleString()} keys/sec)`);
            console.log('═'.repeat(60));
            for (const [prefix, keys] of result.found) {
                console.log(`  ${prefix}: ${keys.length} key(s) → results/${prefix}.json`);
            }
            console.log(`${'═'.repeat(60)}\n`);

        } catch (err) {
            console.error('❌ Error:', err.message);
            process.exit(1);
        }
    }

    main();
}
