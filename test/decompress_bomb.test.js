"use strict";

const { expect } = require("chai");
const Zip = require("../adm-zip");

// Regression test for CVE-2026-39244:
// adm-zip allocated the entry output buffer from the attacker-declared
// uncompressed size (central-directory / local-header size field) before any
// validation. A tiny crafted archive could declare a ~4 GB size and force a
// matching Buffer.alloc, OOM-killing the process. The allocation must be bound
// by the data actually present in the archive, not by the declared size.

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry zip that declares `declaredSize` uncompressed bytes while
// only carrying `content` bytes of (crc-invalid) payload.
function craftBomb(declaredSize, method, content) {
    const name = Buffer.from("a");
    const crc = 0; // deliberately wrong: alloc used to happen before the crc check
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

describe("decompression bomb (declared size) - CVE-2026-39244", () => {
    const DECLARED = 3 * 1024 * 1024 * 1024; // ~3 GB, far above any plausible RSS budget

    it("does not allocate the declared size for a STORED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        const before = process.memoryUsage().rss;
        // invalid crc -> must throw, but crucially without committing gigabytes
        expect(() => zip.getEntries()[0].getData()).to.throw(/CRC32/);
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("does not allocate the declared size for a DEFLATED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const before = process.memoryUsage().rss;
        // bogus deflate stream / crc -> must throw without a huge eager allocation
        expect(() => zip.getEntries()[0].getData()).to.throw();
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("still reads a legitimate STORED entry", () => {
        const zip = new Zip();
        zip.addFile("s.bin", Buffer.from([1, 2, 3, 4, 5]));
        const round = new Zip(zip.toBuffer());
        expect([...round.readFile("s.bin")]).to.eql([1, 2, 3, 4, 5]);
    });

    it("still reads a legitimate DEFLATED entry", () => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        expect(round.readFile("d.txt").equals(payload)).to.equal(true);
    });
});

describe("decompression bomb (declared size) - CVE-2026-39244 - no Buffer.alloc of the declared size", () => {
    const DECLARED = 3 * 1024 * 1024 * 1024;
    const LIMIT = 64 * 1024 * 1024;

    // Fail loudly (instead of committing gigabytes) when anything asks Buffer.alloc
    // for more than `LIMIT` bytes while `fn` runs, so the exploit is detected
    // deterministically regardless of how lazily the OS backs the allocation.
    function withAllocLimit(fn) {
        const alloc = Buffer.alloc;
        Buffer.alloc = function (size) {
            if (size > LIMIT) {
                throw new Error("Buffer.alloc requested the declared size: " + size);
            }
            return alloc.apply(Buffer, arguments);
        };
        try {
            return fn();
        } finally {
            Buffer.alloc = alloc;
        }
    }

    it("getData() on a STORED entry only allocates the bytes present in the archive", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        const entry = zip.getEntries()[0];
        withAllocLimit(() => {
            expect(() => entry.getData()).to.throw(/CRC32/);
        });
    });

    it("getData() on a DEFLATED entry does not pre-allocate the declared size", () => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const entry = zip.getEntries()[0];
        let error;
        withAllocLimit(() => {
            try {
                entry.getData();
            } catch (e) {
                error = e;
            }
        });
        // the bogus deflate stream must still be rejected, but by the inflater,
        // not by an allocation sized from the declared uncompressed size
        expect(error).to.be.an.instanceof(Error);
        expect(error.message).to.not.match(/declared size/);
    });

    it("getDataAsync() on a DEFLATED entry does not pre-allocate the declared size and reports the error", (done) => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const entry = zip.getEntries()[0];
        withAllocLimit(() => {
            entry.getDataAsync((data, err) => {
                try {
                    expect(err).to.be.an.instanceof(Error);
                    expect(data.length).to.equal(0);
                    done();
                } catch (e) {
                    done(e);
                }
            });
        });
    });
});
