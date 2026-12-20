"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Constants = require("../util").Constants;

// Regression tests for the async DEFLATE path (CVE-2026-39244 / GHSA-8238-w5pm-2374):
// the raw-inflate stream used by the async APIs had no "error" listener, so a
// DEFLATE entry with corrupted compressed bytes made zlib emit an unhandled
// "error" event. Node re-throws that as an uncaught exception on a later tick,
// which no try/catch around the call can intercept, crashing the whole process
// instead of reporting the failure through the callback.

const PAYLOAD = Buffer.from("hello world ".repeat(5000));

// Build a valid single-entry archive and corrupt only its DEFLATE payload; the
// local/central headers, sizes and CRC stay intact, so the archive still parses
// and the entry reaches the async inflater.
function corruptedDeflateZip() {
    const zip = new Zip();
    zip.addFile("a.txt", PAYLOAD);
    const buf = zip.toBuffer();
    expect(buf.readUInt32LE(0)).to.equal(Constants.LOCSIG);
    expect(buf.readUInt16LE(Constants.LOCHOW)).to.equal(Constants.DEFLATED);
    // the only entry's local header sits at offset 0
    const dataOffset = Constants.LOCHDR + buf.readUInt16LE(Constants.LOCNAM) + buf.readUInt16LE(Constants.LOCEXT);
    // BFINAL = 1, BTYPE = 11 (reserved) -> zlib fails with Z_DATA_ERROR "invalid block type"
    buf[dataOffset] = 0xff;
    return buf;
}

describe("async inflate stream errors - CVE-2026-39244 / GHSA-8238-w5pm-2374", () => {
    let destination;

    beforeEach(() => {
        destination = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-async-inflate-"));
    });

    afterEach(() => {
        rimraf.sync(destination);
    });

    it("entry.getDataAsync() reports a corrupted DEFLATE stream through the callback", (done) => {
        const zip = new Zip(corruptedDeflateZip());
        const entry = zip.getEntry("a.txt");
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(Buffer.isBuffer(data)).to.equal(true);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("zip.readFileAsync() reports a corrupted DEFLATE stream through the callback", (done) => {
        const zip = new Zip(corruptedDeflateZip());
        zip.readFileAsync("a.txt", (data, err) => {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("zip.readAsTextAsync() reports a corrupted DEFLATE stream through the callback", (done) => {
        const zip = new Zip(corruptedDeflateZip());
        zip.readAsTextAsync("a.txt", (data, err) => {
            try {
                expect(err).to.be.an.instanceof(Error);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("zip.extractAllToAsync(destination, true, false, callback) reports a corrupted DEFLATE stream", (done) => {
        const zip = new Zip(corruptedDeflateZip());
        zip.extractAllToAsync(destination, true, false, (err) => {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(fs.existsSync(pth.join(destination, "a.txt"))).to.equal(false);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("zip.extractAllToAsync(destination, true, false) [Promise] rejects on a corrupted DEFLATE stream", () => {
        const zip = new Zip(corruptedDeflateZip());
        return zip.extractAllToAsync(destination, true, false).then(
            () => {
                throw new Error("expected extractAllToAsync to reject");
            },
            (err) => {
                expect(err).to.be.an.instanceof(Error);
            }
        );
    });

    it("the callback is invoked exactly once for a corrupted DEFLATE stream", (done) => {
        const zip = new Zip(corruptedDeflateZip());
        let calls = 0;
        zip.getEntry("a.txt").getDataAsync((data, err) => {
            calls++;
            expect(err).to.be.an.instanceof(Error);
        });
        setTimeout(() => {
            try {
                expect(calls).to.equal(1);
                done();
            } catch (e) {
                done(e);
            }
        }, 100);
    });

    it("entry.getDataAsync() still inflates an intact DEFLATED entry", (done) => {
        const zip = new Zip();
        zip.addFile("a.txt", PAYLOAD);
        const round = new Zip(zip.toBuffer());
        round.getEntry("a.txt").getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(PAYLOAD)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
