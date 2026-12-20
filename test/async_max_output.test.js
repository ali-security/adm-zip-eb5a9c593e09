"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Constants = require("../util").Constants;

// Regression tests for GHSA-c6fg-446q-cg94:
// the synchronous getData() path caps DEFLATE output at the entry's declared
// uncompressed size (zlib maxOutputLength), but the async getDataAsync() path
// inflates through a zlib stream, and streams ignore maxOutputLength. An archive
// declaring a tiny uncompressed size could therefore still be inflated without
// limit through the async APIs, bypassing the size guard of the sync path.

const nodeMajor = +process.versions.node.split(".")[0] || 0;
const DECLARED = 1024;
// highly compressible: a small DEFLATE stream that inflates far past DECLARED
const PAYLOAD = Buffer.alloc(1024 * 1024, 0x41);

// Build a valid single-entry DEFLATED archive and lower only its declared
// uncompressed size (local and central headers). The compressed bytes and the CRC
// stay intact, so the entry inflates and checksums cleanly to the full PAYLOAD:
// only the declared-size guard can stop it.
function lyingSizeZip(declaredSize) {
    const zip = new Zip();
    zip.addFile("a.bin", PAYLOAD);
    const buf = zip.toBuffer();

    // the only entry's local header sits at offset 0
    expect(buf.readUInt32LE(0)).to.equal(Constants.LOCSIG);
    expect(buf.readUInt16LE(Constants.LOCHOW)).to.equal(Constants.DEFLATED);
    expect(buf.readUInt32LE(Constants.LOCLEN)).to.equal(PAYLOAD.length);
    buf.writeUInt32LE(declaredSize, Constants.LOCLEN);

    // no archive comment: the END header is the last ENDHDR bytes
    const end = buf.length - Constants.ENDHDR;
    expect(buf.readUInt32LE(end)).to.equal(Constants.ENDSIG);
    const cen = buf.readUInt32LE(end + Constants.ENDOFF);
    expect(buf.readUInt32LE(cen)).to.equal(Constants.CENSIG);
    expect(buf.readUInt32LE(cen + Constants.CENLEN)).to.equal(PAYLOAD.length);
    buf.writeUInt32LE(declaredSize, cen + Constants.CENLEN);
    return buf;
}

function legitZip() {
    const zip = new Zip();
    zip.addFile("a.bin", PAYLOAD);
    return new Zip(zip.toBuffer());
}

describe("async inflate output cap - GHSA-c6fg-446q-cg94", () => {
    let destination;

    beforeEach(() => {
        destination = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-async-max-output-"));
    });

    afterEach(() => {
        rimraf.sync(destination);
    });

    it("entry.getDataAsync() rejects DEFLATE output larger than the declared size", (done) => {
        const entry = new Zip(lyingSizeZip(DECLARED)).getEntry("a.bin");
        expect(entry.header.size).to.equal(DECLARED);
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(Buffer.isBuffer(data)).to.equal(true);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("the callback is invoked exactly once when the declared size is exceeded", (done) => {
        const entry = new Zip(lyingSizeZip(DECLARED)).getEntry("a.bin");
        const results = [];
        entry.getDataAsync((data, err) => {
            results.push({ length: data.length, err: err });
        });
        setTimeout(() => {
            try {
                expect(results.length).to.equal(1);
                expect(results[0].err).to.be.an.instanceof(Error);
                expect(results[0].length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        }, 200);
    });

    it("zip.readFileAsync() rejects DEFLATE output larger than the declared size", (done) => {
        const zip = new Zip(lyingSizeZip(DECLARED));
        zip.readFileAsync("a.bin", (data, err) => {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("zip.readAsTextAsync() rejects DEFLATE output larger than the declared size", (done) => {
        const zip = new Zip(lyingSizeZip(DECLARED));
        zip.readAsTextAsync("a.bin", (data, err) => {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("zip.extractAllToAsync() does not write an entry larger than its declared size", (done) => {
        const zip = new Zip(lyingSizeZip(DECLARED));
        zip.extractAllToAsync(destination, true, false, (err) => {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(fs.existsSync(pth.join(destination, "a.bin"))).to.equal(false);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("getDataAsync() enforces the same declared-size guard as getData()", (done) => {
        const entry = new Zip(lyingSizeZip(DECLARED)).getEntry("a.bin");
        if (nodeMajor >= 15) {
            // zlib only honours maxOutputLength on Node >= 15
            expect(() => entry.getData()).to.throw();
        }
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

    it("entry.getDataAsync() still inflates an entry whose size matches the declaration", (done) => {
        const entry = legitZip().getEntry("a.bin");
        expect(entry.header.size).to.equal(PAYLOAD.length);
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(PAYLOAD)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("entry.getData() still inflates an entry whose size matches the declaration", () => {
        const entry = legitZip().getEntry("a.bin");
        expect(entry.getData().equals(PAYLOAD)).to.equal(true);
    });

    it("zip.extractAllToAsync() still extracts an entry whose size matches the declaration", (done) => {
        legitZip().extractAllToAsync(destination, true, false, (err) => {
            try {
                expect(err).to.equal(undefined);
                expect(fs.readFileSync(pth.join(destination, "a.bin")).equals(PAYLOAD)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
