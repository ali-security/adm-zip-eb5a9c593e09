"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");

// Regression tests for CVE-2026-76845 (symlink attack):
// sanitize() only proves that the textual path of an entry stays under the
// extraction root. A symlink (or Windows junction) that already exists inside the
// root is followed by mkdir()/open(), so an entry such as "link/pwned.txt" was
// written outside of the root. Extraction must refuse to write through any symlink
// below the root, while a root that itself lives behind a symlink still extracts.

const PAYLOAD = "pwned";

// Errors meaning links cannot be created here (e.g. Windows without the symlink
// privilege): the test is skipped instead of failed.
const LINK_UNSUPPORTED = ["EPERM", "EACCES", "ENOTSUP", "ENOSYS"];

function link(ctx, target, path, type) {
    try {
        fs.symlinkSync(target, path, type);
    } catch (e) {
        if (LINK_UNSUPPORTED.indexOf(e.code) !== -1) ctx.skip();
        throw e;
    }
}

// a round-tripped archive holding the given entries ("name/" is a directory)
function archive(names, content) {
    const zip = new Zip();
    names.forEach((name) => zip.addFile(name, name.endsWith("/") ? null : Buffer.from(content || PAYLOAD)));
    return new Zip(zip.toBuffer());
}

function expectRejected(promise, check) {
    return promise.then(
        () => {
            throw new Error("extraction through a symlink must fail");
        },
        (err) => check(err)
    );
}

describe("adm-zip symlink extraction - CVE-2026-76845", () => {
    let base;
    let destination;
    let outside;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        destination = pth.join(base, "dest");
        outside = pth.join(base, "outside");
        fs.mkdirSync(destination);
        fs.mkdirSync(outside);
    });

    afterEach((done) => rimraf(base, done));

    // directory link inside the extraction root that points outside of it
    // ("junction" so Windows can create it without the symlink privilege)
    function linkDirOutside(ctx) {
        link(ctx, outside, pth.join(destination, "link"), "junction");
    }

    it("extractAllTo refuses to write a file through a directory symlink", function () {
        linkDirOutside(this);
        const extract = archive(["link/pwned.txt"]);

        expect(() => extract.extractAllTo(destination, true)).to.throw(/There is a file in the way/);
        expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.be.false;
    });

    it("extractAllTo refuses to create a directory through a directory symlink", function () {
        linkDirOutside(this);
        const extract = archive(["link/sub/"]);

        expect(() => extract.extractAllTo(destination, true)).to.throw(/There is a file in the way/);
        expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
    });

    it("extractAllTo refuses to overwrite a file through a file symlink", function () {
        const secret = pth.join(outside, "secret.txt");
        fs.writeFileSync(secret, "original");
        link(this, secret, pth.join(destination, "victim.txt"), "file");
        const extract = archive(["victim.txt"]);

        expect(() => extract.extractAllTo(destination, true)).to.throw(/There is a file in the way/);
        expect(fs.readFileSync(secret, "utf8")).to.equal("original");
    });

    it("extractEntryTo refuses to write a file through a directory symlink", function () {
        linkDirOutside(this);
        const extract = archive(["link/pwned.txt"]);

        expect(() => extract.extractEntryTo("link/pwned.txt", destination, true, true)).to.throw(/There is a file in the way/);
        expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.be.false;
    });

    it("extractEntryTo refuses to write directory children through a directory symlink", function () {
        linkDirOutside(this);
        const extract = archive(["link/", "link/pwned.txt"]);

        expect(() => extract.extractEntryTo("link/", destination, true, true)).to.throw(/There is a file in the way/);
        expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.be.false;
    });

    it("extractAllToAsync refuses to write a file through a directory symlink", function () {
        linkDirOutside(this);
        const extract = archive(["link/pwned.txt"]);

        return expectRejected(extract.extractAllToAsync(destination, true), (err) => {
            expect(err.message).to.match(/There is a file in the way/);
            expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.be.false;
        });
    });

    it("extractAllToAsync refuses to create a directory through a directory symlink", function () {
        linkDirOutside(this);
        const extract = archive(["link/sub/"]);

        return expectRejected(extract.extractAllToAsync(destination, true), () => {
            expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
        });
    });

    it("still extracts into a root that is itself reached through a symlink", function () {
        const rootLink = pth.join(base, "rootlink");
        link(this, destination, rootLink, "junction");
        const extract = archive(["dir/", "dir/file.txt", "top.txt"], "content");

        extract.extractAllTo(rootLink, true);
        expect(fs.readFileSync(pth.join(destination, "dir", "file.txt"), "utf8")).to.equal("content");
        expect(fs.readFileSync(pth.join(destination, "top.txt"), "utf8")).to.equal("content");

        return extract.extractAllToAsync(rootLink, true).then(() => {
            expect(fs.readFileSync(pth.join(destination, "dir", "file.txt"), "utf8")).to.equal("content");
        });
    });
});
