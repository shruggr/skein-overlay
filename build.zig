// skein-overlay: the overlay services engine (BRC-22 submit, BRC-24 lookup), a skein app, with the
// example topic managers and lookup service it is tested with. Zig 0.16.0, wasm32-wasi, over the SDK
// (skein-sdk: `cbor`, `sk`, `app`, `chain`) — a path dependency on the local skein-sdk `next`
// worktree while `next` is local.
//
// Modules (what a topic manager or lookup service program imports):
//
//   topic    the topic manager contract: `topic.program(@This())`       src/topic.zig
//   lookup   the lookup service contract: `lookup.program(@This())`     src/lookup.zig
//
//   zig build        → zig-out/bin/overlay.wasm (the engine), topic-demo.wasm (tm_demo),
//                      topic-chain-demo.wasm (tm_chain_demo), lookup-demo.wasm (ls_demo)
//   zig build bin    the same, written to bin/*.wasm (the app tree's modules; committed), and the
//                    SDK's BEEF type module, written to bin/beef.wasm (committed): the submit row names
//                    it by its hash (etc/app.json `type`; `types: ["beef"]`); and the test app
//                    `guest` (test/guest: another app's topic manager and lookup service on the
//                    modules topic and lookup, and its probe: a step calling the overlay's check
//                    admits), written to test/guest/bin/{topic,lookup,probe}.wasm with the BEEF
//                    type its probe row names (test/guest/bin/beef.wasm)
//   zig build test   natively, the kernel mocked: the door, the check, the handlers, the chain's news,
//                    the lookup calls and reads, the contracts, the manifest
//   zig build dist   zig-out/dist/overlay/: the app as a host installs it (etc/app.json and the
//                    committed bin/*.wasm, nothing else)
//
// The build is reproducible: bin/*.wasm are what `zig build bin` writes.
const std = @import("std");

const programs = [_][2][]const u8{
    .{ "overlay", "src/engine.zig" },
    .{ "topic-demo", "src/topic_demo.zig" },
    .{ "topic-chain-demo", "src/topic_chain_demo.zig" },
    .{ "lookup-demo", "src/lookup_demo.zig" },
};

/// The test app `guest` (test/guest/etc/app.json): its programs, built on the modules topic and lookup.
const guest = [_][2][]const u8{
    .{ "topic", "test/guest/src/topic.zig" },
    .{ "lookup", "test/guest/src/lookup.zig" },
    .{ "probe", "test/guest/src/probe.zig" },
};

const Mods = struct { sdk: *std.Build.Dependency, topic: *std.Build.Module, lookup: *std.Build.Module };

/// The contract modules for one target, over the SDK's for that target.
fn mods(b: *std.Build, t: std.Build.ResolvedTarget, o: std.builtin.OptimizeMode, exported: bool) Mods {
    const sdk = b.dependency("skein_sdk", .{ .target = t, .optimize = o, .wallet = false, .chain = true });
    const imps: []const std.Build.Module.Import = &.{
        .{ .name = "cbor", .module = sdk.module("cbor") },
        .{ .name = "sk", .module = sdk.module("sk") },
        .{ .name = "chain", .module = sdk.module("chain") },
    };
    const mk = struct {
        fn f(bb: *std.Build, name: []const u8, path: []const u8, tt: std.Build.ResolvedTarget, oo: std.builtin.OptimizeMode, ex: bool, is: []const std.Build.Module.Import) *std.Build.Module {
            const opts: std.Build.Module.CreateOptions = .{ .root_source_file = bb.path(path), .target = tt, .optimize = oo, .imports = is };
            return if (ex) bb.addModule(name, opts) else bb.createModule(opts);
        }
    }.f;
    return .{
        .sdk = sdk,
        .topic = mk(b, "topic", "src/topic.zig", t, o, exported, imps),
        .lookup = mk(b, "lookup", "src/lookup.zig", t, o, exported, imps),
    };
}

fn module(b: *std.Build, m: Mods, t: std.Build.ResolvedTarget, o: std.builtin.OptimizeMode, strip: bool, root: []const u8) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path(root),
        .target = t,
        .optimize = o,
        .strip = strip,
        .imports = &.{
            .{ .name = "cbor", .module = m.sdk.module("cbor") },
            .{ .name = "sk", .module = m.sdk.module("sk") },
            .{ .name = "app", .module = m.sdk.module("app") },
            .{ .name = "chain", .module = m.sdk.module("chain") },
            .{ .name = "topic", .module = m.topic },
            .{ .name = "lookup", .module = m.lookup },
        },
    });
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    // The exported modules (what a dependent app imports), for the target it asks for.
    _ = mods(b, target, optimize, true);

    const wasi = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .wasi });
    const wm = mods(b, wasi, .ReleaseSafe, false);
    const bin = b.addUpdateSourceFiles();
    const dist = b.step("dist", "zig-out/dist/overlay/: etc/app.json and the committed bin/*.wasm, the clean install folder");
    dist.dependOn(&b.addInstallFile(b.path("etc/app.json"), "dist/overlay/etc/app.json").step);
    for (programs) |p| {
        const exe = b.addExecutable(.{ .name = p[0], .root_module = module(b, wm, wasi, .ReleaseSafe, true, p[1]) });
        b.installArtifact(exe);
        bin.addCopyFileToSource(exe.getEmittedBin(), b.fmt("bin/{s}.wasm", .{p[0]}));
        dist.dependOn(&b.addInstallFile(b.path(b.fmt("bin/{s}.wasm", .{p[0]})), b.fmt("dist/overlay/bin/{s}.wasm", .{p[0]})).step);
    }
    for (guest) |p| {
        const exe = b.addExecutable(.{ .name = b.fmt("guest-{s}", .{p[0]}), .root_module = module(b, wm, wasi, .ReleaseSafe, true, p[1]) });
        bin.addCopyFileToSource(exe.getEmittedBin(), b.fmt("test/guest/bin/{s}.wasm", .{p[0]}));
    }
    // The SDK's BEEF type module (always ReleaseSafe: its bytes are its name); the guest's probe row
    // names it too.
    bin.addCopyFileToSource(wm.sdk.artifact("beef").getEmittedBin(), "bin/beef.wasm");
    bin.addCopyFileToSource(wm.sdk.artifact("beef").getEmittedBin(), "test/guest/bin/beef.wasm");
    dist.dependOn(&b.addInstallFile(b.path("bin/beef.wasm"), "dist/overlay/bin/beef.wasm").step);
    b.step("bin", "write the modules into the app tree: bin/{overlay,topic-demo,topic-chain-demo,lookup-demo,beef}.wasm, test/guest/bin/{topic,lookup,probe,beef}.wasm").dependOn(&bin.step);

    // The manifest and the committed type module the tests check, copied at build time.
    const wf = b.addWriteFiles();
    _ = wf.addCopyFile(b.path("etc/app.json"), "app.json");
    _ = wf.addCopyFile(b.path("bin/beef.wasm"), "beef.wasm");
    _ = wf.addCopyFile(b.path("test/guest/etc/app.json"), "guest.json");
    const app_json = wf.add("app_json.zig", "//! etc/app.json (copied at build time).\npub const text = @embedFile(\"app.json\");\n");
    const guest_json = wf.add("guest_json.zig", "//! test/guest/etc/app.json (copied at build time).\npub const text = @embedFile(\"guest.json\");\n");
    const beef_wasm = wf.add("beef_wasm.zig", "//! bin/beef.wasm (copied at build time).\npub const bytes = @embedFile(\"beef.wasm\");\n");

    const nm = mods(b, target, .Debug, false);
    const test_mod = module(b, nm, target, .Debug, false, "test.zig");
    test_mod.addImport("app_json", b.createModule(.{ .root_source_file = app_json }));
    test_mod.addImport("guest_json", b.createModule(.{ .root_source_file = guest_json }));
    test_mod.addImport("beef_wasm", b.createModule(.{ .root_source_file = beef_wasm }));
    test_mod.addImport("beef_name", nm.sdk.module("beef_name"));
    test_mod.addImport("dagjson", nm.sdk.module("dagjson"));
    const tests = b.addTest(.{ .root_module = test_mod });
    const test_step = b.step("test", "natively, the kernel mocked: the door, the check, the handlers, the chain's news, the lookup calls and reads, the contracts, the manifest");
    test_step.dependOn(&b.addRunArtifact(tests).step);
}
