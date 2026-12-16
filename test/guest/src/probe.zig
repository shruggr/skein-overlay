//! The guest's probe: a step of an app other than the overlay that CALLS the overlay's check
//! `admits` (one table of functions: a function is found by its name however it is called, and is
//! handed the input its own type asks for; what it may write is decided by how it was called). The
//! row `/guest/admits` (a typed BEEF row) starts the class `admits`, whose one step calls
//! `overlay.overlay.admits` with the request's `x-topics` and its BEEF object, as the row
//! `/overlay/submit` hands them to that check, and answers the verdict it got (dag-cbor): `{pass:
//! …}` or `{response: …}`.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");

const Value = cbor.Value;

pub const None = struct {};

pub fn main() u8 {
    return sk.program(.{ .classes = .{ .admits = sk.Class(None, .{ .start = admitsStart }) } });
}

fn admitsStart(_: *None, in: sk.ArrivalOf(Value), s: *sk.Step) anyerror!sk.Next {
    const r = switch (in.kind) {
        .request => |r| r,
        else => return sk.report("guest.probe.admits: this handler starts on a request"),
    };
    const a = s.a;
    var hs = cbor.MapBuilder.init(a);
    if (sk.header(r.headers, "x-topics")) |t| try hs.put("x-topics", cbor.string(t));
    var arg = cbor.MapBuilder.init(a);
    try arg.put("headers", hs.value());
    try arg.put("body", r.body);
    const verdict = try s.call("overlay.overlay.admits", arg.value());
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.int(200));
    try m.put("type", cbor.string("application/cbor"));
    try m.put("body", .{ .bytes = try cbor.encode(a, verdict) });
    return s.done(m.value());
}
