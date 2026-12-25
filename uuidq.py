#!/usr/bin/env python3
"""uuidq - inspect, validate, and generate UUIDs.

Decodes any UUID string (hyphenated, bare hex, braced, or ``urn:uuid:``)
into its version, variant, and fields.  Version 1 UUIDs embed a timestamp
and a node id, which uuidq surfaces - handy for spotting when (and roughly
where) an ID was minted before you paste it into a public issue.

Standard library only.  Python 3.8+.
"""
import argparse
import datetime
import json
import sys
import uuid

NAMESPACES = {
    "dns": uuid.NAMESPACE_DNS,
    "url": uuid.NAMESPACE_URL,
    "oid": uuid.NAMESPACE_OID,
    "x500": uuid.NAMESPACE_X500,
}

VERSION_NOTES = {
    1: "time-based (timestamp + node id embedded)",
    2: "DCE security (rare)",
    3: "name-based, MD5 hash of namespace + name",
    4: "random",
    5: "name-based, SHA-1 hash of namespace + name",
}


def parse(text):
    """Parse a UUID in any common spelling; raise ValueError if invalid."""
    cleaned = text.strip()
    if cleaned.lower().startswith("urn:uuid:"):
        cleaned = cleaned[9:]
    if cleaned.startswith("{") and cleaned.endswith("}"):
        cleaned = cleaned[1:-1]
    return uuid.UUID(cleaned)


def node_mac(node):
    """Format a 48-bit node id as a MAC-style address."""
    return ":".join("%02x" % ((node >> shift) & 0xFF)
                    for shift in (40, 32, 24, 16, 8, 0))


def inspect_uuid(value):
    """Return a dict describing a uuid.UUID (or a string to parse)."""
    u = value if isinstance(value, uuid.UUID) else parse(value)
    info = {
        "uuid": str(u),
        "hex": u.hex,
        "urn": u.urn,
        "is_nil": u.int == 0,
        "version": u.version,
        "version_note": VERSION_NOTES.get(u.version, "unknown version"),
        "variant": u.variant,
        "fields": {
            "time_low": "%08x" % u.time_low,
            "time_mid": "%04x" % u.time_mid,
            "time_hi_version": "%04x" % u.time_hi_version,
            "clock_seq_hi_variant": "%02x" % u.clock_seq_hi_variant,
            "clock_seq_low": "%02x" % u.clock_seq_low,
            "node": "%012x" % u.node,
        },
    }
    if u.version == 1:
        # u.time is 100-ns intervals since 1582-10-15; uuid module handles
        # the epoch offset via the Gregorian-to-Unix delta below.
        unix_seconds = (u.time - 0x01B21DD213814000) / 1e7
        stamp = datetime.datetime.fromtimestamp(
            unix_seconds, tz=datetime.timezone.utc)
        info["timestamp_utc"] = stamp.isoformat()
        info["clock_seq"] = u.clock_seq
        info["node_mac"] = node_mac(u.node)
        # First octet bit 0 = multicast, bit 1 = locally administered.
        first_octet = (u.node >> 40) & 0xFF
        info["node_is_multicast"] = bool(first_octet & 0x01)
        info["node_is_locally_administered"] = bool(first_octet & 0x02)
    return info


def generate(version=4, count=1, namespace="dns", name=None, random_node=False):
    """Generate *count* UUIDs of the given version as strings."""
    if count < 1:
        raise ValueError("count must be at least 1")
    made = []
    for _ in range(count):
        if version == 4:
            made.append(str(uuid.uuid4()))
        elif version == 1:
            if random_node:
                # Random node id with the multicast bit set (RFC 4122 s4.5),
                # so this machine's MAC address is not embedded.
                import random
                node = random.getrandbits(48) | (1 << 40)
            else:
                node = uuid.getnode()
            made.append(str(uuid.uuid1(node=node)))
        elif version in (3, 5):
            if name is None:
                raise ValueError("version %d needs --name" % version)
            ns = NAMESPACES.get(namespace.lower())
            if ns is None:
                ns = parse(namespace)
            maker = uuid.uuid3 if version == 3 else uuid.uuid5
            made.append(str(maker(ns, name)))
        else:
            raise ValueError("unsupported version: %r (use 1, 3, 4 or 5)"
                             % (version,))
    return made


def format_info(info):
    lines = [
        info["uuid"],
        "  version: %s (%s)" % (info["version"], info["version_note"]),
        "  variant: %s" % info["variant"],
        "  nil UUID: %s" % ("yes" if info["is_nil"] else "no"),
    ]
    if "timestamp_utc" in info:
        lines.append("  minted (UTC): %s" % info["timestamp_utc"])
        lines.append("  node: %s (multicast=%s, locally administered=%s)" % (
            info["node_mac"], info["node_is_multicast"],
            info["node_is_locally_administered"]))
        lines.append("  clock sequence: %d" % info["clock_seq"])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="uuidq", description="Inspect, validate, and generate UUIDs.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="decode one or more UUIDs")
    p_inspect.add_argument("uuids", nargs="+")
    p_inspect.add_argument("--json", action="store_true")

    p_check = sub.add_parser("check", help="exit 0 only if every UUID parses")
    p_check.add_argument("uuids", nargs="+")

    p_new = sub.add_parser("new", help="generate UUIDs")
    p_new.add_argument("--version", type=int, default=4, choices=(1, 3, 4, 5))
    p_new.add_argument("--count", type=int, default=1)
    p_new.add_argument("--namespace", default="dns",
                       help="dns, url, oid, x500, or a UUID (v3/v5)")
    p_new.add_argument("--name", help="name to hash (required for v3/v5)")
    p_new.add_argument("--random-node", action="store_true",
                       help="v1: use a random node id, not this machine's MAC")
    p_new.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "inspect":
        results, bad = [], 0
        for text in args.uuids:
            try:
                results.append(inspect_uuid(text))
            except (ValueError, AttributeError):
                bad += 1
                print("uuidq: not a UUID: %s" % text, file=sys.stderr)
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            print("\n".join(format_info(r) for r in results))
        return 1 if bad else 0

    if args.command == "check":
        bad = 0
        for text in args.uuids:
            try:
                parse(text)
                print("ok      %s" % text)
            except (ValueError, AttributeError):
                bad += 1
                print("invalid %s" % text)
        return 1 if bad else 0

    try:
        made = generate(args.version, args.count, args.namespace,
                        args.name, args.random_node)
    except ValueError as exc:
        print("uuidq: %s" % exc, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(made, indent=2))
    else:
        print("\n".join(made))
    return 0


if __name__ == "__main__":
    sys.exit(main())
