# uuidq

Inspect, validate, and generate UUIDs from the command line.

Most UUIDs are opaque, but not all of them: version 1 UUIDs embed the
exact timestamp they were minted and a node id (usually the generating
machine's MAC address). uuidq decodes that, so you can see what an ID
leaks before pasting it into a public issue — and generate IDs that leak
nothing.

Dependency-free Python (standard library only), Python 3.8+.

## Usage

```bash
python3 uuidq.py inspect 6ba7b810-9dad-11d1-80b4-00c04fd430c8
python3 uuidq.py inspect --json <uuid> [<uuid> ...]
python3 uuidq.py check <uuid> [<uuid> ...]     # exit 0 only if all parse
python3 uuidq.py new                            # one random v4
python3 uuidq.py new --count 5
python3 uuidq.py new --version 5 --name example.com            # name-based
python3 uuidq.py new --version 5 --namespace url --name https://example.com
python3 uuidq.py new --version 1 --random-node  # v1 without your MAC
```

Example:

```
$ python3 uuidq.py inspect 6ba7b810-9dad-11d1-80b4-00c04fd430c8
6ba7b810-9dad-11d1-80b4-00c04fd430c8
  version: 1 (time-based (timestamp + node id embedded))
  variant: specified in RFC 4122
  nil UUID: no
  minted (UTC): 1998-02-04T22:13:53.151182+00:00
  node: 00:c0:4f:d4:30:c8 (multicast=False, locally administered=False)
  clock sequence: 180
```

(That one is the well-known DNS namespace UUID — minted in 1998, which is
exactly the kind of thing `inspect` is for.)

Accepted input spellings: hyphenated, bare 32-char hex, `{braced}`, and
`urn:uuid:...`, in either case.

## Generation

- **v4** (default): random, the safe default.
- **v5 / v3**: deterministic hash of namespace + name (`dns`, `url`,
  `oid`, `x500`, or any UUID as a custom namespace). Same input, same ID,
  on every machine — good for idempotent imports.
- **v1**: time-based. `--random-node` substitutes a random node id with
  the multicast bit set (RFC 4122 §4.5) instead of embedding this
  machine's MAC address.

Exit codes: `0` success, `1` an inspected/checked UUID was invalid,
`2` bad arguments (e.g. v3/v5 without `--name`).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

25 tests covering every input spelling, v1 timestamp/node decoding, the
nil UUID, deterministic v3/v5 generation, and CLI exit codes.

## Author

Ujjwal Bhatia. MIT licensed — see `LICENSE`.
