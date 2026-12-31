# Parity with Python

Checks this binding against the PyPI package
[vodozemac](https://github.com/matrix-nio/vodozemac-python) 0.10.0 (MIT), which is
built on the Rust crate vodozemac 0.10.0; this binding has 0.12.0.

| File | |
|--|--|
| `peer.py` | The Python side. `make` writes the fixture, `serve` answers commands. |
| `python.tsv` | What Python made: pickles, keys, messages, exports. Read by the Rove tests (`tests/python-test.lisp`). **Test keys only.** |
| `parity.lisp` | System `cl-stack-vodozemac/parity`: Lisp and Python talk to each other, both ways. |
| `report.txt` | The last run of it. |

Both sides are the same Rust code, in two versions. So agreement shows that this
binding hands its data over correctly and that the versions understand each other,
not that the cryptography is right. For that, the Rove tests have answers from
elsewhere: RFC 8032 and RFC 7748 for single keys, and vectors of libolm.

Where a side must refuse, the reason is compared, not only that it did.

The live run is needed for what cannot be stored: Python reading what Lisp wrote,
and SAS, whose secrets neither side lets out.

```bash
cd tests/parity
uv run --no-project --with vodozemac==0.10.0 python peer.py make > python.tsv
```

```lisp
(asdf:load-system "cl-stack-vodozemac/parity")
(cl-stack-vodozemac/parity:run-parity)
```

Not compared, since the Python package does not have it: fallback keys, Megolm
`compare`, `merge` and `advance`, writing libolm pickles, signing with a bare
Ed25519 key. Reading libolm pickles is tested with libolm's own vectors.
