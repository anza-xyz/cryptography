#!/usr/bin/env python3
"""Generate src/aarch64/arith.s and arith_montgomery.s: the AArch64 NEON polynomial arithmetic.

Run from the crate root: `python3 scripts/gen_aarch64.py`.

Every routine works on four 32-bit coefficients per vector register. Only v0-v7 and v16-v31 are
used, so nothing has to be saved (AAPCS64 preserves the low halves of v8-v15 only).

Multiplication by a constant `z` uses the Barrett form of "Neon NTT" (Becker, Hwang,
Kannwischer, Yang, Yang, TCHES 2022): with `z' = round(z * 2^31 / Q)` precomputed,

    b * z mod Q  =  lo32(b * z) - Q * sqrdmulh(b, z')

which is three instructions and lands in `(-Q, Q)` for any 32-bit `b`. The Montgomery form of
the same butterfly (four instructions) goes to arith_montgomery.s only so the two can be timed
against each other. The twiddle tables are built in Rust (`src/aarch64/mod.rs`) and are read
strictly front to back.
"""

DATA = [f"v{i}" for i in range(8)]
Q = "v16"
SCRATCH = [f"v{i}" for i in range(17, 32)]


class Emitter:
    def __init__(self):
        self.lines = []
        self.free = []

    def op(self, text):
        self.lines.append("    " + text)

    def raw(self, text):
        self.lines.append(text)

    def take(self):
        return self.free.pop(0)

    def give(self, *regs):
        self.free.extend(regs)

    def take_run(self, count):
        """`count` free registers with consecutive numbers, for ld4/st4."""
        numbers = sorted(int(r[1:]) for r in self.free)
        for first in numbers:
            run = [f"v{first + i}" for i in range(count)]
            if all(r in self.free for r in run):
                for r in run:
                    self.free.remove(r)
                return run
        raise RuntimeError("no consecutive registers free")


def mulmod(e, montgomery, jobs):
    """jobs: (dst, src, z, zt); dst may equal src. z and zt are full operands such as
    `v20.4s` or `v20.s[1]`. Stages are interleaved across the jobs."""
    temps = [e.take() for _ in jobs]
    if montgomery:
        # z is the twiddle in Montgomery form, zt = z * Q^-1 mod 2^32.
        for (dst, src, z, zt), t in zip(jobs, temps):
            e.op(f"mul {t}.4s, {src}.4s, {zt}")
        for (dst, src, z, zt), t in zip(jobs, temps):
            e.op(f"sqdmulh {dst}.4s, {src}.4s, {z}")
        for (dst, src, z, zt), t in zip(jobs, temps):
            e.op(f"sqdmulh {t}.4s, {t}.4s, {Q}.4s")
        for (dst, src, z, zt), t in zip(jobs, temps):
            e.op(f"shsub {dst}.4s, {dst}.4s, {t}.4s")
    else:
        for (dst, src, z, zt), t in zip(jobs, temps):
            e.op(f"sqrdmulh {t}.4s, {src}.4s, {zt}")
        for (dst, src, z, zt), t in zip(jobs, temps):
            e.op(f"mul {dst}.4s, {src}.4s, {z}")
        for (dst, src, z, zt), t in zip(jobs, temps):
            e.op(f"mls {dst}.4s, {t}.4s, {Q}.4s")
    e.give(*temps)


def forward_layer(e, montgomery, regs, pairs, outputs=None):
    """Cooley-Tukey butterflies (a, b) -> (a + b z, a - b z). pairs: (i, j, z, zt) with indices
    into regs, which is updated in place. outputs: optional (reg_a, reg_b) per pair."""
    mulmod(e, montgomery, [(regs[j], regs[j], z, zt) for (i, j, z, zt) in pairs])
    for n, (i, j, z, zt) in enumerate(pairs):
        out_a, out_b = outputs[n] if outputs else (regs[i], e.take())
        e.op(f"sub {out_b}.4s, {regs[i]}.4s, {regs[j]}.4s")
        e.op(f"add {out_a}.4s, {regs[i]}.4s, {regs[j]}.4s")
        if outputs:
            e.give(regs[i], regs[j])
        else:
            e.give(regs[j])
        regs[i], regs[j] = out_a, out_b


def inverse_layer(e, regs, pairs):
    """Gentleman-Sande butterflies (a, b) -> (a + b, (a - b) z)."""
    temps = [e.take() for _ in pairs]
    for (i, j, z, zt), t in zip(pairs, temps):
        e.op(f"sub {t}.4s, {regs[i]}.4s, {regs[j]}.4s")
        e.op(f"add {regs[i]}.4s, {regs[i]}.4s, {regs[j]}.4s")
    mulmod(e, False, [(regs[j], t, z, zt) for (i, j, z, zt), t in zip(pairs, temps)])
    e.give(*temps)


def transpose(e, regs, group):
    """4x4 transpose of the registers regs[group], in place."""
    g = [regs[i] for i in group]
    t = [e.take() for _ in range(4)]
    e.op(f"trn1 {t[0]}.4s, {g[0]}.4s, {g[1]}.4s")
    e.op(f"trn2 {t[1]}.4s, {g[0]}.4s, {g[1]}.4s")
    e.op(f"trn1 {t[2]}.4s, {g[2]}.4s, {g[3]}.4s")
    e.op(f"trn2 {t[3]}.4s, {g[2]}.4s, {g[3]}.4s")
    e.op(f"trn1 {g[0]}.2d, {t[0]}.2d, {t[2]}.2d")
    e.op(f"trn2 {g[2]}.2d, {t[0]}.2d, {t[2]}.2d")
    e.op(f"trn1 {g[1]}.2d, {t[1]}.2d, {t[3]}.2d")
    e.op(f"trn2 {g[3]}.2d, {t[1]}.2d, {t[3]}.2d")
    e.give(*t)


def load_twiddles(e, count):
    regs = [e.take() for _ in range(count)]
    for i in range(0, count - 1, 2):
        e.op(f"ldp q{regs[i][1:]}, q{regs[i + 1][1:]}, [x1], #32")
    if count % 2:
        e.op(f"ldr q{regs[-1][1:]}, [x1], #16")
    return regs


def load_q(e):
    e.op("mov w9, #0xe001")
    e.op("movk w9, #0x7f, lsl #16")
    e.op(f"dup {Q}.4s, w9")


def lanes(z, zt):
    """Operands for the seven twiddles held in the low lanes of two register pairs."""
    return [(f"{z[n // 4]}.s[{n % 4}]", f"{zt[n // 4]}.s[{n % 4}]") for n in range(7)]


def three_layers(lane):
    """Pairs of three merged layers on eight vectors, widest first; lane[0] is the widest twiddle."""
    return [
        [(i, i + 4, *lane[0]) for i in range(4)],
        [(0, 2, *lane[1]), (1, 3, *lane[1]), (4, 6, *lane[2]), (5, 7, *lane[2])],
        [(2 * i, 2 * i + 1, *lane[3 + i]) for i in range(4)],
    ]


def ntt(name, montgomery):
    e = Emitter()
    e.give(*SCRATCH)
    e.raw(f"FUNC {name}")
    load_q(e)

    # Layers 1-3: coefficients 32 apart, one column of eight vectors at a time.
    tw = load_twiddles(e, 4)
    e.op("mov x2, #8")
    e.raw("1:")
    regs = list(DATA)
    for i, r in enumerate(regs):
        e.op(f"ldr q{r[1:]}, [x0, #{128 * i}]")
    for layer in three_layers(lanes(tw[:2], tw[2:])):
        forward_layer(e, montgomery, regs, layer)
    for i, r in enumerate(regs):
        e.op(f"str q{r[1:]}, [x0, #{128 * i}]")
    e.op("add x0, x0, #16")
    e.op("subs x2, x2, #1")
    e.op("b.ne 1b")
    e.op("sub x0, x0, #128")
    e.give(*tw)
    # The register set must be the same on every path; restore the canonical assignment.
    e.free = list(SCRATCH)

    # Layers 4-8: one block of 32 coefficients at a time.
    e.op("mov x2, #8")
    e.raw("2:")
    regs = list(DATA)
    for i, r in enumerate(regs):
        e.op(f"ldr q{r[1:]}, [x0, #{16 * i}]")
    tw = load_twiddles(e, 4)
    for layer in three_layers(lanes(tw[:2], tw[2:])):
        forward_layer(e, montgomery, regs, layer)
    e.give(*tw)
    for group in ([0, 1, 2, 3], [4, 5, 6, 7]):
        # Coefficient c of every vector of the group goes to vector c, so that the last two
        # layers pair up whole vectors again.
        transpose(e, regs, group)
        z7, z7t, z8a, z8at, z8b, z8bt = load_twiddles(e, 6)
        a, b, c, d = group
        forward_layer(e, montgomery, regs, [(a, c, f"{z7}.4s", f"{z7t}.4s"), (b, d, f"{z7}.4s", f"{z7t}.4s")])
        e.give(z7, z7t)
        out = e.take_run(4)
        forward_layer(
            e,
            montgomery,
            regs,
            [(a, b, f"{z8a}.4s", f"{z8at}.4s"), (c, d, f"{z8b}.4s", f"{z8bt}.4s")],
            outputs=[(out[0], out[1]), (out[2], out[3])],
        )
        e.give(z8a, z8at, z8b, z8bt)
        # st4 interleaves the four registers, which undoes the transpose.
        e.op(f"st4 {{{out[0]}.4s, {out[1]}.4s, {out[2]}.4s, {out[3]}.4s}}, [x0], #64")
        e.give(*out)
    e.op("subs x2, x2, #1")
    e.op("b.ne 2b")
    e.op("ret")
    e.raw(f"ENDFUNC {name}")
    return e.lines


def intt(name):
    e = Emitter()
    e.give(*SCRATCH)
    e.raw(f"FUNC {name}")
    load_q(e)

    # Layers 8-4: one block of 32 coefficients at a time.
    e.op("mov x2, #8")
    e.raw("1:")
    regs = list(DATA)
    for group in ([0, 1, 2, 3], [4, 5, 6, 7]):
        # ld4 de-interleaves: coefficient c of every vector of the group lands in vector c.
        g = [regs[i] for i in group]
        e.op(f"ld4 {{{g[0]}.4s, {g[1]}.4s, {g[2]}.4s, {g[3]}.4s}}, [x0], #64")
        z8a, z8at, z8b, z8bt, z7, z7t = load_twiddles(e, 6)
        a, b, c, d = group
        inverse_layer(e, regs, [(a, b, f"{z8a}.4s", f"{z8at}.4s"), (c, d, f"{z8b}.4s", f"{z8bt}.4s")])
        inverse_layer(e, regs, [(a, c, f"{z7}.4s", f"{z7t}.4s"), (b, d, f"{z7}.4s", f"{z7t}.4s")])
        e.give(z8a, z8at, z8b, z8bt, z7, z7t)
        transpose(e, regs, group)
    tw = load_twiddles(e, 4)
    for layer in reversed(three_layers(list(reversed(lanes(tw[:2], tw[2:]))))):
        inverse_layer(e, regs, layer)
    e.give(*tw)
    for i, r in enumerate(regs):
        e.op(f"str q{r[1:]}, [x0, #{16 * i - 128}]")
    e.op("subs x2, x2, #1")
    e.op("b.ne 1b")
    e.op("sub x0, x0, #1024")

    # Layers 3-1. The last layer also multiplies by the scaling constant `f`: the difference
    # branch has it folded into its twiddle, the sum branch gets a multiplication of its own.
    tw = load_twiddles(e, 4)
    lane = lanes(tw[:2], tw[2:])
    f = (f"{tw[1]}.s[2]", f"{tw[3]}.s[2]")
    last = (f"{tw[1]}.s[3]", f"{tw[3]}.s[3]")
    e.op("mov x2, #8")
    e.raw("2:")
    regs = list(DATA)
    for i, r in enumerate(regs):
        e.op(f"ldr q{r[1:]}, [x0, #{128 * i}]")
    inverse_layer(e, regs, [(2 * i, 2 * i + 1, *lane[i]) for i in range(4)])
    inverse_layer(e, regs, [(0, 2, *lane[4]), (1, 3, *lane[4]), (4, 6, *lane[5]), (5, 7, *lane[5])])
    inverse_layer(e, regs, [(i, i + 4, *last) for i in range(4)])
    mulmod(e, False, [(regs[i], regs[i], *f) for i in range(4)])
    for i, r in enumerate(regs):
        e.op(f"str q{r[1:]}, [x0, #{128 * i}]")
    e.op("add x0, x0, #16")
    e.op("subs x2, x2, #1")
    e.op("b.ne 2b")
    e.op("ret")
    e.raw(f"ENDFUNC {name}")
    return e.lines


def dot(name, extra):
    """out (x0) = 2^-32 * sum of a[i] * b[i] over the x3 polynomials at x1 and x2.

    With `extra`, the sum has one more term: the product of the polynomials at x4 and x5.
    The products are accumulated in 64 bits and Montgomery-reduced once."""
    e = Emitter()
    e.raw(f"FUNC {name}")
    if extra:
        e.op("mov x10, x4")
        e.op("mov x11, x5")
    load_q(e)
    e.op("mov w9, #0x2001")  # Q^-1 mod 2^32 = 0x03802001
    e.op("movk w9, #0x380, lsl #16")
    e.op("dup v17.4s, w9")
    e.op("mov x4, #32")
    e.raw("1:")
    for acc in range(18, 22):
        e.op(f"movi v{acc}.2d, #0")
    e.op("mov x5, x1")
    e.op("mov x6, x2")
    e.op("mov x7, x3")
    e.raw("2:")
    e.op("ldp q0, q1, [x5]")
    e.op("ldp q2, q3, [x6]")
    e.op("add x5, x5, #1024")
    e.op("add x6, x6, #1024")
    e.op("smlal v18.2d, v0.2s, v2.2s")
    e.op("smlal2 v19.2d, v0.4s, v2.4s")
    e.op("smlal v20.2d, v1.2s, v3.2s")
    e.op("smlal2 v21.2d, v1.4s, v3.4s")
    e.op("subs x7, x7, #1")
    e.op("b.ne 2b")
    if extra:
        e.op("ldp q0, q1, [x10], #32")
        e.op("ldp q2, q3, [x11], #32")
        e.op("smlal v18.2d, v0.2s, v2.2s")
        e.op("smlal2 v19.2d, v0.4s, v2.4s")
        e.op("smlal v20.2d, v1.2s, v3.2s")
        e.op("smlal2 v21.2d, v1.4s, v3.4s")
    # t = lo32(acc) * Q^-1; result = (acc - t * Q) >> 32.
    e.op("uzp1 v0.4s, v18.4s, v19.4s")
    e.op("uzp1 v1.4s, v20.4s, v21.4s")
    e.op("mul v0.4s, v0.4s, v17.4s")
    e.op("mul v1.4s, v1.4s, v17.4s")
    e.op(f"smlsl v18.2d, v0.2s, {Q}.2s")
    e.op(f"smlsl2 v19.2d, v0.4s, {Q}.4s")
    e.op(f"smlsl v20.2d, v1.2s, {Q}.2s")
    e.op(f"smlsl2 v21.2d, v1.4s, {Q}.4s")
    e.op("uzp2 v0.4s, v18.4s, v19.4s")
    e.op("uzp2 v1.4s, v20.4s, v21.4s")
    e.op("stp q0, q1, [x0], #32")
    e.op("add x1, x1, #32")
    e.op("add x2, x2, #32")
    e.op("subs x4, x4, #1")
    e.op("b.ne 1b")
    e.op("ret")
    e.raw(f"ENDFUNC {name}")
    return e.lines


HEADER = """// @generated by scripts/gen_aarch64.py. Do not edit.
//
// AArch64 NEON polynomial arithmetic for ML-DSA. `FUNC` and `ENDFUNC` are defined by the
// including Rust module. All routines are constant time: straight-line code and loops with
// fixed trip counts (the term count of the dot product is public).
"""

if __name__ == "__main__":
    out = [HEADER]
    out += ["// void ntt(int32_t a[256], const int32_t table[528])"] + ntt("solana_ml_dsa_aarch64_ntt", False) + [""]
    out += ["// void intt(int32_t a[256], const int32_t table[528])"] + intt("solana_ml_dsa_aarch64_intt") + [""]
    out += ["// void dot(int32_t out[256], const int32_t *a, const int32_t *b, size_t count)"]
    out += dot("solana_ml_dsa_aarch64_dot", False) + [""]
    out += ["// void dot_plus(int32_t out[256], const int32_t *a, const int32_t *b, size_t count,"]
    out += ["//               const int32_t a2[256], const int32_t b2[256])"]
    out += dot("solana_ml_dsa_aarch64_dot_plus", True) + [""]
    open("src/aarch64/arith.s", "w").write("\n".join(out) + "\n")

    out = [HEADER, "// The forward transform with Montgomery multiplication, built for tests only: it exists"]
    out += ["// to be timed against the Barrett one."]
    out += ntt("solana_ml_dsa_aarch64_ntt_montgomery", True)
    open("src/aarch64/arith_montgomery.s", "w").write("\n".join(out) + "\n")
