//! Fills the scalar-multiplication rows of the trace.

use num_bigint::{BigInt, BigUint};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use zeroize::Zeroizing;

use super::scalar_mul::{
    ACC_BASE, ACC_GROUPS, BUS_LIMB_BITS, BUS_LIMBS, BUS_X_BASE, BUS_Y_COLS, CANONICAL_CARRY_BASE,
    CARRIES, CarryShape, DIGITS_COL, GROUP_BITS, Groups, HOT_BASE, NIBBLE_BASE, NIBBLES,
    PHASE_CHECK_T, PHASE_CHECK_W, PHASE_CHECK_X, PHASE_CHECK_Y, PHASE_T, PHASE_W, PHASE_X_IN,
    PHASE_X_OUT, PHASE_XY, PHASE_Y_IN, PHASE_Y_OUT, PRODUCT_SHAPE, QUOTIENT_GROUP, QUOTIENT_WEIGHT,
    SCALAR_MUL_ROWS, STEP_ROWS, STEPS_PER_LIMB, VALUE_BITS, X_SHAPE, Y_SHAPE, digits, nibbles_of,
    product_groups, step_window, value_groups,
};
use super::scalar_mul_constraints::PUBLIC_KEY_VALUES;
use super::trace_builder::Row;
use crate::curve::{
    AffinePoint, FIELD_BITS, WINDOW_COUNT, WINDOW_ENTRIES, base_table, modulus, mul, scalar_windows,
};

/// The registers as they stand on the row being written.
struct Registers {
    nibbles: [KoalaBear; NIBBLES],
    acc: [Groups<KoalaBear>; 2],
    bus_x: [KoalaBear; BUS_LIMBS],
    bus_y: [KoalaBear; BUS_LIMBS],
    digits: KoalaBear,
}

impl Registers {
    fn write(&self, row: &mut Row) {
        row[NIBBLE_BASE..NIBBLE_BASE + NIBBLES].copy_from_slice(&self.nibbles);
        for (base, acc) in ACC_BASE.into_iter().zip(&self.acc) {
            row[base..base + acc.len()].copy_from_slice(acc);
        }
        row[BUS_X_BASE..BUS_X_BASE + BUS_LIMBS].copy_from_slice(&self.bus_x);
        for (col, limb) in BUS_Y_COLS.into_iter().zip(self.bus_y) {
            row[col] = limb;
        }
        row[DIGITS_COL] = self.digits;
    }
}

/// Writes the scalar multiplication into `rows`, for the scalar in `digest`: the first half
/// of the key-expansion digest, before clamping.
///
/// Returns the public values that bind the resulting public key.
pub(super) fn write_scalar_mul(
    rows: &mut [Row],
    digest: &[u8; 32],
) -> [KoalaBear; PUBLIC_KEY_VALUES] {
    assert_eq!(rows.len(), SCALAR_MUL_ROWS);
    let windows = scalar_windows(digest);

    let mut point = AffinePoint::identity();
    let mut t = BigUint::ZERO;
    let mut registers = Registers {
        nibbles: [KoalaBear::ZERO; NIBBLES],
        acc: [[KoalaBear::ZERO; ACC_GROUPS]; 2],
        bus_x: limbs_of(&point.x),
        bus_y: limbs_of(&point.y),
        digits: KoalaBear::ZERO,
    };

    for (step, step_rows) in rows.chunks_mut(STEP_ROWS).take(WINDOW_COUNT).enumerate() {
        let window = step_window(step);
        let raw = Zeroizing::new(windows[window]);
        let entry = &base_table()[window][*raw];
        let hot: [KoalaBear; WINDOW_ENTRIES] =
            core::array::from_fn(|i| KoalaBear::from_bool(i == *raw));
        let hot = Some(&hot);

        let w = mul(&entry.dxy, &t);
        let sum = point.add(&entry.point);

        // t: closes t = x·y, opens w = D·t.
        let bits = write_value(&mut step_rows[PHASE_T], &registers, &t, hot);
        sub_assign(&mut registers.acc[0], &value_groups(&bits));
        registers.acc[1] = product_groups(&bits, &nibbles_of(&entry.dxy));
        let carried = if step % STEPS_PER_LIMB == 0 {
            KoalaBear::ZERO
        } else {
            registers.digits * KoalaBear::from_usize(WINDOW_ENTRIES)
        };
        registers.digits = carried + KoalaBear::from_usize(*raw);
        write_check(
            &mut step_rows[PHASE_CHECK_T],
            &registers,
            0,
            PRODUCT_SHAPE,
            hot,
        );

        // w: closes w = D·t.
        let bits = write_value(&mut step_rows[PHASE_W], &registers, &w, hot);
        sub_assign(&mut registers.acc[1], &value_groups(&bits));
        registers.nibbles = nibbles_of(&w);
        write_check(
            &mut step_rows[PHASE_CHECK_W],
            &registers,
            1,
            PRODUCT_SHAPE,
            hot,
        );

        // x and y: the right-hand sides −(x·Y + y·X) and −(x·X + y·Y).
        let (table_x, table_y) = (nibbles_of(&entry.point.x), nibbles_of(&entry.point.y));
        let bits = write_value(&mut step_rows[PHASE_X_IN], &registers, &point.x, hot);
        registers.acc[0] = negate(&product_groups(&bits, &table_y));
        registers.acc[1] = negate(&product_groups(&bits, &table_x));
        let bits = write_value(&mut step_rows[PHASE_Y_IN], &registers, &point.y, hot);
        sub_assign(&mut registers.acc[0], &product_groups(&bits, &table_x));
        sub_assign(&mut registers.acc[1], &product_groups(&bits, &table_y));

        // x': closes x' + x'·w − (x·Y + y·X).
        let bits = write_value(&mut step_rows[PHASE_X_OUT], &registers, &sum.x, None);
        add_assign(&mut registers.acc[0], &value_groups(&bits));
        add_assign(
            &mut registers.acc[0],
            &product_groups(&bits, &registers.nibbles),
        );
        registers.bus_x = limbs_of(&sum.x);
        write_check(&mut step_rows[PHASE_CHECK_X], &registers, 0, X_SHAPE, None);

        // y': closes y' − y'·w − (y·Y + x·X).
        let bits = write_value(&mut step_rows[PHASE_Y_OUT], &registers, &sum.y, None);
        add_assign(&mut registers.acc[1], &value_groups(&bits));
        sub_assign(
            &mut registers.acc[1],
            &product_groups(&bits, &registers.nibbles),
        );
        registers.bus_y = limbs_of(&sum.y);
        registers.nibbles = nibbles_of(&sum.y);
        write_check(&mut step_rows[PHASE_CHECK_Y], &registers, 1, Y_SHAPE, None);

        // x' beside the nibbles of y': opens t' = x'·y'.  The last step stops here.
        t = mul(&sum.x, &sum.y);
        point = sum;
        if step + 1 < WINDOW_COUNT {
            let bits = write_value(&mut step_rows[PHASE_XY], &registers, &point.x, None);
            registers.acc[0] = product_groups(&bits, &registers.nibbles);
        }
    }

    // The final rows hold each coordinate plus 19, which shows it is below the modulus.
    let [x_row, y_row] = &mut rows[SCALAR_MUL_ROWS - 2..] else {
        unreachable!("the scalar multiplication ends with two final rows");
    };
    for (row, coordinate) in [(x_row, &point.x), (y_row, &point.y)] {
        registers.write(row);
        write_plus_19(row, coordinate);
    }

    let mut public = [KoalaBear::ZERO; PUBLIC_KEY_VALUES];
    public[..BUS_LIMBS].copy_from_slice(&registers.bus_y);
    public[BUS_LIMBS] = KoalaBear::from_bool(point.x.bit(0));
    public
}

/// The public values that bind `public_key`.
///
/// A key whose `y` is not below the field modulus yields values no proof can match.
pub(crate) fn public_key_values(public_key: &[u8; 32]) -> [KoalaBear; PUBLIC_KEY_VALUES] {
    let mut y_bytes = *public_key;
    y_bytes[31] &= 0x7f;
    let mut public = [KoalaBear::ZERO; PUBLIC_KEY_VALUES];
    public[..BUS_LIMBS].copy_from_slice(&limbs_of(&BigUint::from_bytes_le(&y_bytes)));
    public[BUS_LIMBS] = KoalaBear::from_bool(public_key[31] >> 7 == 1);
    public
}

/// Writes a value row: the registers, the value as bits and, while the step's table point
/// is being read, the bits that select it.  Returns the value's bits.
fn write_value(
    row: &mut Row,
    registers: &Registers,
    value: &BigUint,
    hot: Option<&[KoalaBear; WINDOW_ENTRIES]>,
) -> [KoalaBear; VALUE_BITS] {
    registers.write(row);
    let bits = bits_of(value);
    row[..VALUE_BITS].copy_from_slice(&bits);
    if let Some(hot) = hot {
        row[HOT_BASE..HOT_BASE + WINDOW_ENTRIES].copy_from_slice(hot);
    }
    bits
}

/// Writes a check row: the registers, then the quotient and carries that show accumulator
/// `slot` is a multiple of the field modulus.
fn write_check(
    row: &mut Row,
    registers: &Registers,
    slot: usize,
    shape: CarryShape,
    hot: Option<&[KoalaBear; WINDOW_ENTRIES]>,
) {
    registers.write(row);
    if let Some(hot) = hot {
        row[HOT_BASE..HOT_BASE + WINDOW_ENTRIES].copy_from_slice(hot);
    }

    // The accumulator's groups are small integers, so their field elements lift exactly.
    let mut groups = registers.acc[slot].map(centered);
    let total = groups
        .iter()
        .rev()
        .fold(BigInt::ZERO, |total, &group| (total << GROUP_BITS) + group);
    let quotient = &total / BigInt::from(modulus().clone());
    assert_eq!(
        &quotient * BigInt::from(modulus().clone()),
        total,
        "the identity does not hold modulo the field modulus"
    );
    let quotient = i64::try_from(quotient).expect("the quotient is small");
    groups[0] += 19 * quotient;
    groups[QUOTIENT_GROUP] -= i64::from(QUOTIENT_WEIGHT) * quotient;

    let mut write_field = |index: usize, value: i64| {
        let stored = value + i64::from(shape.offset);
        assert!(
            (0..1 << shape.width).contains(&stored),
            "a carry does not fit its bit columns"
        );
        for bit in 0..shape.width {
            row[index * shape.width + bit] = KoalaBear::from_bool((stored >> bit) & 1 == 1);
        }
    };
    let mut carry = 0;
    for (group, terms) in groups.into_iter().enumerate().take(CARRIES) {
        let sum = terms + carry;
        assert_eq!(sum % (1 << GROUP_BITS), 0, "a group does not carry exactly");
        carry = sum >> GROUP_BITS;
        write_field(group, carry);
    }
    assert_eq!(groups[CARRIES] + carry, 0, "the last group does not cancel");
    write_field(CARRIES, quotient);
}

/// Writes `value + 19` as bits, with the carries of the limb-wise addition.
fn write_plus_19(row: &mut Row, value: &BigUint) {
    let sum = value + BigUint::from(19_u8);
    assert!(
        sum.bits() <= FIELD_BITS as u64,
        "the coordinate is not reduced"
    );
    row[..VALUE_BITS].copy_from_slice(&bits_of(&sum));

    let mut carry = 0;
    for limb in 0..BUS_LIMBS {
        let width = BUS_LIMB_BITS.min(FIELD_BITS - limb * BUS_LIMB_BITS);
        let digit = (0..width).fold(0_u64, |digit, bit| {
            digit | u64::from(value.bit((limb * BUS_LIMB_BITS + bit) as u64)) << bit
        });
        carry = (digit + if limb == 0 { 19 } else { 0 } + carry) >> width;
        row[CANONICAL_CARRY_BASE + limb] = KoalaBear::from_u64(carry);
    }
}

/// The bits of a field element as field elements, least significant first.
fn bits_of(value: &BigUint) -> [KoalaBear; VALUE_BITS] {
    core::array::from_fn(|bit| KoalaBear::from_bool(value.bit(bit as u64)))
}

/// The bus limbs of a field element.
fn limbs_of(value: &BigUint) -> [KoalaBear; BUS_LIMBS] {
    let limbs = digits(&bits_of(value), BUS_LIMB_BITS);
    core::array::from_fn(|limb| limbs[limb])
}

/// The integer nearest zero that a field element stands for.
fn centered(value: KoalaBear) -> i64 {
    let (value, order) = (
        i64::from(value.as_canonical_u32()),
        i64::from(KoalaBear::ORDER_U32),
    );
    if value > order / 2 {
        value - order
    } else {
        value
    }
}

fn add_assign(acc: &mut Groups<KoalaBear>, terms: &Groups<KoalaBear>) {
    for (acc, term) in acc.iter_mut().zip(terms) {
        *acc += *term;
    }
}

fn sub_assign(acc: &mut Groups<KoalaBear>, terms: &Groups<KoalaBear>) {
    for (acc, term) in acc.iter_mut().zip(terms) {
        *acc -= *term;
    }
}

fn negate(terms: &Groups<KoalaBear>) -> Groups<KoalaBear> {
    terms.map(|term| -term)
}
