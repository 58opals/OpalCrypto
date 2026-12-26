#include <metal_stdlib>
using namespace metal;

struct U256 {
    uint v[8];
};

struct AddResult {
    U256 value;
    uint carry;
};

struct SubResult {
    U256 value;
    uint borrow;
};

struct Point {
    U256 x;
    U256 y;
    U256 z;
    bool infinity;
};

inline U256 u256_zero() {
    U256 r;
    for (uint i = 0; i < 8; i++) {
        r.v[i] = 0u;
    }
    return r;
}
inline U256 u256_one() {
    U256 r = u256_zero();
    r.v[0] = 1u;
    return r;
}

inline U256 field_p() {
    U256 r;
    r.v[0] = 0xfffffc2fu;
    r.v[1] = 0xfffffffeu;
    r.v[2] = 0xffffffffu;
    r.v[3] = 0xffffffffu;
    r.v[4] = 0xffffffffu;
    r.v[5] = 0xffffffffu;
    r.v[6] = 0xffffffffu;
    r.v[7] = 0xffffffffu;
    return r;
}

inline int u256_cmp(U256 a, U256 b) {
    for (int i = 7; i >= 0; i--) {
        if (a.v[i] < b.v[i]) {
            return -1;
        }
        if (a.v[i] > b.v[i]) {
            return 1;
        }
    }
    return 0;
}

inline bool u256_equal(U256 a, U256 b) {
    uint difference = 0u;
    for (uint i = 0; i < 8; i++) {
        difference |= a.v[i] ^ b.v[i];
    }
    return difference == 0u;
}

inline bool u256_is_zero(U256 a) {
    uint combined = 0u;
    for (uint i = 0; i < 8; i++) {
        combined |= a.v[i];
    }
    return combined == 0u;
}

inline AddResult u256_add_raw(U256 a, U256 b) {
    AddResult result;
    ulong carry = 0ul;
    for (uint i = 0; i < 8; i++) {
        ulong sum = ulong(a.v[i]) + ulong(b.v[i]) + carry;
        result.value.v[i] = uint(sum & 0xfffffffful);
        carry = sum >> 32;
    }
    result.carry = uint(carry);
    return result;
}

inline SubResult u256_sub_raw(U256 a, U256 b) {
    SubResult result;
    ulong borrow = 0ul;
    for (uint i = 0; i < 8; i++) {
        // A one-word subtraction is in [-2^32, 2^32-1]. In unsigned
        // 64-bit arithmetic only underflow can set its high bit.
        ulong difference = ulong(a.v[i]) - ulong(b.v[i]) - borrow;
        result.value.v[i] = uint(difference);
        borrow = difference >> 63;
    }
    result.borrow = uint(borrow);
    return result;
}

inline U256 field_add(U256 a, U256 b) {
    U256 p = field_p();
    AddResult added = u256_add_raw(a, b);
    U256 result = added.value;
    if (added.carry != 0u || u256_cmp(result, p) >= 0) {
        result = u256_sub_raw(result, p).value;
    }
    return result;
}

inline U256 field_sub(U256 a, U256 b) {
    U256 p = field_p();
    SubResult subtracted = u256_sub_raw(a, b);
    U256 result = subtracted.value;
    if (subtracted.borrow != 0u) {
        result = u256_add_raw(result, p).value;
    }
    return result;
}

inline U256 field_negate(U256 value) {
    if (u256_is_zero(value)) {
        return value;
    }
    return field_sub(u256_zero(), value);
}

inline U256 field_double(U256 a) {
    return field_add(a, a);
}

inline void multiply_words(U256 a, U256 b, thread uint *productWords) {
    // Initialize only the low half. Each row writes its carry to the
    // first untouched high word. Each accumulator is at most
    // (2^32 - 1)^2 + 2 * (2^32 - 1) = 2^64 - 1.
    for (uint index = 0u; index < 8u; index++) {
        productWords[index] = 0u;
    }
    #pragma clang loop unroll(full)
    for (uint row = 0u; row < 8u; row++) {
        ulong carry = 0ul;
        #pragma clang loop unroll(full)
        for (uint column = 0u; column < 8u; column++) {
            ulong sum = ulong(a.v[row]) * ulong(b.v[column]) + ulong(productWords[row + column]) + carry;
            productWords[row + column] = uint(sum);
            carry = sum >> 32;
        }
        productWords[row + 8u] = uint(carry);
    }
}

inline U256 reduce_secp256k1_product(thread const uint *productWords) {
    // For p = 2^256 - c and c = 2^32 + 977, the high half contributes
    // one shifted copy and one scaled copy. Accumulate both directly in
    // the result, carrying the preceding high word into the next column.
    U256 result;
    ulong previousHigh = 0ul;
    ulong carry = 0ul;
    for (uint index = 0u; index < 8u; index++) {
        ulong high = ulong(productWords[index + 8u]);
        ulong sum = ulong(productWords[index]) + high * 977ul + previousHigh + carry;
        result.v[index] = uint(sum);
        carry = sum >> 32;
        previousHigh = high;
    }

    // The high part is now at most c. Its contribution is at most c²,
    // so a wrap leaves a low part below c² and one final carry to fold.
    // Keep the shift separate: c² can require 65 bits.
    ulong high = previousHigh + carry;
    for (uint pass = 0u; pass < 2u; pass++) {
        ulong sum = ulong(result.v[0]) + high * 977ul;
        result.v[0] = uint(sum);
        sum = ulong(result.v[1]) + high + (sum >> 32);
        result.v[1] = uint(sum);
        for (uint index = 2u; index < 8u; index++) {
            sum = ulong(result.v[index]) + (sum >> 32);
            result.v[index] = uint(sum);
        }
        high = sum >> 32;
    }
    U256 p = field_p();
    if (u256_cmp(result, p) >= 0) {
        result = u256_sub_raw(result, p).value;
    }
    return result;
}

inline U256 field_mul(U256 a, U256 b) {
    uint productWords[16];
    multiply_words(a, b, productWords);
    return reduce_secp256k1_product(productWords);
}

inline U256 field_square(U256 value) {
    uint productWords[16];
    multiply_words(value, value, productWords);
    return reduce_secp256k1_product(productWords);
}

inline U256 field_square_repeated(U256 value, uint count) {
    for (uint index = 0u; index < count; index++) {
        value = field_square(value);
    }
    return value;
}

inline U256 field_sqrt_candidate(U256 value) {
    // Fixed addition chain for (p + 1) / 4. A value is a residue exactly
    // when squaring this candidate returns the original field element.
    U256 x2 = field_mul(field_square(value), value);
    U256 x3 = field_mul(field_square(x2), value);
    U256 x6 = field_mul(field_square_repeated(x3, 3u), x3);
    U256 x9 = field_mul(field_square_repeated(x6, 3u), x3);
    U256 x11 = field_mul(field_square_repeated(x9, 2u), x2);
    U256 x22 = field_mul(field_square_repeated(x11, 11u), x11);
    U256 x44 = field_mul(field_square_repeated(x22, 22u), x22);
    U256 x88 = field_mul(field_square_repeated(x44, 44u), x44);
    U256 x176 = field_mul(field_square_repeated(x88, 88u), x88);
    U256 x220 = field_mul(field_square_repeated(x176, 44u), x44);
    U256 x223 = field_mul(field_square_repeated(x220, 3u), x3);
    U256 result = field_mul(field_square_repeated(x223, 23u), x22);
    result = field_mul(field_square_repeated(result, 6u), x2);
    return field_square_repeated(result, 2u);
}

inline bool field_is_quadratic_residue(U256 value) {
    if (u256_is_zero(value)) {
        return true;
    }
    U256 candidate = field_sqrt_candidate(value);
    return u256_equal(field_square(candidate), value);
}

inline Point point_infinity() {
    Point point;
    point.x = u256_zero();
    point.y = u256_zero();
    point.z = u256_zero();
    point.infinity = true;
    return point;
}

inline Point point_from_affine(U256 x, U256 y) {
    Point point;
    point.x = x;
    point.y = y;
    point.z = u256_one();
    point.infinity = false;
    return point;
}

inline Point point_double(Point point) {
    if (point.infinity || u256_is_zero(point.y)) {
        return point_infinity();
    }

    U256 xSquared = field_square(point.x);
    U256 ySquared = field_square(point.y);
    U256 yFourth = field_square(ySquared);
    U256 yFourthTimesEight = field_double(field_double(field_double(yFourth)));
    U256 xPlusYSquared = field_add(point.x, ySquared);
    U256 delta = field_double(field_sub(field_sub(field_square(xPlusYSquared), xSquared), yFourth));
    U256 threeX = field_add(field_double(xSquared), xSquared);
    U256 resultX = field_sub(field_square(threeX), field_double(delta));
    U256 resultY = field_sub(field_mul(threeX, field_sub(delta, resultX)), yFourthTimesEight);
    U256 resultZ = field_double(field_mul(point.y, point.z));

    Point result;
    result.x = resultX;
    result.y = resultY;
    result.z = resultZ;
    result.infinity = false;
    return result;
}

inline Point point_add_affine(Point point, U256 otherX, U256 otherY) {
    if (point.infinity) {
        return point_from_affine(otherX, otherY);
    }

    U256 zSquared = field_square(point.z);
    U256 otherXAdjusted = field_mul(otherX, zSquared);
    U256 otherYAdjusted = field_mul(otherY, field_mul(zSquared, point.z));
    U256 xDifference = field_sub(otherXAdjusted, point.x);
    U256 yDifference = field_sub(otherYAdjusted, point.y);

    if (u256_is_zero(xDifference)) {
        return u256_is_zero(yDifference) ? point_double(point) : point_infinity();
    }

    U256 xDifferenceSquared = field_square(xDifference);
    U256 xDifferenceCubed = field_mul(xDifference, xDifferenceSquared);
    U256 xProduct = field_mul(point.x, xDifferenceSquared);

    U256 resultX = field_sub(field_sub(field_square(yDifference), xDifferenceCubed), field_double(xProduct));
    U256 resultY = field_sub(field_mul(yDifference, field_sub(xProduct, resultX)), field_mul(point.y, xDifferenceCubed));
    U256 resultZ = field_mul(point.z, xDifference);

    Point result;
    result.x = resultX;
    result.y = resultY;
    result.z = resultZ;
    result.infinity = false;
    return result;
}

inline Point point_add(Point first, Point second) {
    if (first.infinity) {
        return second;
    }
    if (second.infinity) {
        return first;
    }

    U256 firstZSquared = field_square(first.z);
    U256 secondZSquared = field_square(second.z);
    U256 firstXAdjusted = field_mul(first.x, secondZSquared);
    U256 secondXAdjusted = field_mul(second.x, firstZSquared);
    U256 firstZCubed = field_mul(firstZSquared, first.z);
    U256 secondZCubed = field_mul(secondZSquared, second.z);
    U256 firstYAdjusted = field_mul(first.y, secondZCubed);
    U256 secondYAdjusted = field_mul(second.y, firstZCubed);

    if (u256_equal(firstXAdjusted, secondXAdjusted)) {
        if (!u256_equal(firstYAdjusted, secondYAdjusted)) {
            return point_infinity();
        }
        return point_double(first);
    }

    U256 xDifference = field_sub(secondXAdjusted, firstXAdjusted);
    U256 xDifferenceSquared = field_square(field_double(xDifference));
    U256 xDifferenceCubed = field_mul(xDifference, xDifferenceSquared);
    U256 yDifference = field_double(field_sub(secondYAdjusted, firstYAdjusted));
    U256 firstProduct = field_mul(firstXAdjusted, xDifferenceSquared);
    U256 resultX = field_sub(field_sub(field_square(yDifference), xDifferenceCubed), field_double(firstProduct));
    U256 resultY = field_sub(
        field_mul(yDifference, field_sub(firstProduct, resultX)),
        field_double(field_mul(firstYAdjusted, xDifferenceCubed))
    );
    U256 resultZ = field_mul(
        field_sub(field_sub(field_square(field_add(first.z, second.z)), firstZSquared), secondZSquared),
        xDifference
    );

    Point result;
    result.x = resultX;
    result.y = resultY;
    result.z = resultZ;
    result.infinity = false;
    return result;
}

inline U256 read_u256(device const uint *records, uint base) {
    U256 value;
    for (uint i = 0; i < 8; i++) {
        value.v[i] = records[base + i];
    }
    return value;
}

inline U256 read_table_u256(device const uint *tables, uint tableBase, uint tableIndex, uint coordinateOffset) {
    U256 value;
    uint base = tableBase + (tableIndex * 16u) + coordinateOffset;
    for (uint i = 0; i < 8; i++) {
        value.v[i] = tables[base + i];
    }
    return value;
}

// Combine the four public digit streams for each bit. Work at the same
// loop iteration can then share a SIMD instruction even when lanes are
// adding different components. The lowest set bit keeps the original order.
inline int4 read_wnaf_digits(
    device const char *digits,
    uint recordIndex,
    uint index,
    uint recordCount
) {
    uint offset = index * recordCount + recordIndex;
    uint stride = 130u * recordCount;
    return int4(
        digits[offset],
        digits[offset + stride],
        digits[offset + 2u * stride],
        digits[offset + 3u * stride]
    );
}

inline uint active_components(int4 digits) {
    return uint(digits.x != 0) | (uint(digits.y != 0) << 1u) |
        (uint(digits.z != 0) << 2u) | (uint(digits.w != 0) << 3u);
}

inline Point add_wnaf_digit(Point result, device const uint *tables, uint component, int digit) {
    int magnitude = digit < 0 ? -digit : digit;
    uint tableIndex = uint(magnitude >> 1);
    uint tableBase = component * 512u;
    U256 x = read_table_u256(tables, tableBase, tableIndex, 0u);
    U256 y = read_table_u256(tables, tableBase, tableIndex, 8u);
    if (digit < 0) {
        y = field_negate(y);
    }
    return point_add_affine(result, x, y);
}

inline Point scalar_mul_wnaf(
    device const uint *tables,
    device const char *digits,
    uint recordIndex,
    uint recordCount
) {
    Point result = point_infinity();
    for (int index = 129; index >= 0; index--) {
        result = point_double(result);
        int4 components = read_wnaf_digits(digits, recordIndex, uint(index), recordCount);
        for (uint mask = active_components(components); mask != 0u; mask &= mask - 1u) {
            uint component = ctz(mask);
            result = add_wnaf_digit(result, tables, component, components[component]);
        }
    }
    return result;
}

inline U256 read_varying_table_u256(
    device const uint *tables,
    uint recordIndex,
    uint recordCount,
    uint component,
    uint tableIndex,
    uint coordinateOffset
) {
    U256 value;
    uint componentBase = (component - 2u) * 32u;
    uint slotBase = componentBase + tableIndex * 16u + coordinateOffset;
    for (uint limb = 0u; limb < 8u; limb++) {
        uint slot = slotBase + limb;
        value.v[limb] = tables[slot * recordCount + recordIndex];
    }
    return value;
}

inline Point add_varying_wnaf_digit(
    Point result,
    device const uint *sharedGeneratorTables,
    device const uint *varyingVerificationKeyTables,
    uint recordIndex,
    uint recordCount,
    uint component,
    int digit
) {
    int magnitude = digit < 0 ? -digit : digit;
    uint tableIndex = uint(magnitude >> 1);
    U256 x;
    U256 y;
    if (component < 2u) {
        uint tableBase = component * 512u;
        x = read_table_u256(sharedGeneratorTables, tableBase, tableIndex, 0u);
        y = read_table_u256(sharedGeneratorTables, tableBase, tableIndex, 8u);
    } else {
        // Key components use width-3 WNAF, so magnitude <= 3 and tableIndex <= 1.
        x = read_varying_table_u256(
            varyingVerificationKeyTables,
            recordIndex,
            recordCount,
            component,
            tableIndex,
            0u
        );
        y = read_varying_table_u256(
            varyingVerificationKeyTables,
            recordIndex,
            recordCount,
            component,
            tableIndex,
            8u
        );
    }
    if (digit < 0) {
        y = field_negate(y);
    }
    return point_add_affine(result, x, y);
}

inline Point scalar_mul_wnaf_varying_key(
    device const uint *sharedGeneratorTables,
    device const uint *varyingVerificationKeyTables,
    device const char *digits,
    uint recordIndex,
    uint recordCount
) {
    Point result = point_infinity();
    for (int index = 129; index >= 0; index--) {
        result = point_double(result);
        int4 components = read_wnaf_digits(digits, recordIndex, uint(index), recordCount);
        for (uint mask = active_components(components); mask != 0u; mask &= mask - 1u) {
            uint component = ctz(mask);
            result = add_varying_wnaf_digit(
                result,
                sharedGeneratorTables,
                varyingVerificationKeyTables,
                recordIndex,
                recordCount,
                component,
                components[component]
            );
        }
    }
    return result;
}

inline bool verify_schnorr_record(
    device const uint *records,
    device const uint *tables,
    device const char *digits,
    uint recordIndex,
    uint base,
    uint recordCount
) {
    Point candidate = scalar_mul_wnaf(tables, digits, recordIndex, recordCount);
    if (candidate.infinity) {
        return false;
    }
    U256 zSquared = field_square(candidate.z);
    U256 expectedX = field_mul(read_u256(records, base), zSquared);
    if (!u256_equal(candidate.x, expectedX)) {
        return false;
    }
    U256 jacobiCandidate = field_mul(candidate.y, candidate.z);
    return field_is_quadratic_residue(jacobiCandidate);
}

inline bool verify_schnorr_varying_key_record(
    device const uint *records,
    device const uint *sharedGeneratorTables,
    device const uint *varyingVerificationKeyTables,
    device const char *digits,
    uint recordIndex,
    uint base,
    uint recordCount
) {
    Point candidate = scalar_mul_wnaf_varying_key(
        sharedGeneratorTables,
        varyingVerificationKeyTables,
        digits,
        recordIndex,
        recordCount
    );
    if (candidate.infinity) {
        return false;
    }
    U256 zSquared = field_square(candidate.z);
    U256 expectedX = field_mul(read_u256(records, base), zSquared);
    if (!u256_equal(candidate.x, expectedX)) {
        return false;
    }
    U256 jacobiCandidate = field_mul(candidate.y, candidate.z);
    return field_is_quadratic_residue(jacobiCandidate);
}

kernel void opal_schnorr_verify_core(
    device const uint *records [[buffer(0)]],
    device uint *output [[buffer(1)]],
    constant uint &recordCount [[buffer(2)]],
    device const uint *tables [[buffer(3)]],
    device const char *digits [[buffer(4)]],
    uint id [[thread_position_in_grid]]
) {
    if (id >= recordCount) {
        return;
    }
    uint base = id * 8u;
    output[id] = verify_schnorr_record(
        records,
        tables,
        digits,
        id,
        base,
        recordCount
    ) ? 1u : 0u;
}

kernel void opal_schnorr_verify_varying_key(
    device const uint *records [[buffer(0)]],
    device uint *output [[buffer(1)]],
    constant uint &recordCount [[buffer(2)]],
    device const uint *sharedGeneratorTables [[buffer(3)]],
    device const uint *varyingVerificationKeyTables [[buffer(4)]],
    device const char *digits [[buffer(5)]],
    uint id [[thread_position_in_grid]]
) {
    if (id >= recordCount) {
        return;
    }
    uint base = id * 8u;
    output[id] = verify_schnorr_varying_key_record(
        records,
        sharedGeneratorTables,
        varyingVerificationKeyTables,
        digits,
        id,
        base,
        recordCount
    ) ? 1u : 0u;
}

kernel void opal_field_validation(
    device const uint *records [[buffer(0)]],
    device uint *output [[buffer(1)]],
    constant uint &caseCount [[buffer(2)]],
    uint id [[thread_position_in_grid]]
) {
    if (id >= caseCount) {
        return;
    }

    uint inputBase = id * 16u;
    U256 left = read_u256(records, inputBase);
    U256 right = read_u256(records, inputBase + 8u);
    U256 product = field_mul(left, right);
    U256 square = field_square(left);
    uint outputBase = id * 17u;
    for (uint limb = 0u; limb < 8u; limb++) {
        output[outputBase + limb] = product.v[limb];
        output[outputBase + 8u + limb] = square.v[limb];
    }
    output[outputBase + 16u] = field_is_quadratic_residue(left) ? 1u : 0u;
}
