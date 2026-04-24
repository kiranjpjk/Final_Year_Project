/**
 * Safe division function to prevent NaN (Not a Number) errors.
 * @param {number} numerator 
 * @param {number} denominator 
 * @returns {number}
 */
export function safeDivide(numerator, denominator) {
    if (!denominator || denominator === 0) {
        return 0;
    }
    if (!isFinite(numerator)) {
        return 0;
    }
    return numerator / denominator;
}

export function sanitizeValue(value) {
    value = Number(value);
    if (!isFinite(value)) return 0;
    return value;
}

export function ensureData(data) {
    if (!data || data.length === 0) {
        return [0];
    }
    return data;
}
