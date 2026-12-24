/**
 * A count, or one weight per key, such as ["1/2", "1/2", "1/2"]. KERI also has weights in groups that must all
 * be met, such as [["1/2", "1/2"], ["1"]]. Those are not supported yet, and throw.
 */
export type Threshold = number | readonly string[] | readonly (readonly string[])[];

/** As it is in an event, where a count is in hex: ten is "a" */
export type EncodedThreshold = string | readonly string[];

export function encodeThreshold(threshold: Threshold): string | string[] {
  if (typeof threshold === "number") {
    return threshold.toString(16);
  }
  return threshold.map((weight) => {
    if (typeof weight !== "string") {
      throw new Error(`A threshold with groups of weights is not supported: ${JSON.stringify(threshold)}`);
    }
    return weight;
  });
}

export function decodeThreshold(threshold: EncodedThreshold): Threshold {
  return typeof threshold === "string" ? Number.parseInt(threshold, 16) : [...threshold];
}

export interface WeightedThreshold {
  weights: number[];
  required: number;
}

function greatestCommonDivisor(a: number, b: number): number {
  let x = Math.abs(a);
  let y = Math.abs(b);

  while (y !== 0) {
    const remainder = x % y;
    x = y;
    y = remainder;
  }

  return x;
}

function findLeastCommonDenominator(denominators: number[]): number {
  if (denominators.length === 0) {
    throw new Error("At least one denominator is required");
  }

  return denominators.reduce((lcm, value) => {
    if (!Number.isInteger(value) || value <= 0) {
      throw new Error(`Invalid denominator: ${value}`);
    }

    return (lcm * value) / greatestCommonDivisor(lcm, value);
  }, 1);
}

function parsePositiveInteger(value: string, errorMessage: string, radix: 10 | 16 = 10): number {
  if (!(radix === 16 ? /^[0-9a-fA-F]+$/ : /^\d+$/).test(value)) {
    throw new Error(errorMessage);
  }

  const parsed = Number.parseInt(value, radix);
  if (parsed <= 0) {
    throw new Error(errorMessage);
  }

  return parsed;
}

/** A weight from 0 to 1: "1/2", or the whole "0" and "1" */
function parseWeight(weight: string): [number, number] {
  const match = /^(\d+)(?:\/(\d+))?$/.exec(weight);
  const numerator = Number(match?.[1]);
  const denominator = Number(match?.[2] ?? 1);

  if (!match || denominator === 0 || numerator > denominator) {
    throw new Error(`Invalid threshold: ${weight}`);
  }
  return [numerator, denominator];
}

export function parseThreshold(threshold: EncodedThreshold, numKeys: number): WeightedThreshold {
  if (typeof threshold === "string") {
    // An unweighted threshold is hex — ten is "a" — while the parts of a weight are decimal.
    const required = parsePositiveInteger(threshold, `Invalid threshold: ${threshold}`, 16);

    if (required > numKeys) {
      throw new Error(`Invalid threshold: ${threshold} exceeds number of parties: ${numKeys}`);
    }

    return {
      required,
      weights: Array.from({ length: numKeys }, () => 1),
    };
  }

  if (threshold.length !== numKeys) {
    throw new Error(`Invalid threshold: ${threshold.length} weights for ${numKeys} parties`);
  }

  const values = threshold.map((t) => parseWeight(t));

  const denominators = values.map(([, denom]) => denom);
  const required = findLeastCommonDenominator(denominators);
  const weights = values.map(([num, denom]) => (num * required) / denom);

  if (weights.reduce((sum, weight) => sum + weight, 0) < required) {
    throw new Error(`Invalid threshold: the weights ${threshold.join(", ")} cannot be met`);
  }

  return { weights, required };
}
