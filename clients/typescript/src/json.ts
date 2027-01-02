/**
 * JSON that says exactly what the value says. `JSON.stringify` alone turns NaN
 * into null, a Map into {} and drops functions, so an approval could be given
 * for something other than what runs. Those throw here. Object properties that
 * are `undefined` are left out, as usual.
 */
export function toJson(value: unknown): string {
  return JSON.stringify(value, function (this: Record<string, unknown>, key: string, encoded: unknown) {
    const raw = this[key];
    if (!isJson(raw, Array.isArray(this))) {
      throw new TypeError(
        `${key ? `"${key}"` : "the value"} is not plain JSON data: use null, booleans, ` +
          "finite numbers, strings, arrays and plain objects",
      );
    }
    return encoded;
  });
}

function isJson(value: unknown, inArray: boolean): boolean {
  switch (typeof value) {
    case "string":
    case "boolean":
      return true;
    case "number":
      return Number.isFinite(value);
    case "undefined":
      return !inArray;
    case "object": {
      if (value === null || Array.isArray(value)) return true;
      const prototype: unknown = Object.getPrototypeOf(value);
      const plain = prototype === null || Object.getPrototypeOf(prototype) === null;
      return plain && typeof (value as { toJSON?: unknown }).toJSON !== "function";
    }
    default:
      return false;
  }
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
