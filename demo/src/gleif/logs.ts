import external from "../../../fixtures/gleif/external.cesr?raw";
import fetched from "../../../fixtures/gleif/fetched.json" with { type: "json" };
import internal from "../../../fixtures/gleif/internal.cesr?raw";
import root from "../../../fixtures/gleif/root.cesr?raw";

export const logs = root + external + internal;
export const FETCHED = fetched.date;
