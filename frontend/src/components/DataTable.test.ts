import { describe, expect, it } from "vitest";
import { Column, filterRows, sortRows, toCsv } from "./DataTable";
import { jumps } from "./CommandPalette";

type R = { name: string; n: number | null };
const cols: Column<R>[] = [{ key: "name", label: "Name" }, { key: "n", label: "Count", num: true }];
const rows: R[] = [{ name: "b10", n: 3 }, { name: "a2", n: null }, { name: "b9", n: 10 }];

describe("DataTable logic", () => {
  it("sorts numbers numerically and natural text, blanks last both ways", () => {
    expect(sortRows(rows, cols, { key: "n", desc: true }).map((r) => r.n)).toEqual([10, 3, null]);
    expect(sortRows(rows, cols, { key: "n", desc: false }).map((r) => r.n)).toEqual([3, 10, null]);
    expect(sortRows(rows, cols, { key: "name", desc: false }).map((r) => r.name)).toEqual(["a2", "b9", "b10"]);
    expect(sortRows(rows, cols, null)).toBe(rows);
  });
  it("searches every column, case-insensitively", () => {
    expect(filterRows(rows, cols, "B1").map((r) => r.name)).toEqual(["b10"]);
    expect(filterRows(rows, cols, "10").map((r) => r.name)).toEqual(["b10", "b9"]);
    expect(filterRows(rows, cols, "  ")).toBe(rows);
  });
  it("exports CSV with quoting and neutralises spreadsheet formulas", () => {
    const csv = toCsv([{ name: 'x,"y"', n: 1 }, { name: "=SUM(A1)", n: null }], cols);
    expect(csv.split("\r\n")).toEqual(["Name,Count", '"x,""y""",1', `"'=SUM(A1)",`]);
  });
});

describe("global search jumps", () => {
  it("offers Grid entity jumps from the typed value only", () => {
    expect(jumps("grid", "10.1.2.3").map((h) => h.to)).toEqual(["/graph?kind=ip&value=10.1.2.3", '/search?q=%2210.1.2.3%22']);
    expect(jumps("grid", "#42")[0].to).toBe("/incidents/42");
    expect(jumps("grid", "example.com").some((h) => h.to === "/graph?kind=domain&value=example.com")).toBe(true);
    expect(jumps("nms", "10.1.2.3")).toEqual([]);   // NMS / SIM / RUM have no event search: live results only
  });
});
